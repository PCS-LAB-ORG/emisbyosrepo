import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401
from CommonServerUserPython import *  # noqa: F401

"""BYOS Azure Defender — long-running Cortex XSIAM integration.

Runs the ByobScanner Azure pipeline inside a Cortex XSIAM long-running
container instead of an Azure Function:

    Azure Resource Graph (MDVM assessments)
        -> byob_core.collectors.azure_defender._parse   (one RawFinding per CVE)
        -> byob_core.normalizer.normalize               (Cortex BYOS batches)
        -> push_batches                                 (one POST per batch to the BYOS endpoint)

The byob_core modules are embedded into the unified YML by
scripts/build_xsiam_integration.py and registered in sys.modules before this
code runs, so the imports below work unchanged inside XSIAM.

Constraints of the XSIAM runtime that shape this file:
* CommonServerPython is prepended into the same global namespace, so this code
  must not use ``from __future__`` imports, must not rebind CSP globals such as
  ``datetime``, ``logger`` or ``retry``, and prefixes its own helpers.
* The stock demisto/python3 image has ``requests`` but no Azure SDK, so Azure is
  reached over REST. It authenticates either with the managed identity of the
  Azure VM hosting the XSIAM engine (Instance Metadata Service), or with an
  app registration's client secret (client-credentials flow).
"""

import dataclasses
import json
import logging
import time
import traceback

import requests

from byob_core import cortex_client as byob_cortex
from byob_core import normalizer as byob_normalizer
from byob_core.collectors import azure_defender as byob_azure
from byob_core.models import Credentials as ByobCredentials

""" CONSTANTS """

INTEGRATION_NAME = "ByobAzureDefender"
BYOB_SOURCE = "azure_defender"

AZURE_LOGIN_ENDPOINT = "https://login.microsoftonline.com"
AZURE_ARM_ENDPOINT = "https://management.azure.com"
RESOURCE_GRAPH_API_VERSION = "2022-10-01"
SUBSCRIPTIONS_API_VERSION = "2022-12-01"
RESOURCE_GRAPH_PAGE_SIZE = 1000

AZURE_HTTP_TIMEOUT = (10, 120)  # (connect, read) seconds
AZURE_MAX_HTTP_ATTEMPTS = 4
AZURE_RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})
AZURE_MAX_RETRY_WAIT_SEC = 120
TOKEN_REFRESH_MARGIN_SEC = 300

AUTH_MANAGED_IDENTITY = "Managed Identity"
AUTH_CLIENT_SECRET = "Client Secret"
AUTH_METHODS = (AUTH_MANAGED_IDENTITY, AUTH_CLIENT_SECRET)

# Azure Instance Metadata Service: link-local, only reachable from inside an Azure VM.
IMDS_TOKEN_URL = "http://169.254.169.254/metadata/identity/oauth2/token"
IMDS_API_VERSION = "2018-02-01"
IMDS_TIMEOUT = (5, 30)  # (connect, read) seconds
# Status codes Microsoft documents as transient for IMDS token requests.
IMDS_RETRYABLE_STATUS = frozenset({404, 410, 429, 500, 503})

DEFAULT_INTERVAL_HOURS = 6.0
MIN_INTERVAL_HOURS = 0.25
# After a failed sync the loop retries sooner than the full interval.
FAILURE_RETRY_SECONDS = 15 * 60

# Detailed logging: how much of each request / response body to write to the log.
PAYLOAD_LOG_PREVIEW_CHARS = 2000
RESPONSE_LOG_CHARS = 2000

BYOB_LOG = logging.getLogger("byob_core.xsiam")

""" LOGGING """


# Marks our handlers on the process-wide "byob_core" logger, so a later run can find them by attribute.
# isinstance() can't be used: every run of the script defines a new ByobDemistoLogHandler class.
LOG_BRIDGE_MARKER = "_byob_demisto_bridge"
LOG_BRIDGE_CLASS_NAME = "ByobDemistoLogHandler"


def _is_log_bridge(handler) -> bool:
    """True for a handler added by any run of this integration, including builds without the marker."""
    return getattr(handler, LOG_BRIDGE_MARKER, False) or type(handler).__name__ == LOG_BRIDGE_CLASS_NAME


class ByobDemistoLogHandler(logging.Handler):
    """Forward byob_core's stdlib logging into the Cortex server log.

    With ``detailed`` set, DEBUG records are written with demisto.info, so they
    appear in the server log without changing the server's log level.

    XSIAM can run several commands in one Python process, one after another.
    Loggers are process-wide, so this handler can outlive the run that created
    it, after that run's globals are gone. It therefore keeps everything it
    needs on the instance and never reads module globals in emit(). Any error
    while logging is swallowed: logging must never fail a command or a sync.
    """

    def __init__(self, detailed: bool = False):
        super().__init__()
        self.detailed = detailed
        setattr(self, LOG_BRIDGE_MARKER, True)
        self._server_log = demisto
        self._error_level = logging.ERROR
        self._info_level = logging.INFO

    def emit(self, record) -> None:
        try:
            try:
                msg = self.format(record)
            except Exception:
                msg = record.getMessage()
            if record.levelno >= self._error_level:
                self._server_log.error(msg)
            elif record.levelno >= self._info_level or self.detailed:
                self._server_log.info(msg)
            else:
                self._server_log.debug(msg)
        except Exception:  # noqa: S110 - a broken log line must never break the integration
            pass


def install_log_bridge(detailed: bool = False) -> None:
    """Attach a fresh Cortex log handler to the byob_core logger tree, replacing any from earlier runs."""
    root = logging.getLogger("byob_core")
    # Also matches handlers from earlier builds, which had no marker and fail with NameError once
    # the run that created them is gone.
    for old in [h for h in root.handlers if _is_log_bridge(h)]:
        root.removeHandler(old)
    handler = ByobDemistoLogHandler(detailed=detailed)
    handler.setFormatter(logging.Formatter(f"{INTEGRATION_NAME} [%(name)s] %(levelname)s: %(message)s"))
    root.addHandler(handler)
    root.setLevel(logging.DEBUG if detailed else logging.INFO)
    # Do not also emit through the root logger (CSP's debug-mode handler would duplicate lines).
    root.propagate = False


""" SETTINGS """


@dataclasses.dataclass
class ByobSettings:
    subscriptions: list[str]
    management_group: str
    cortex: ByobCredentials
    auth_method: str = AUTH_MANAGED_IDENTITY
    # Client Secret authentication only
    tenant_id: str = ""
    client_id: str = ""
    client_secret: str = ""
    # Managed Identity authentication only: set for a user-assigned identity, blank for system-assigned
    managed_identity_client_id: str = ""
    interval_hours: float = DEFAULT_INTERVAL_HOURS
    clamp_old_findings: bool = False
    detailed_logging: bool = False

    @property
    def interval_seconds(self) -> int:
        return int(self.interval_hours * 3600)


def _as_bool(value) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in ("true", "yes", "1")


def _credentials_param(params: dict, key: str) -> tuple[str, str]:
    """Return (identifier, password) from a type-9 credentials parameter."""
    creds = params.get(key) or {}
    return str(creds.get("identifier") or "").strip(), str(creds.get("password") or "").strip()


def _parse_auth_method(value) -> str | None:
    """Map the auth_method parameter to an AUTH_* constant; blank means the default (managed identity)."""
    text = str(value or "").strip()
    if not text:
        return AUTH_MANAGED_IDENTITY
    for method in AUTH_METHODS:
        if text.lower() == method.lower():
            return method
    return None


def _split_list(value) -> list[str]:
    if isinstance(value, list):
        items = value
    else:
        items = str(value or "").replace("\n", ",").split(",")
    return [str(i).strip() for i in items if str(i).strip()]


def parse_settings(params: dict) -> ByobSettings:
    """Validate the instance parameters and build ByobSettings.

    Raises ValueError with a message aimed at the person configuring the instance.
    """
    problems: list[str] = []

    auth_method = _parse_auth_method(params.get("auth_method"))
    tenant_id = str(params.get("tenant_id") or "").strip()
    client_id, client_secret = _credentials_param(params, "azure_credentials")
    managed_identity_client_id = str(params.get("managed_identity_client_id") or "").strip()
    if auth_method is None:
        problems.append(
            f"Authentication method must be '{AUTH_MANAGED_IDENTITY}' or '{AUTH_CLIENT_SECRET}' "
            f"(got {params.get('auth_method')!r})."
        )
    elif auth_method == AUTH_CLIENT_SECRET:
        if not tenant_id:
            problems.append("Azure Tenant ID is required for Client Secret authentication.")
        if not client_id or not client_secret:
            problems.append("Azure Client ID and Client Secret are required for Client Secret authentication.")

    management_group = str(params.get("management_group_id") or "").strip()
    subscriptions = _split_list(params.get("subscription_ids"))
    if not management_group and not subscriptions:
        problems.append("Set either a Management Group ID or at least one Subscription ID / name.")

    cortex_url = str(params.get("cortex_url") or "").strip()
    api_key_id, api_key = _credentials_param(params, "cortex_credentials")
    if not cortex_url:
        problems.append("Cortex API URL is required.")
    if not api_key_id or not api_key:
        problems.append("Cortex API Key ID and API Key are required.")

    raw_interval = params.get("sync_interval_hours")
    try:
        interval_hours = float(raw_interval) if str(raw_interval or "").strip() else DEFAULT_INTERVAL_HOURS
    except (TypeError, ValueError):
        problems.append(f"Sync interval must be a number of hours (got {raw_interval!r}).")
        interval_hours = DEFAULT_INTERVAL_HOURS
    if interval_hours < MIN_INTERVAL_HOURS:
        problems.append(f"Sync interval must be at least {MIN_INTERVAL_HOURS} hours (got {interval_hours}).")

    if problems:
        raise ValueError(" ".join(problems))

    if management_group and subscriptions:
        BYOB_LOG.warning(
            "Both a management group and subscriptions are configured; using management group '%s' "
            "(it already covers every subscription beneath it).",
            management_group,
        )
        subscriptions = []

    return ByobSettings(
        auth_method=auth_method,
        tenant_id=tenant_id,
        client_id=client_id,
        client_secret=client_secret,
        managed_identity_client_id=managed_identity_client_id,
        subscriptions=subscriptions,
        management_group=management_group,
        cortex=ByobCredentials(cortex_api_key=api_key, cortex_auth_id=api_key_id, cortex_fqdn=cortex_url),
        interval_hours=interval_hours,
        clamp_old_findings=_as_bool(params.get("clamp_old_findings")),
        detailed_logging=_as_bool(params.get("detailed_logging")),
    )


""" AZURE CLIENT """


def _azure_error_message(resp) -> str:
    try:
        body = resp.json()
    except Exception:
        return (resp.text or "")[:500]
    if isinstance(body, dict):
        err = body.get("error")
        if isinstance(err, dict) and err.get("message"):
            return f"{err.get('code', '')}: {err['message']}".strip(": ")
        if body.get("error_description"):
            return str(body["error_description"])[:500]
    return str(body)[:500]


def _retry_delay(resp, attempt: int) -> int:
    """Seconds to wait before retrying a throttled / failed Azure call."""
    raw = (resp.headers or {}).get("Retry-After")
    if raw is not None:
        try:
            return max(1, min(int(raw), AZURE_MAX_RETRY_WAIT_SEC))
        except ValueError:
            pass
    return min(60, 5 * 2 ** (attempt - 1))


class ClientSecretCredential:
    """Entra ID app registration (service principal) using the client-credentials flow."""

    identity_label = "app registration"

    def __init__(self, tenant_id: str, client_id: str, client_secret: str, session=None):
        self._tenant_id = tenant_id
        self._client_id = client_id
        self._client_secret = client_secret
        self._session = session or requests.Session()

    def fetch_token(self) -> dict:
        resp = self._session.post(
            f"{AZURE_LOGIN_ENDPOINT}/{self._tenant_id}/oauth2/v2.0/token",
            data={
                "grant_type": "client_credentials",
                "client_id": self._client_id,
                "client_secret": self._client_secret,
                "scope": f"{AZURE_ARM_ENDPOINT}/.default",
            },
            timeout=AZURE_HTTP_TIMEOUT,
        )
        if not resp.ok:
            raise RuntimeError(
                f"Azure authentication failed (HTTP {resp.status_code}): {_azure_error_message(resp)}. "
                "Check the Tenant ID, Client ID and Client Secret."
            )
        return resp.json()


class ManagedIdentityCredential:
    """Managed identity of the Azure VM hosting the XSIAM engine, via the Instance Metadata Service.

    IMDS is a link-local address that must never be reached through a proxy, so
    this uses its own session that ignores the proxy environment variables
    handle_proxy() sets when 'Use system proxy settings' is enabled.
    """

    identity_label = "engine VM's managed identity"

    def __init__(self, client_id: str = "", session=None, sleep=time.sleep):
        self._client_id = client_id
        if session is None:
            session = requests.Session()
            session.trust_env = False
        self._session = session
        self._sleep = sleep

    def fetch_token(self) -> dict:
        params = {"api-version": IMDS_API_VERSION, "resource": f"{AZURE_ARM_ENDPOINT}/"}
        if self._client_id:
            params["client_id"] = self._client_id
        attempt = 0
        while True:
            attempt += 1
            try:
                resp = self._session.get(IMDS_TOKEN_URL, params=params, headers={"Metadata": "true"},
                                         timeout=IMDS_TIMEOUT)
            except requests.RequestException as exc:
                raise RuntimeError(
                    f"Could not reach the Azure Instance Metadata Service at 169.254.169.254 ({exc}). Managed "
                    "Identity authentication only works when this instance runs on an XSIAM engine hosted on an "
                    "Azure VM, and the engine's integration containers can reach 169.254.169.254."
                )
            if resp.status_code in IMDS_RETRYABLE_STATUS and attempt < AZURE_MAX_HTTP_ATTEMPTS:
                delay = _retry_delay(resp, attempt)
                BYOB_LOG.warning("Azure IMDS returned HTTP %d (attempt %d/%d) — retrying in %d s",
                                 resp.status_code, attempt, AZURE_MAX_HTTP_ATTEMPTS, delay)
                self._sleep(delay)
                continue
            if not resp.ok:
                which = (f"a user-assigned identity with client ID {self._client_id} is attached to the engine VM"
                         if self._client_id else "the engine VM has a system-assigned managed identity enabled")
                raise RuntimeError(
                    f"Azure managed identity token request failed (HTTP {resp.status_code}): "
                    f"{_azure_error_message(resp)}. Check that {which}."
                )
            return resp.json()


class AzureRestClient:
    """Minimal Azure ARM client (Resource Graph, subscription lookup), authenticated by *credential*."""

    def __init__(self, credential, session=None, sleep=time.sleep):
        self._credential = credential
        self._session = session or requests.Session()
        self._sleep = sleep
        self._token: str | None = None
        self._token_expires_at = 0.0

    @property
    def identity_label(self) -> str:
        return getattr(self._credential, "identity_label", "Azure identity")

    def access_token(self) -> str:
        if self._token and time.time() < self._token_expires_at - TOKEN_REFRESH_MARGIN_SEC:
            return self._token
        BYOB_LOG.debug("Azure: requesting an access token using the %s", self.identity_label)
        data = self._credential.fetch_token()
        self._token = data["access_token"]
        # IMDS returns expires_in as a string, Entra ID as a number.
        expires_in = int(data.get("expires_in", 3600))
        self._token_expires_at = time.time() + expires_in
        BYOB_LOG.debug("Azure: access token received, valid for %d s", expires_in)
        return self._token

    def _request(self, method: str, url: str, **kwargs) -> dict:
        attempt = 0
        while True:
            attempt += 1
            headers = {"Authorization": f"Bearer {self.access_token()}", "Content-Type": "application/json"}
            started = time.time()
            resp = self._session.request(method, url, headers=headers, timeout=AZURE_HTTP_TIMEOUT, **kwargs)
            BYOB_LOG.debug("Azure: %s %s -> HTTP %d in %.2f s", method, url.split("?")[0], resp.status_code,
                           time.time() - started)
            if resp.status_code in AZURE_RETRYABLE_STATUS and attempt < AZURE_MAX_HTTP_ATTEMPTS:
                delay = _retry_delay(resp, attempt)
                BYOB_LOG.warning(
                    "Azure %s %s returned HTTP %d (attempt %d/%d) — retrying in %d s",
                    method, url.split("?")[0], resp.status_code, attempt, AZURE_MAX_HTTP_ATTEMPTS, delay,
                )
                self._sleep(delay)
                continue
            if not resp.ok:
                hint = ""
                if resp.status_code == 403:
                    hint = (f" Grant the {self.identity_label} the 'Security Reader' role on the subscriptions / "
                            "management group.")
                raise RuntimeError(
                    f"Azure {method} {url.split('?')[0]} failed (HTTP {resp.status_code}): "
                    f"{_azure_error_message(resp)}.{hint}"
                )
            return resp.json()

    def resolve_subscriptions(self, names_or_ids: list[str]) -> list[str]:
        """Resolve subscription display names to GUIDs; GUIDs pass through unchanged."""
        if all(byob_azure._is_guid(v) for v in names_or_ids):
            return list(names_or_ids)
        name_to_id: dict[str, str] = {}
        url: str | None = f"{AZURE_ARM_ENDPOINT}/subscriptions?api-version={SUBSCRIPTIONS_API_VERSION}"
        while url:
            data = self._request("GET", url)
            for sub in data.get("value") or []:
                name_to_id[sub.get("displayName", "")] = sub.get("subscriptionId", "")
            url = data.get("nextLink")
        resolved = []
        for value in names_or_ids:
            if byob_azure._is_guid(value):
                resolved.append(value)
            elif value in name_to_id:
                BYOB_LOG.info("Resolved subscription '%s' -> %s", value, name_to_id[value])
                resolved.append(name_to_id[value])
            else:
                raise ValueError(
                    f"Subscription '{value}' is not a GUID and is not visible to the {self.identity_label}. "
                    f"Visible subscriptions: {sorted(name_to_id)}"
                )
        return resolved

    def query_resources(self, query: str, subscriptions: list[str], management_groups: list[str]):
        """Yield one list of row dicts per Resource Graph page."""
        body: dict = {"query": query, "options": {"resultFormat": "objectArray", "$top": RESOURCE_GRAPH_PAGE_SIZE}}
        if management_groups:
            body["managementGroups"] = management_groups
        else:
            body["subscriptions"] = subscriptions
        url = f"{AZURE_ARM_ENDPOINT}/providers/Microsoft.ResourceGraph/resources?api-version={RESOURCE_GRAPH_API_VERSION}"
        while True:
            data = self._request("POST", url, json=body)
            rows = data.get("data") or []
            skip_token = data.get("$skipToken")
            BYOB_LOG.debug("Azure Resource Graph page: %d row(s), totalRecords=%s, more pages=%s",
                           len(rows), data.get("totalRecords"), bool(skip_token))
            yield rows
            if not skip_token:
                return
            body["options"]["$skipToken"] = skip_token


def build_credential(settings: ByobSettings):
    if settings.auth_method == AUTH_MANAGED_IDENTITY:
        return ManagedIdentityCredential(settings.managed_identity_client_id)
    return ClientSecretCredential(settings.tenant_id, settings.client_id, settings.client_secret)


def build_azure_client(settings: ByobSettings) -> AzureRestClient:
    return AzureRestClient(build_credential(settings))


def _azure_scope(client: AzureRestClient, settings: ByobSettings) -> tuple[list[str], list[str]]:
    if settings.management_group:
        return [], [settings.management_group]
    return client.resolve_subscriptions(settings.subscriptions), []


""" PIPELINE """


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def collect_azure_findings(client: AzureRestClient, settings: ByobSettings) -> list:
    """Query MDVM assessments and expand them into RawFindings via the shared byob_core parser."""
    subscriptions, management_groups = _azure_scope(client, settings)
    scope = f"management group {management_groups[0]}" if management_groups else f"{len(subscriptions)} subscription(s)"
    findings: list = []
    rows_total = 0
    rows_without_cves = 0
    for page in client.query_resources(byob_azure._BASE_QUERY, subscriptions, management_groups):
        for row in page:
            rows_total += 1
            parsed = byob_azure._parse(row)
            if parsed:
                findings.extend(parsed)
            else:
                rows_without_cves += 1
    BYOB_LOG.info(
        "Azure Defender: %d assessment row(s) -> %d finding(s) across %d asset(s); %d row(s) yielded no CVEs [%s]",
        rows_total, len(findings), len({f.asset_id for f in findings}), rows_without_cves, scope,
    )
    return findings


class CortexPushError(RuntimeError):
    """A batch POST to the Cortex BYOS endpoint failed. The message includes Cortex's response."""


def _redacted_headers(headers: dict) -> dict:
    out = dict(headers)
    if out.get("Authorization"):
        out["Authorization"] = f"<redacted, {len(out['Authorization'])} chars>"
    return out


_PUSH_HINTS = {
    401: " The API key was not accepted: check the API Key and API Key ID, and that it is a Standard key.",
    403: (" The API key was accepted but is not allowed to submit scan data: give its role the Vulnerability "
          "Management permission, or check that the BYOS API is enabled on this tenant."),
    413: " The batch is too large for Cortex.",
    422: " Cortex rejected the payload as invalid; the response above says which fields.",
    429: f" Cortex is rate limiting this key; the next attempt is in {FAILURE_RETRY_SECONDS // 60} minutes.",
}


def push_batches(batches: list[dict], creds: ByobCredentials, session=None) -> list[dict]:
    """POST each batch to the Cortex BYOS endpoint exactly once.

    This is the only code that calls the BYOS endpoint, and it only runs after
    collection and normalization have finished. There are no automatic
    retries and no follow-up job-status requests: the first failure stops the
    push and raises CortexPushError, and the long-running loop tries the whole
    sync again later.
    """
    http = session or requests
    url = f"{_cortex_base_url(creds)}{byob_cortex.SUBMIT_PATH}"
    headers = byob_cortex._headers(creds)
    total = len(batches)
    jobs: list[dict] = []
    for index, batch in enumerate(batches, 1):
        body = json.dumps(batch)
        assets = batch.get("assets", [])
        n_vulns = sum(len(a.get("vulnerabilities", [])) for a in assets)
        BYOB_LOG.info("Cortex: POST batch %d/%d to %s (%d asset(s), %d vulnerability(ies), %d bytes)",
                      index, total, url, len(assets), n_vulns, len(body))
        BYOB_LOG.debug("Cortex request headers: %s", _redacted_headers(headers))
        BYOB_LOG.debug("Cortex request: vendor=%s product=%s, first asset IDs: %s", batch.get("vendor"),
                       batch.get("product"), [a.get("origin_asset_id") for a in assets[:5]])
        BYOB_LOG.debug("Cortex request body (first %d of %d chars): %s", min(PAYLOAD_LOG_PREVIEW_CHARS, len(body)),
                       len(body), body[:PAYLOAD_LOG_PREVIEW_CHARS])
        started = time.time()
        try:
            resp = http.post(url, data=body, headers=headers,
                             timeout=(byob_cortex.CONNECT_TIMEOUT_SEC, byob_cortex.SUBMIT_TIMEOUT_SEC))
        except requests.RequestException as exc:
            msg = f"Cortex POST {url} (batch {index}/{total}) failed before Cortex responded: {exc}"
            BYOB_LOG.error(msg)
            raise CortexPushError(msg)
        detail = (resp.text or "").strip()[:RESPONSE_LOG_CHARS]
        BYOB_LOG.debug("Cortex response: HTTP %d in %.2f s, headers: %s", resp.status_code, time.time() - started,
                       dict(resp.headers or {}))
        BYOB_LOG.debug("Cortex response body: %s", detail or "<empty>")
        if not resp.ok:
            msg = (f"Cortex POST {url} (batch {index}/{total}) returned HTTP {resp.status_code}: "
                   f"{detail or '<empty body>'}.{_PUSH_HINTS.get(resp.status_code, '')}")
            BYOB_LOG.error(msg)  # logged even without detailed logging
            raise CortexPushError(msg)
        try:
            data = resp.json()
        except ValueError:
            data = {}
        if not isinstance(data, dict):
            data = {}
        job = {
            "job_id": data.get("job_id"),
            "status": "SUBMITTED",
            "assets": data.get("assets_count", len(assets)),
            "vulnerabilities": data.get("vulnerabilities_count", n_vulns),
        }
        if not job["job_id"]:
            BYOB_LOG.warning("Cortex accepted batch %d/%d (HTTP %d) but returned no job_id: %s",
                             index, total, resp.status_code, detail or "<empty body>")
        BYOB_LOG.info("Cortex: batch %d/%d accepted, job_id=%s (%s asset(s), %s vulnerability(ies))",
                      index, total, job["job_id"], job["assets"], job["vulnerabilities"])
        jobs.append(job)
    return jobs


_RESOURCE_TYPE_TAG = "resource_type:"


def _assets_by_type(batches: list[dict]) -> list[dict]:
    """Asset and vulnerability counts per resource_type: tag, over what is sent to Cortex.

    Sorted by asset count (largest first), then type name, so the table is stable.
    """
    counts: dict[str, list[int]] = {}
    for batch in batches:
        for asset in batch.get("assets", []):
            rtype = next((t[len(_RESOURCE_TYPE_TAG):] for t in asset.get("origin_tags", [])
                          if t.startswith(_RESOURCE_TYPE_TAG)), "") or "unknown"
            row = counts.setdefault(rtype, [0, 0])
            row[0] += 1
            row[1] += len(asset.get("vulnerabilities", []))
    return [
        {"resource_type": rtype, "assets": n_assets, "vulnerabilities": n_vulns}
        for rtype, (n_assets, n_vulns) in sorted(counts.items(), key=lambda kv: (-kv[1][0], kv[0]))
    ]


def run_sync(settings: ByobSettings, client: AzureRestClient | None = None, dry_run: bool = False, submit=None) -> dict:
    """Collect -> normalize -> (unless dry_run) push. Returns a JSON-serialisable summary."""
    started = time.time()
    BYOB_LOG.info("Sync started (dry_run=%s, auth=%s, scope=%s)", dry_run, settings.auth_method,
                  f"management group {settings.management_group}" if settings.management_group
                  else f"subscriptions {settings.subscriptions}")
    client = client or build_azure_client(settings)
    findings = collect_azure_findings(client, settings)
    batches = (
        byob_normalizer.normalize(findings, BYOB_SOURCE, clamp_old_findings=settings.clamp_old_findings)
        if findings else []
    )
    summary: dict = {
        "status": "dry_run" if dry_run else "success",
        "dry_run": dry_run,
        "started_at": _iso(started),
        "findings": len(findings),
        "assets": sum(len(b["assets"]) for b in batches),
        "vulnerabilities": sum(len(a["vulnerabilities"]) for b in batches for a in b["assets"]),
        "batches": len(batches),
        "assets_by_type": _assets_by_type(batches),
        "jobs": [],
    }
    if summary["assets_by_type"]:
        BYOB_LOG.info("Assets by type: %s (total %d asset(s), %d vulnerability(ies))",
                      ", ".join(f"{r['resource_type']}={r['assets']} asset(s)/{r['vulnerabilities']} vuln(s)"
                                for r in summary["assets_by_type"]),
                      summary["assets"], summary["vulnerabilities"])
    if batches and not dry_run:
        summary["jobs"] = (submit or push_batches)(batches, settings.cortex)
    elif dry_run:
        BYOB_LOG.info("Dry run: %d batch(es) built, nothing sent to Cortex", len(batches))
    else:
        BYOB_LOG.info("No findings to send to Cortex")
    finished = time.time()
    summary["finished_at"] = _iso(finished)
    summary["duration_seconds"] = round(finished - started, 1)
    BYOB_LOG.info("Sync finished in %.1f s: %d finding(s), %d asset(s), %d batch(es), %d sent",
                  summary["duration_seconds"], summary["findings"], summary["assets"], summary["batches"],
                  len(summary["jobs"]))
    return summary


""" STATE """


def record_run(summary: dict | None = None, error: Exception | str | None = None, now: float | None = None) -> None:
    """Persist the outcome of a (non-dry-run) sync in the instance's integration context."""
    ctx = dict(get_integration_context() or {})
    now = time.time() if now is None else now
    ctx["last_attempt_ts"] = now
    if error is None:
        ctx["last_success_ts"] = now
        ctx["last_status"] = "success"
        ctx["last_error"] = ""
        ctx["last_summary"] = json.dumps(summary or {})
    else:
        ctx["last_status"] = "error"
        ctx["last_error"] = str(error)[:2000]
    set_integration_context(ctx)


def seconds_until_next_run(ctx: dict, interval_seconds: int, now: float) -> float:
    """0 when a sync is due; otherwise seconds until the next scheduled sync."""
    try:
        last_success = float((ctx or {}).get("last_success_ts"))
    except (TypeError, ValueError):
        return 0.0
    return max(0.0, last_success + interval_seconds - now)


""" LONG RUNNING """


def long_running_loop(settings: ByobSettings, sleep=time.sleep, clock=time.time, client_factory=None,
                      max_iterations: int | None = None) -> None:
    """Sync every ``interval_hours``, forever.

    Scheduling is anchored on the last *successful* sync stored in the
    integration context, so a container restart does not trigger an
    immediate re-push. A failed sync is retried after FAILURE_RETRY_SECONDS.
    """
    factory = client_factory or build_azure_client
    iterations = 0
    while max_iterations is None or iterations < max_iterations:
        iterations += 1
        wait = seconds_until_next_run(get_integration_context() or {}, settings.interval_seconds, clock())
        if wait > 0:
            BYOB_LOG.info("Next sync in %.1f minute(s)", wait / 60)
            sleep(wait)
        try:
            summary = run_sync(settings, client=factory(settings))
            record_run(summary=summary, now=clock())
            demisto.updateModuleHealth(
                f"Last sync {summary['finished_at']}: {summary['assets']} asset(s), "
                f"{summary['vulnerabilities']} vulnerability(ies) in {summary['batches']} batch(es)."
            )
        except Exception as exc:
            BYOB_LOG.error("Sync failed: %s", exc)
            BYOB_LOG.debug("Sync failure traceback:\n%s", traceback.format_exc())
            record_run(error=exc, now=clock())
            demisto.updateModuleHealth(
                f"Sync failed: {exc}. Retrying in {FAILURE_RETRY_SECONDS // 60} minutes.", is_error=True
            )
            sleep(FAILURE_RETRY_SECONDS)


""" COMMANDS """


def _cortex_base_url(creds: ByobCredentials) -> str:
    fqdn = creds.cortex_fqdn.removeprefix("https://").removeprefix("http://").rstrip("/")
    return f"https://{fqdn}"


CORTEX_HEALTHCHECK_PATH = "/public_api/v1/healthcheck"
CORTEX_GET_DATASETS_PATH = "/public_api/v1/xql/get_datasets"


def check_cortex_auth(creds: ByobCredentials) -> None:
    """Check the Cortex URL and API key with two read-only calls, without pushing data.

    1. GET  /public_api/v1/healthcheck      -> the API URL is right and the tenant is available
    2. POST /public_api/v1/xql/get_datasets -> the API key and key ID are accepted

    Both must return HTTP 200. This proves the key authenticates; it does not
    prove the key may submit scan data. A sync that hits HTTP 403 on the BYOS
    endpoint still means the key's role (or the tenant licence) lacks it.
    """
    base = _cortex_base_url(creds)
    headers = byob_cortex._headers(creds)
    checks = (
        ("GET", CORTEX_HEALTHCHECK_PATH, None),
        ("POST", CORTEX_GET_DATASETS_PATH, {}),
    )
    for method, path, payload in checks:
        try:
            resp = requests.request(method, f"{base}{path}", headers=headers, json=payload, timeout=(10, 30))
        except requests.RequestException as exc:
            raise RuntimeError(f"Could not reach the Cortex API at {base}: {exc}. Check the Cortex API URL.")
        if resp.status_code == 200:
            continue
        detail = (resp.text or "").strip()[:300]
        if resp.status_code == 401:
            raise RuntimeError(
                f"Cortex API rejected the API key (HTTP 401 on {method} {path}). Check the API Key and API Key ID, "
                f"and that the key is a Standard key. {detail}".strip()
            )
        raise RuntimeError(f"Cortex API check failed: {method} {base}{path} returned HTTP {resp.status_code}. {detail}"
                           .strip())


def test_module(settings: ByobSettings, client: AzureRestClient | None = None) -> str:
    client = client or build_azure_client(settings)
    subscriptions, management_groups = _azure_scope(client, settings)
    next(iter(client.query_resources(f"{byob_azure._BASE_QUERY} | limit 1", subscriptions, management_groups)), None)
    check_cortex_auth(settings.cortex)
    return "ok"


def build_summary_markdown(summary: dict) -> str:
    title = "BYOS Azure Defender sync"
    if summary.get("dry_run"):
        title += " (dry run - nothing was pushed)"
    headers = ["status", "findings", "assets", "vulnerabilities", "batches", "started_at", "finished_at",
               "duration_seconds"]
    md = tableToMarkdown(title, {h: summary.get(h) for h in headers}, headers=headers)
    by_type = summary.get("assets_by_type")
    if by_type:
        rows = list(by_type) + [{
            "resource_type": "Total",
            "assets": sum(r.get("assets", 0) for r in by_type),
            "vulnerabilities": sum(r.get("vulnerabilities", 0) for r in by_type),
        }]
        md += "\n" + tableToMarkdown("Assets by type", rows, headers=["resource_type", "assets", "vulnerabilities"])
    if summary.get("jobs"):
        md += "\n" + tableToMarkdown("Cortex BYOS jobs", summary["jobs"],
                                     headers=["job_id", "status", "assets", "vulnerabilities"])
    return md


def sync_command(settings: ByobSettings, args: dict) -> CommandResults:
    dry_run = _as_bool(args.get("dry_run"))
    try:
        summary = run_sync(settings, dry_run=dry_run)
    except Exception as exc:
        if not dry_run:
            record_run(error=exc)
        raise
    if not dry_run:
        record_run(summary=summary)
    return CommandResults(
        outputs_prefix=f"{INTEGRATION_NAME}.Sync",
        outputs_key_field="started_at",
        outputs=summary,
        readable_output=build_summary_markdown(summary),
        raw_response=summary,
    )


def status_command(settings: ByobSettings) -> CommandResults:
    ctx = get_integration_context() or {}
    try:
        last_summary = json.loads(ctx.get("last_summary") or "{}")
    except (TypeError, ValueError):
        last_summary = {}
    last_success = ctx.get("last_success_ts")
    last_attempt = ctx.get("last_attempt_ts")
    status = {
        "last_status": ctx.get("last_status") or "never_run",
        "last_success": _iso(float(last_success)) if last_success else None,
        "last_attempt": _iso(float(last_attempt)) if last_attempt else None,
        "last_error": ctx.get("last_error") or None,
        "auth_method": settings.auth_method,
        "interval_hours": settings.interval_hours,
        "next_run_in_minutes": round(seconds_until_next_run(ctx, settings.interval_seconds, time.time()) / 60, 1),
    }
    readable = tableToMarkdown("BYOS Azure Defender status", status, headers=list(status))
    if last_summary:
        readable += "\n" + build_summary_markdown(last_summary)
    return CommandResults(
        outputs_prefix=f"{INTEGRATION_NAME}.Status",
        outputs={**status, "last_summary": last_summary},
        readable_output=readable,
        raw_response=ctx,
    )


""" MAIN """


def main() -> None:  # pragma: no cover - exercised through tests of the individual commands
    params = demisto.params()
    command = demisto.command()
    install_log_bridge(detailed=_as_bool(params.get("detailed_logging")))
    demisto.debug(f"{INTEGRATION_NAME}: command being called is {command}")
    try:
        handle_proxy()
        settings = parse_settings(params)
        BYOB_LOG.debug("Command %s: auth=%s, Cortex URL=%s, Cortex key ID=%s, interval=%sh, detailed logging=%s",
                       command, settings.auth_method, _cortex_base_url(settings.cortex),
                       settings.cortex.cortex_auth_id, settings.interval_hours, settings.detailed_logging)
        if command == "test-module":
            return_results(test_module(settings))
        elif command == "long-running-execution":
            long_running_loop(settings)
        elif command == "byob-azure-sync":
            return_results(sync_command(settings, demisto.args()))
        elif command == "byob-azure-status":
            return_results(status_command(settings))
        else:
            raise NotImplementedError(f"Command {command} is not implemented")
    except Exception as exc:
        if command == "long-running-execution":
            demisto.updateModuleHealth(f"{INTEGRATION_NAME} stopped: {exc}", is_error=True)
        return_error(f"Failed to execute {command} command.\nError:\n{exc}")


""" ENTRY POINT """

if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
