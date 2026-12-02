"""Tests for the XSIAM long-running integration (xsiam/ByobAzureDefender).

The integration expects ``demistomock`` and ``CommonServerPython`` to be
provided by the platform. Lightweight fakes are installed in sys.modules before
loading it; the end-to-end check against the real CommonServerPython inside the
demisto/python3 image is scripts/xsiam_container_smoke_check.py.
"""
import importlib.util
import json
import re
import sys
import time
import types
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import responses

from byob_core.models import Credentials
from tests.test_azure_collector import VM_RESOURCE_ID, FUNC_RESOURCE_ID, _cves, _row

REPO_ROOT = Path(__file__).resolve().parent.parent
INTEGRATION_PATH = REPO_ROOT / "xsiam" / "ByobAzureDefender" / "ByobAzureDefender.py"

TENANT = "tenant-guid"
SUB_A = "11111111-2222-3333-4444-555555555555"
SUB_B = "66666666-7777-8888-9999-000000000000"
TOKEN_URL = f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"
ARG_URL = "https://management.azure.com/providers/Microsoft.ResourceGraph/resources"
SUBS_URL = "https://management.azure.com/subscriptions"
CORTEX_FQDN = "api-tenant.xdr.us.paloaltonetworks.com"

# --- platform fakes ----------------------------------------------------------

INTEGRATION_CONTEXT: dict = {}


class _FakeCommandResults:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


def _fake_csp() -> types.ModuleType:
    csp = types.ModuleType("CommonServerPython")
    csp.CommandResults = _FakeCommandResults
    csp.tableToMarkdown = lambda name, t, headers=None, **_: f"### {name}\n{json.dumps(t, default=str)}"
    csp.get_integration_context = lambda: dict(INTEGRATION_CONTEXT)

    def set_integration_context(ctx):
        INTEGRATION_CONTEXT.clear()
        INTEGRATION_CONTEXT.update(ctx)

    csp.set_integration_context = set_integration_context
    csp.return_results = MagicMock()
    csp.return_error = MagicMock()
    csp.handle_proxy = MagicMock(return_value={})
    return csp


DEMISTO = MagicMock(name="demisto")


@pytest.fixture(scope="module")
def integration():
    saved = {k: sys.modules.get(k) for k in ("demistomock", "CommonServerPython", "CommonServerUserPython")}
    sys.modules["demistomock"] = DEMISTO
    sys.modules["CommonServerPython"] = _fake_csp()
    sys.modules["CommonServerUserPython"] = types.ModuleType("CommonServerUserPython")
    spec = importlib.util.spec_from_file_location("ByobAzureDefender", INTEGRATION_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    yield module
    for name, mod in saved.items():
        if mod is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = mod


@pytest.fixture(autouse=True)
def _reset_platform():
    INTEGRATION_CONTEXT.clear()
    DEMISTO.reset_mock()


def _params(**overrides) -> dict:
    params = {
        "auth_method": "Client Secret",
        "tenant_id": TENANT,
        "azure_credentials": {"identifier": "client-id", "password": "client-secret"},
        "subscription_ids": SUB_A,
        "management_group_id": "",
        "cortex_url": CORTEX_FQDN,
        "cortex_credentials": {"identifier": "42", "password": "cortex-key"},
        "sync_interval_hours": "6",
        "clamp_old_findings": False,
        "longRunning": True,
    }
    params.update(overrides)
    return params


def _token(rsps, expires_in=3600):
    rsps.add(responses.POST, TOKEN_URL, json={"access_token": "tok", "expires_in": expires_in})


def _arg_page(rsps, rows, skip_token=None, status=200):
    body = {"data": rows, "totalRecords": len(rows), "count": len(rows)}
    if skip_token:
        body["$skipToken"] = skip_token
    rsps.add(responses.POST, ARG_URL, json=body, status=status)


def _client(integration, sleep=lambda s: None):
    credential = integration.ClientSecretCredential(TENANT, "client-id", "client-secret")
    return integration.AzureRestClient(credential, sleep=sleep)


def _mi_client(integration, client_id="", sleep=lambda s: None):
    credential = integration.ManagedIdentityCredential(client_id, sleep=sleep)
    return integration.AzureRestClient(credential, sleep=sleep)


# --- settings ------------------------------------------------------------------

def test_parse_settings_maps_credentials_params(integration):
    s = integration.parse_settings(_params(subscription_ids=f"{SUB_A}, {SUB_B}\n"))
    assert s.auth_method == "Client Secret"
    assert (s.tenant_id, s.client_id, s.client_secret) == (TENANT, "client-id", "client-secret")
    assert s.subscriptions == [SUB_A, SUB_B]
    assert s.management_group == ""
    assert s.cortex.cortex_auth_id == "42"
    assert s.cortex.cortex_api_key == "cortex-key"
    assert s.cortex.cortex_fqdn == CORTEX_FQDN
    assert s.interval_seconds == 6 * 3600
    assert s.clamp_old_findings is False


def test_parse_settings_reports_every_missing_field_at_once(integration):
    with pytest.raises(ValueError) as exc:
        integration.parse_settings({"auth_method": "Client Secret"})
    msg = str(exc.value)
    for fragment in ("Tenant ID", "Client ID", "Management Group ID", "Cortex API URL", "API Key ID"):
        assert fragment in msg


def test_managed_identity_is_the_default_and_needs_no_app_registration(integration):
    params = _params(tenant_id="", azure_credentials={})
    del params["auth_method"]
    s = integration.parse_settings(params)
    assert s.auth_method == "Managed Identity"
    assert s.managed_identity_client_id == ""
    assert isinstance(integration.build_credential(s), integration.ManagedIdentityCredential)


def test_managed_identity_missing_fields_do_not_mention_app_registration(integration):
    with pytest.raises(ValueError) as exc:
        integration.parse_settings({"auth_method": "Managed Identity"})
    msg = str(exc.value)
    assert "Tenant ID" not in msg and "Client Secret" not in msg
    assert "Management Group ID" in msg


def test_user_assigned_identity_client_id_is_passed_through(integration):
    s = integration.parse_settings(_params(auth_method="managed identity", managed_identity_client_id=" mi-id "))
    assert s.auth_method == "Managed Identity"
    assert integration.build_credential(s)._client_id == "mi-id"


def test_client_secret_method_builds_client_secret_credential(integration):
    s = integration.parse_settings(_params())
    assert isinstance(integration.build_credential(s), integration.ClientSecretCredential)


def test_unknown_auth_method_is_rejected(integration):
    with pytest.raises(ValueError, match="Authentication method must be"):
        integration.parse_settings(_params(auth_method="Certificate"))


def test_management_group_takes_precedence_over_subscriptions(integration):
    s = integration.parse_settings(_params(management_group_id="mg-root", subscription_ids=SUB_A))
    assert s.management_group == "mg-root"
    assert s.subscriptions == []


@pytest.mark.parametrize("value", ["0.1", "abc", "-1"])
def test_invalid_interval_is_rejected(integration, value):
    with pytest.raises(ValueError, match="interval"):
        integration.parse_settings(_params(sync_interval_hours=value))


def test_blank_interval_defaults_to_six_hours(integration):
    assert integration.parse_settings(_params(sync_interval_hours="")).interval_hours == 6.0


def test_clamp_old_findings_accepts_string_true(integration):
    assert integration.parse_settings(_params(clamp_old_findings="true")).clamp_old_findings is True


# --- Azure REST client -------------------------------------------------------

@responses.activate
def test_query_resources_follows_skip_token_and_sends_scope(integration):
    _token(responses)
    _arg_page(responses, [{"id": "a"}], skip_token="page-2")
    _arg_page(responses, [{"id": "b"}])

    pages = list(_client(integration).query_resources("q", [SUB_A], []))

    assert pages == [[{"id": "a"}], [{"id": "b"}]]
    first = json.loads(responses.calls[1].request.body)
    second = json.loads(responses.calls[2].request.body)
    assert first["subscriptions"] == [SUB_A]
    assert "managementGroups" not in first
    assert "$skipToken" not in first["options"]
    assert second["options"]["$skipToken"] == "page-2"
    assert responses.calls[1].request.headers["Authorization"] == "Bearer tok"
    # token is cached across pages
    assert sum(1 for c in responses.calls if c.request.url == TOKEN_URL) == 1


@responses.activate
def test_query_resources_uses_management_group_scope(integration):
    _token(responses)
    _arg_page(responses, [])
    list(_client(integration).query_resources("q", [], ["mg-root"]))
    body = json.loads(responses.calls[1].request.body)
    assert body["managementGroups"] == ["mg-root"]
    assert "subscriptions" not in body


@responses.activate
def test_throttled_request_is_retried_with_retry_after(integration):
    _token(responses)
    responses.add(responses.POST, ARG_URL, status=429, headers={"Retry-After": "7"}, json={})
    _arg_page(responses, [{"id": "a"}])
    slept = []
    client = _client(integration, sleep=slept.append)

    assert list(client.query_resources("q", [SUB_A], [])) == [[{"id": "a"}]]
    assert slept == [7]


@responses.activate
def test_forbidden_error_explains_required_role(integration):
    _token(responses)
    responses.add(responses.POST, ARG_URL, status=403,
                  json={"error": {"code": "AuthorizationFailed", "message": "no access"}})
    with pytest.raises(RuntimeError, match="Security Reader") as exc:
        list(_client(integration).query_resources("q", [SUB_A], []))
    assert "AuthorizationFailed: no access" in str(exc.value)
    assert "app registration" in str(exc.value)


@responses.activate
def test_bad_client_secret_gives_clear_auth_error(integration):
    responses.add(responses.POST, TOKEN_URL, status=401,
                  json={"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret"})
    with pytest.raises(RuntimeError, match="Azure authentication failed.*AADSTS7000215"):
        _client(integration).access_token()


# --- managed identity (IMDS) ---------------------------------------------------

IMDS_URL = "http://169.254.169.254/metadata/identity/oauth2/token"


def _imds_token(rsps, status=200, **kwargs):
    body = kwargs.pop("json", {"access_token": "mi-tok", "expires_in": "86399", "token_type": "Bearer"})
    rsps.add(responses.GET, IMDS_URL, status=status, json=body, **kwargs)


@responses.activate
def test_managed_identity_token_request_and_use(integration):
    _imds_token(responses)
    _arg_page(responses, [{"id": "a"}])

    pages = list(_mi_client(integration).query_resources("q", [SUB_A], []))

    assert pages == [[{"id": "a"}]]
    imds = responses.calls[0].request
    assert imds.headers["Metadata"] == "true"
    assert "api-version=2018-02-01" in imds.url
    assert "resource=https%3A%2F%2Fmanagement.azure.com%2F" in imds.url
    assert "client_id" not in imds.url  # system-assigned
    assert responses.calls[1].request.headers["Authorization"] == "Bearer mi-tok"


@responses.activate
def test_managed_identity_string_expires_in_is_cached(integration):
    _imds_token(responses)
    client = _mi_client(integration)
    assert client.access_token() == "mi-tok"
    assert client.access_token() == "mi-tok"
    assert len(responses.calls) == 1


@responses.activate
def test_user_assigned_identity_sends_client_id(integration):
    _imds_token(responses)
    _mi_client(integration, client_id="mi-client").access_token()
    assert "client_id=mi-client" in responses.calls[0].request.url


@responses.activate
def test_imds_transient_errors_are_retried(integration):
    _imds_token(responses, status=503, json={})
    _imds_token(responses)
    slept = []
    assert _mi_client(integration, sleep=slept.append).access_token() == "mi-tok"
    assert len(slept) == 1


@responses.activate
def test_imds_unreachable_explains_engine_requirement(integration):
    import requests

    responses.add(responses.GET, IMDS_URL, body=requests.ConnectionError("no route to host"))
    with pytest.raises(RuntimeError, match="XSIAM engine hosted on an Azure VM"):
        _mi_client(integration).access_token()


@responses.activate
def test_imds_without_identity_explains_how_to_enable_it(integration):
    _imds_token(responses, status=400,
                json={"error": "invalid_request", "error_description": "Identity not found"})
    with pytest.raises(RuntimeError, match="system-assigned managed identity enabled") as exc:
        _mi_client(integration).access_token()
    assert "Identity not found" in str(exc.value)


@responses.activate
def test_imds_with_wrong_user_assigned_id_names_it(integration):
    _imds_token(responses, status=400,
                json={"error": "invalid_request", "error_description": "Identity not found"})
    with pytest.raises(RuntimeError, match="client ID wrong-id"):
        _mi_client(integration, client_id="wrong-id").access_token()


def test_imds_session_ignores_proxy_environment(integration):
    assert integration.ManagedIdentityCredential()._session.trust_env is False


@responses.activate
def test_forbidden_with_managed_identity_names_the_vm_identity(integration):
    _imds_token(responses)
    responses.add(responses.POST, ARG_URL, status=403,
                  json={"error": {"code": "AuthorizationFailed", "message": "no access"}})
    with pytest.raises(RuntimeError, match="engine VM's managed identity the 'Security Reader' role"):
        list(_mi_client(integration).query_resources("q", [SUB_A], []))


@responses.activate
def test_subscription_names_are_resolved_across_pages(integration):
    _token(responses)
    responses.add(responses.GET, SUBS_URL, json={
        "value": [{"displayName": "Prod", "subscriptionId": SUB_A}],
        "nextLink": f"{SUBS_URL}?page=2",
    })
    responses.add(responses.GET, f"{SUBS_URL}?page=2", json={
        "value": [{"displayName": "Dev", "subscriptionId": SUB_B}],
    })
    assert _client(integration).resolve_subscriptions(["Dev", SUB_A, "Prod"]) == [SUB_B, SUB_A, SUB_A]


@responses.activate
def test_unknown_subscription_name_lists_visible_ones(integration):
    _token(responses)
    responses.add(responses.GET, SUBS_URL, json={"value": [{"displayName": "Prod", "subscriptionId": SUB_A}]})
    with pytest.raises(ValueError, match=r"'Nope'.*\['Prod'\]"):
        _client(integration).resolve_subscriptions(["Nope"])


def test_guid_subscriptions_skip_the_lookup(integration):
    client = _client(integration)
    client._session = MagicMock()
    assert client.resolve_subscriptions([SUB_A]) == [SUB_A]
    client._session.request.assert_not_called()


# --- pipeline ------------------------------------------------------------------

class _FakeAzure:
    def __init__(self, pages):
        self.pages = pages
        self.queries = []

    def resolve_subscriptions(self, subs):
        return subs

    def query_resources(self, query, subscriptions, management_groups):
        self.queries.append((query, subscriptions, management_groups))
        yield from self.pages


def _recent_iso() -> str:
    """A timestamp inside the normalizer's 30-day window, so assets are not dropped as stale."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 3600))


def _rows():
    recent = _recent_iso()
    return [
        _row(cves_details=_cves(("CVE-2025-0001", "High", ""), ("CVE-2025-0002", "Low", "")),
             status_change=recent, first_eval=recent),
        _row(resource_id=FUNC_RESOURCE_ID, resource_name="func", resource_type="microsoft.web/sites",
             cves_details=_cves(("CVE-2025-0003", "Critical", "1.2")), status_change=recent, first_eval=recent),
        _row(cves_details=False),  # no CVEs -> ignored
    ]


def test_collect_uses_shared_parser_and_base_query(integration):
    from byob_core.collectors import azure_defender

    settings = integration.parse_settings(_params())
    fake = _FakeAzure([_rows()[:1], _rows()[1:]])
    findings = integration.collect_azure_findings(fake, settings)

    assert sorted(f.cve_id for f in findings) == ["CVE-2025-0001", "CVE-2025-0002", "CVE-2025-0003"]
    assert {f.asset_id for f in findings} == {VM_RESOURCE_ID, FUNC_RESOURCE_ID}
    assert fake.queries == [(azure_defender._BASE_QUERY, [SUB_A], [])]


def test_run_sync_dry_run_does_not_submit(integration):
    settings = integration.parse_settings(_params())
    submit = MagicMock()
    summary = integration.run_sync(settings, client=_FakeAzure([_rows()]), dry_run=True, submit=submit)

    submit.assert_not_called()
    assert summary["status"] == "dry_run"
    assert (summary["findings"], summary["assets"], summary["vulnerabilities"], summary["batches"]) == (3, 2, 3, 1)
    assert summary["jobs"] == []


def test_run_sync_submits_normalized_batches(integration):
    settings = integration.parse_settings(_params())
    jobs = [{"job_id": "job-1", "status": "SUBMITTED", "assets": 2, "vulnerabilities": 3}]
    submit = MagicMock(return_value=jobs)
    summary = integration.run_sync(settings, client=_FakeAzure([_rows()]), submit=submit)

    submit.assert_called_once()
    batches, creds = submit.call_args.args
    assert batches[0]["vendor"] == "Microsoft" and batches[0]["product"] == "DefenderForCloud"
    assert creds is settings.cortex
    assert summary["status"] == "success"
    assert summary["jobs"] == jobs
    json.dumps(summary)  # must be storable in the integration context


def test_run_sync_breaks_assets_down_by_type(integration):
    """Counts come from what is sent to Cortex, grouped on the resource_type: tag."""
    settings = integration.parse_settings(_params())
    summary = integration.run_sync(settings, client=_FakeAzure([_rows()]), dry_run=True)
    assert summary["assets_by_type"] == [
        {"resource_type": "app_service", "assets": 1, "vulnerabilities": 1},
        {"resource_type": "virtual_machine", "assets": 1, "vulnerabilities": 2},
    ]
    assert sum(r["assets"] for r in summary["assets_by_type"]) == summary["assets"]
    assert sum(r["vulnerabilities"] for r in summary["assets_by_type"]) == summary["vulnerabilities"]
    json.dumps(summary)  # must be storable in the integration context


def test_assets_by_type_sorted_by_asset_count_then_name(integration):
    def asset(rtype, n_vulns):
        return {"origin_tags": [f"resource_type:{rtype}"], "vulnerabilities": [{}] * n_vulns}
    batches = [{"assets": [asset("vm_scale_set", 1), asset("k8s_container", 3)]},
               {"assets": [asset("k8s_container", 2), asset("app_service", 5)]}]
    assert integration._assets_by_type(batches) == [
        {"resource_type": "k8s_container", "assets": 2, "vulnerabilities": 5},
        {"resource_type": "app_service", "assets": 1, "vulnerabilities": 5},
        {"resource_type": "vm_scale_set", "assets": 1, "vulnerabilities": 1},
    ]


def test_assets_without_a_type_tag_are_counted_as_unknown(integration):
    batches = [{"assets": [{"origin_tags": ["cloud:azure"], "vulnerabilities": [{}]}]}]
    assert integration._assets_by_type(batches) == [
        {"resource_type": "unknown", "assets": 1, "vulnerabilities": 1},
    ]


def test_summary_markdown_shows_type_breakdown_with_total(integration):
    summary = {
        "status": "success", "assets": 3, "vulnerabilities": 7,
        "assets_by_type": [
            {"resource_type": "k8s_container", "assets": 2, "vulnerabilities": 5},
            {"resource_type": "virtual_machine", "assets": 1, "vulnerabilities": 2},
        ],
    }
    md = integration.build_summary_markdown(summary)
    assert "Assets by type" in md
    assert "k8s_container" in md and "virtual_machine" in md
    assert '{"resource_type": "Total", "assets": 3, "vulnerabilities": 7}' in md


def test_summary_markdown_without_breakdown_still_renders(integration):
    """Summaries stored by an older version have no assets_by_type."""
    md = integration.build_summary_markdown({"status": "success", "assets": 1})
    assert "Assets by type" not in md


def test_run_sync_logs_type_breakdown(integration, caplog):
    with caplog.at_level("INFO", logger="byob_core"):
        integration.run_sync(integration.parse_settings(_params()), client=_FakeAzure([_rows()]), dry_run=True)
    assert "Assets by type" in caplog.text
    assert "virtual_machine" in caplog.text and "app_service" in caplog.text


def test_run_sync_pushes_through_push_batches_by_default(integration, monkeypatch):
    calls = []
    monkeypatch.setattr(integration, "push_batches", lambda batches, creds: calls.append(batches) or [])
    integration.run_sync(integration.parse_settings(_params()), client=_FakeAzure([_rows()]))
    assert len(calls) == 1


def test_collection_failure_never_reaches_cortex(integration, monkeypatch):
    class BrokenAzure(_FakeAzure):
        def query_resources(self, *args):
            raise RuntimeError("Azure down")
            yield  # pragma: no cover

    pushed = []
    monkeypatch.setattr(integration, "push_batches", lambda *a: pushed.append(a) or [])
    with pytest.raises(RuntimeError, match="Azure down"):
        integration.run_sync(integration.parse_settings(_params()), client=BrokenAzure([]))
    assert pushed == []


# --- push_batches: the only caller of the BYOS endpoint ---------------------------

SUBMIT_URL = f"https://{CORTEX_FQDN}/public_api/vulnerability-management/v1/external-scans/assets"
CREDS = Credentials(cortex_api_key="secret-api-key-value", cortex_auth_id="42", cortex_fqdn=CORTEX_FQDN)


def _batch(n_assets=1, vulns_per_asset=2):
    return {
        "vendor": "Microsoft",
        "product": "DefenderForCloud",
        "assets": [
            {"origin_asset_id": f"asset-{i}", "vulnerabilities": [{"vulnerability_id": f"CVE-{i}-{j}"}
                                                                  for j in range(vulns_per_asset)]}
            for i in range(n_assets)
        ],
    }


@responses.activate
def test_push_batches_posts_each_batch_exactly_once(integration):
    responses.add(responses.POST, SUBMIT_URL, json={"job_id": "j1", "assets_count": 1, "vulnerabilities_count": 2})
    responses.add(responses.POST, SUBMIT_URL, json={"job_id": "j2", "assets_count": 2, "vulnerabilities_count": 2})

    jobs = integration.push_batches([_batch(), _batch(n_assets=2, vulns_per_asset=1)], CREDS)

    assert [(c.request.method, c.request.url) for c in responses.calls] == [("POST", SUBMIT_URL)] * 2
    assert json.loads(responses.calls[0].request.body) == _batch()
    assert responses.calls[0].request.headers["Authorization"] == "secret-api-key-value"
    assert responses.calls[0].request.headers["x-xdr-auth-id"] == "42"
    assert jobs == [
        {"job_id": "j1", "status": "SUBMITTED", "assets": 1, "vulnerabilities": 2},
        {"job_id": "j2", "status": "SUBMITTED", "assets": 2, "vulnerabilities": 2},
    ]


@pytest.mark.parametrize("status", [403, 429, 500, 503])
@responses.activate
def test_push_batches_does_not_retry_and_stops_at_first_failure(integration, status):
    responses.add(responses.POST, SUBMIT_URL, status=status,
                  json={"detail": "URL Forbidden. You do not have permissions to access this resource"})
    with pytest.raises(integration.CortexPushError) as exc:
        integration.push_batches([_batch(), _batch()], CREDS)
    assert len(responses.calls) == 1  # no retry, and batch 2 is never sent
    msg = str(exc.value)
    assert f"returned HTTP {status}" in msg and "batch 1/2" in msg and SUBMIT_URL in msg
    assert "URL Forbidden" in msg  # Cortex's own response is in the error


@responses.activate
def test_push_403_explains_the_permission_problem(integration):
    responses.add(responses.POST, SUBMIT_URL, status=403, json={"detail": "URL Forbidden"})
    with pytest.raises(integration.CortexPushError, match="Vulnerability Management permission"):
        integration.push_batches([_batch()], CREDS)


@responses.activate
def test_push_never_calls_the_job_status_endpoint(integration):
    responses.add(responses.POST, SUBMIT_URL, json={"job_id": "j1"})
    integration.push_batches([_batch()], CREDS)
    assert not any("/jobs/" in c.request.url for c in responses.calls)
    assert all(c.request.method == "POST" for c in responses.calls)


@responses.activate
def test_push_connection_error_is_reported_once(integration):
    import requests

    responses.add(responses.POST, SUBMIT_URL, body=requests.ConnectionError("connection reset"))
    with pytest.raises(integration.CortexPushError, match="failed before Cortex responded.*connection reset"):
        integration.push_batches([_batch()], CREDS)
    assert len(responses.calls) == 1


@responses.activate
def test_push_success_without_job_id_is_logged_not_fatal(integration, caplog):
    responses.add(responses.POST, SUBMIT_URL, body="", status=200)
    with caplog.at_level("WARNING", logger="byob_core"):
        jobs = integration.push_batches([_batch()], CREDS)
    assert jobs[0]["job_id"] is None
    assert "returned no job_id" in caplog.text


@responses.activate
def test_detailed_logging_records_request_and_response_without_the_key(integration, caplog):
    responses.add(responses.POST, SUBMIT_URL, status=403, json={"detail": "URL Forbidden"},
                  headers={"x-request-id": "abc-123"})
    with caplog.at_level("DEBUG", logger="byob_core"):
        with pytest.raises(integration.CortexPushError):
            integration.push_batches([_batch()], CREDS)
    log = caplog.text
    assert "POST batch 1/1" in log and "1 asset(s), 2 vulnerability(ies)" in log
    assert "Cortex request headers" in log and "<redacted, 20 chars>" in log
    assert "Cortex request body (first" in log and "CVE-0-0" in log
    assert "Cortex response: HTTP 403" in log and "abc-123" in log
    assert "URL Forbidden" in log
    assert "secret-api-key-value" not in log


def test_redacted_headers_hide_only_the_key(integration):
    out = integration._redacted_headers({"Authorization": "abcd", "x-xdr-auth-id": "42"})
    assert out == {"Authorization": "<redacted, 4 chars>", "x-xdr-auth-id": "42"}


def test_run_sync_with_no_findings_skips_normalize_and_submit(integration):
    settings = integration.parse_settings(_params())
    submit = MagicMock()
    summary = integration.run_sync(settings, client=_FakeAzure([[]]), submit=submit)
    submit.assert_not_called()
    assert (summary["findings"], summary["batches"]) == (0, 0)


# --- scheduling / long-running loop -----------------------------------------

def test_seconds_until_next_run(integration):
    assert integration.seconds_until_next_run({}, 3600, now=1000) == 0
    assert integration.seconds_until_next_run({"last_success_ts": 1000}, 3600, now=1600) == 3000
    assert integration.seconds_until_next_run({"last_success_ts": 1000}, 3600, now=9999) == 0
    assert integration.seconds_until_next_run({"last_success_ts": "junk"}, 3600, now=1) == 0


def _loop(integration, run_sync, now=10_000.0, iterations=1):
    settings = integration.parse_settings(_params(sync_interval_hours="1"))
    slept = []
    original = integration.run_sync
    integration.run_sync = run_sync
    try:
        integration.long_running_loop(settings, sleep=slept.append, clock=lambda: now,
                                      client_factory=lambda s: "client", max_iterations=iterations)
    finally:
        integration.run_sync = original
    return slept


def test_loop_syncs_immediately_on_first_start_and_records_success(integration):
    summary = {"finished_at": "t", "assets": 2, "vulnerabilities": 3, "batches": 1}
    run_sync = MagicMock(return_value=summary)
    slept = _loop(integration, run_sync)

    assert slept == []
    run_sync.assert_called_once()
    assert run_sync.call_args.kwargs["client"] == "client"
    assert INTEGRATION_CONTEXT["last_status"] == "success"
    assert INTEGRATION_CONTEXT["last_success_ts"] == 10_000.0
    assert json.loads(INTEGRATION_CONTEXT["last_summary"]) == summary
    msg = DEMISTO.updateModuleHealth.call_args.args[0]
    assert "2 asset(s)" in msg and "3 vulnerability(ies)" in msg


def test_loop_waits_out_the_interval_after_a_restart(integration):
    INTEGRATION_CONTEXT["last_success_ts"] = 10_000.0 - 600  # synced 10 minutes ago, interval 1h
    run_sync = MagicMock(return_value={"finished_at": "t", "assets": 0, "vulnerabilities": 0, "batches": 0})
    slept = _loop(integration, run_sync)
    assert slept == [3000.0]


def test_loop_survives_a_failed_sync_and_backs_off(integration):
    INTEGRATION_CONTEXT["last_success_ts"] = 1.0
    run_sync = MagicMock(side_effect=RuntimeError("Azure down"))
    slept = _loop(integration, run_sync, iterations=2)

    assert run_sync.call_count == 2
    assert slept == [integration.FAILURE_RETRY_SECONDS] * 2
    assert INTEGRATION_CONTEXT["last_status"] == "error"
    assert INTEGRATION_CONTEXT["last_error"] == "Azure down"
    assert INTEGRATION_CONTEXT["last_success_ts"] == 1.0  # a failure never moves the schedule anchor
    assert DEMISTO.updateModuleHealth.call_args.kwargs == {"is_error": True}


# --- commands --------------------------------------------------------------------

def test_sync_command_dry_run_does_not_touch_schedule(integration):
    settings = integration.parse_settings(_params())
    original = integration.run_sync
    integration.run_sync = lambda s, dry_run=False: {"status": "dry_run", "dry_run": dry_run, "jobs": []}
    try:
        result = integration.sync_command(settings, {"dry_run": "true"})
    finally:
        integration.run_sync = original
    assert result.outputs_prefix == "ByobAzureDefender.Sync"
    assert "dry run" in result.readable_output
    assert INTEGRATION_CONTEXT == {}


def test_sync_command_failure_is_recorded_and_reraised(integration):
    settings = integration.parse_settings(_params())
    original = integration.run_sync

    def boom(s, dry_run=False):
        raise RuntimeError("boom")

    integration.run_sync = boom
    try:
        with pytest.raises(RuntimeError, match="boom"):
            integration.sync_command(settings, {})
    finally:
        integration.run_sync = original
    assert INTEGRATION_CONTEXT["last_status"] == "error"


def test_status_command_before_first_run(integration):
    result = integration.status_command(integration.parse_settings(_params()))
    assert result.outputs["last_status"] == "never_run"
    assert result.outputs["next_run_in_minutes"] == 0


def test_status_command_after_success(integration):
    integration.record_run(summary={"status": "success", "assets": 5, "jobs": []}, now=1_700_000_000.0)
    result = integration.status_command(integration.parse_settings(_params()))
    assert result.outputs["last_status"] == "success"
    assert result.outputs["last_success"] == "2023-11-14T22:13:20Z"
    assert result.outputs["last_summary"]["assets"] == 5


HEALTHCHECK_URL = f"https://{CORTEX_FQDN}/public_api/v1/healthcheck"
GET_DATASETS_URL = f"https://{CORTEX_FQDN}/public_api/v1/xql/get_datasets"


def _cortex_ok(rsps):
    rsps.add(responses.GET, HEALTHCHECK_URL, json={"status": "available"})
    rsps.add(responses.POST, GET_DATASETS_URL, json={"reply": [{"Dataset Name": "xdr_data", "Type": "SYSTEM"}]})


@responses.activate
def test_check_cortex_auth_calls_healthcheck_then_get_datasets(integration):
    _cortex_ok(responses)
    integration.check_cortex_auth(integration.parse_settings(_params(cortex_url=f"https://{CORTEX_FQDN}/")).cortex)

    assert [(c.request.method, c.request.url) for c in responses.calls] == [
        ("GET", HEALTHCHECK_URL),
        ("POST", GET_DATASETS_URL),
    ]
    datasets = responses.calls[1].request
    assert datasets.headers["Authorization"] == "cortex-key"
    assert datasets.headers["x-xdr-auth-id"] == "42"
    assert json.loads(datasets.body) == {}
    # Neither check touches the BYOS endpoints, so a Test never submits data.
    assert not any("vulnerability-management" in c.request.url for c in responses.calls)


@responses.activate
def test_check_cortex_auth_rejects_bad_key(integration):
    responses.add(responses.GET, HEALTHCHECK_URL, json={"status": "available"})
    responses.add(responses.POST, GET_DATASETS_URL, status=401, json={"detail": "Public API request unauthorized"})
    with pytest.raises(RuntimeError, match="rejected the API key.*get_datasets.*Standard key"):
        integration.check_cortex_auth(integration.parse_settings(_params()).cortex)


@pytest.mark.parametrize("status", [403, 404, 500])
@responses.activate
def test_check_cortex_auth_fails_on_any_non_200_with_url_and_body(integration, status):
    responses.add(responses.GET, HEALTHCHECK_URL, json={"status": "available"})
    responses.add(responses.POST, GET_DATASETS_URL, status=status, body="nope")
    with pytest.raises(RuntimeError) as exc:
        integration.check_cortex_auth(integration.parse_settings(_params()).cortex)
    assert f"returned HTTP {status}" in str(exc.value)
    assert GET_DATASETS_URL in str(exc.value) and "nope" in str(exc.value)


@responses.activate
def test_check_cortex_auth_stops_when_healthcheck_fails(integration):
    responses.add(responses.GET, HEALTHCHECK_URL, status=503)
    with pytest.raises(RuntimeError, match="healthcheck returned HTTP 503"):
        integration.check_cortex_auth(integration.parse_settings(_params()).cortex)
    assert len(responses.calls) == 1


@responses.activate
def test_check_cortex_auth_unreachable_host_points_at_url(integration):
    import requests

    responses.add(responses.GET, HEALTHCHECK_URL, body=requests.ConnectionError("Name or service not known"))
    with pytest.raises(RuntimeError, match="Could not reach the Cortex API.*Check the Cortex API URL"):
        integration.check_cortex_auth(integration.parse_settings(_params()).cortex)


@responses.activate
def test_test_module_checks_azure_then_cortex(integration):
    _token(responses)
    _arg_page(responses, [])
    _cortex_ok(responses)
    assert integration.test_module(integration.parse_settings(_params()), client=_client(integration)) == "ok"
    assert "| limit 1" in json.loads(responses.calls[1].request.body)["query"]
    assert [c.request.url for c in responses.calls[2:]] == [HEALTHCHECK_URL, GET_DATASETS_URL]


def test_log_bridge_routes_byob_core_logs_to_server_log(integration):
    import logging

    integration.install_log_bridge()
    integration.install_log_bridge()  # idempotent
    log = logging.getLogger("byob_core.normalizer")
    log.info("hello")
    log.error("bad")
    log.debug("hidden")
    DEMISTO.info.assert_called_once()
    assert "hello" in DEMISTO.info.call_args.args[0]
    DEMISTO.error.assert_called_once()
    DEMISTO.debug.assert_not_called()
    handlers = logging.getLogger("byob_core").handlers
    assert sum(isinstance(h, integration.ByobDemistoLogHandler) for h in handlers) == 1


def test_detailed_logging_writes_debug_lines_at_info_level(integration):
    import logging

    try:
        integration.install_log_bridge(detailed=True)
        logging.getLogger("byob_core.xsiam").debug("request detail")
        DEMISTO.info.assert_called_once()
        assert "request detail" in DEMISTO.info.call_args.args[0]
        assert "DEBUG" in DEMISTO.info.call_args.args[0]
        DEMISTO.debug.assert_not_called()
    finally:
        integration.install_log_bridge()  # back to normal for other tests
    DEMISTO.reset_mock()
    logging.getLogger("byob_core.xsiam").debug("quiet again")
    DEMISTO.info.assert_not_called()


def test_log_bridge_replaces_handlers_left_by_an_earlier_run(integration):
    """Reproduces the 'name logging is not defined' failure from a reused XSIAM container.

    A handler from an earlier run of the script is still attached to the process-wide logger,
    but that run's globals are gone, so its emit() raises NameError.
    """
    import logging

    class StaleHandler(logging.Handler):
        def emit(self, record):
            raise NameError("name 'logging' is not defined")

    stale = StaleHandler()
    setattr(stale, integration.LOG_BRIDGE_MARKER, True)
    root = logging.getLogger("byob_core")
    root.addHandler(stale)
    try:
        integration.install_log_bridge(detailed=True)
        assert stale not in root.handlers
        assert sum(getattr(h, integration.LOG_BRIDGE_MARKER, False) for h in root.handlers) == 1
        logging.getLogger("byob_core.xsiam").debug("works after a reused container")  # must not raise
        assert "works after a reused container" in DEMISTO.info.call_args.args[0]
    finally:
        root.removeHandler(stale)
        integration.install_log_bridge()


def test_log_bridge_removes_unmarked_handlers_from_an_older_build(integration):
    """The previous build's handler had no marker attribute; it must still be removed."""
    import logging

    class ByobDemistoLogHandler(logging.Handler):  # same class name as the old build, no marker
        def emit(self, record):
            raise NameError("name 'logging' is not defined")

    old_build = ByobDemistoLogHandler()
    unrelated = logging.NullHandler()
    root = logging.getLogger("byob_core")
    root.addHandler(old_build)
    root.addHandler(unrelated)
    try:
        integration.install_log_bridge(detailed=True)
        assert old_build not in root.handlers
        assert unrelated in root.handlers  # handlers that aren't ours are left alone
        logging.getLogger("byob_core.xsiam").debug("old build gone")  # must not raise
    finally:
        root.removeHandler(old_build)
        root.removeHandler(unrelated)
        integration.install_log_bridge()


def test_log_handler_never_raises(integration):
    import logging

    handler = integration.ByobDemistoLogHandler()
    handler._server_log = MagicMock(info=MagicMock(side_effect=RuntimeError("server log unavailable")))
    handler.emit(logging.LogRecord("byob_core.x", logging.INFO, __file__, 1, "msg", None, None))  # must not raise


def test_log_handler_does_not_need_module_globals_after_creation(integration):
    """emit() must work even if the module namespace that created the handler has been cleared."""
    import logging

    handler = integration.ByobDemistoLogHandler(detailed=True)
    server_log = MagicMock()
    handler._server_log = server_log
    saved = dict(integration.__dict__)
    try:
        for name in ("logging", "demisto"):
            integration.__dict__.pop(name, None)
        handler.emit(logging.LogRecord("byob_core.x", logging.ERROR, __file__, 1, "boom", None, None))
        handler.emit(logging.LogRecord("byob_core.x", logging.DEBUG, __file__, 1, "detail", None, None))
    finally:
        integration.__dict__.update(saved)
    server_log.error.assert_called_once()
    server_log.info.assert_called_once()


def test_detailed_logging_param_is_parsed(integration):
    assert integration.parse_settings(_params()).detailed_logging is False
    assert integration.parse_settings(_params(detailed_logging="true")).detailed_logging is True
