#!/usr/bin/env python3
"""Smoke-test the built XSIAM integration the way the platform runs it.

Runs inside the stock demisto/python3 image (no Azure SDK, no tenacity, no
byob_core) with the real CommonServerPython source prepended to the unified
script in one namespace, exactly like XSIAM does. No network calls are made:
Azure is replaced with a canned Resource Graph page and nothing is pushed.

    python3 scripts/build_xsiam_integration.py
    C=https://raw.githubusercontent.com/demisto/content/master
    mkdir -p /tmp/csp && touch /tmp/csp/CommonServerUserPython.py
    curl -sLo /tmp/csp/CommonServerPython.py    $C/Packs/Base/Scripts/CommonServerPython/CommonServerPython.py
    curl -sLo /tmp/csp/demistomock.py           $C/Tests/demistomock/demistomock.py
    curl -sLo /tmp/csp/DemistoClassApiModule.py $C/Packs/ApiModules/Scripts/DemistoClassApiModule/DemistoClassApiModule.py
    docker run --rm -v "$PWD":/repo:ro -v /tmp/csp:/csp:ro -w /repo \
      demisto/python3:<tag> python /repo/scripts/xsiam_container_smoke_check.py

Without Docker, use a clean Python 3.12 venv holding only the image's packages
(requests, pyyaml, dateparser, python-dateutil, setuptools — CommonServerPython
imports distutils) and set BYOB_CSP_DIR=/tmp/csp.

Exits non-zero on the first failed check.
"""
import json
import os
import sys
import time

import yaml

CSP_DIR = os.environ.get("BYOB_CSP_DIR", "/csp")
UNIFIED = "dist/integration-ByobAzureDefender.yml"

sys.path.insert(0, CSP_DIR)
import demistomock as demisto  # noqa: E402  (from the mounted CSP dir)


def check(condition, message):
    if not condition:
        print(f"FAIL: {message}")
        sys.exit(1)
    print(f"ok   {message}")


try:
    import tenacity  # noqa: F401
    check(False, "image must not ship tenacity (otherwise the shim is not exercised)")
except ImportError:
    check(True, "image has no tenacity -> shim will be used")
try:
    import azure  # noqa: F401
    check(False, "image must not ship the Azure SDK")
except ImportError:
    check(True, "image has no Azure SDK")

unified = yaml.safe_load(open(UNIFIED))
csp_source = open(f"{CSP_DIR}/CommonServerPython.py").read()
namespace = {"__name__": "byob_smoke"}  # not __main__, so main() does not auto-run
exec(compile(csp_source + "\n" + unified["script"]["script"], "integration", "exec"), namespace)
check(True, "CommonServerPython + unified script execute in one namespace")

# CSP globals the integration must not have rebound
import datetime as _dt_mod  # noqa: E402

check(namespace["datetime"] is _dt_mod.datetime, "CSP 'datetime' global is intact")
check(callable(namespace["retry"]) and namespace["retry"].__module__ == "byob_smoke", "CSP 'retry' global is intact")
check(namespace["logger"].__module__ == "byob_smoke", "CSP 'logger' global is intact")
check(sys.modules["tenacity"].__file__.startswith("<byob-bundle>"), "tenacity shim registered")
check(sys.modules["byob_core.normalizer"].__file__.startswith("<byob-bundle>"), "byob_core embedded")

params = {
    "auth_method": "Client Secret",
    "tenant_id": "tenant",
    "azure_credentials": {"identifier": "client", "password": "secret"},
    "subscription_ids": "11111111-2222-3333-4444-555555555555",
    "cortex_url": "api-tenant.xdr.us.paloaltonetworks.com",
    "cortex_credentials": {"identifier": "42", "password": "key"},
    "sync_interval_hours": "6",
}
settings = namespace["parse_settings"](params)
check(settings.interval_seconds == 21600, "parse_settings with real CSP")
mi_settings = namespace["parse_settings"]({k: v for k, v in params.items()
                                           if k not in ("auth_method", "tenant_id", "azure_credentials")})
mi_credential = namespace["build_credential"](mi_settings)
check(mi_settings.auth_method == "Managed Identity" and type(mi_credential).__name__ == "ManagedIdentityCredential"
      and mi_credential._session.trust_env is False,
      "Managed Identity is the default and its IMDS session bypasses the proxy")

recent = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 3600))
vm = "/subscriptions/11111111-2222-3333-4444-555555555555/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1"
row = {
    "id": f"{vm}/providers/Microsoft.Security/assessments/a1",
    "name": "a1",
    "properties": {
        "displayName": "Update openssl",
        "status": {"code": "Unhealthy", "statusChangeDate": recent},
        "metadata": {"severity": "High", "description": "openssl"},
        "resourceDetails": {"Id": vm, "ResourceName": "vm1",
                            "ResourceType": "Microsoft.Compute/virtualMachines", "Source": "Azure"},
        "additionalData": {"SoftwareName": "openssl", "MaxCvssScore": "9.8",
                           "CvesDetails": json.dumps([{"CveId": "CVE-2024-0001", "Severity": "Critical"},
                                                      {"CveId": "CVE-2024-0002", "Severity": "High"}])},
    },
}


class FakeAzure:
    def resolve_subscriptions(self, subs):
        return subs

    def query_resources(self, query, subscriptions, management_groups):
        yield [row]


summary = namespace["run_sync"](settings, client=FakeAzure(), dry_run=True)
check((summary["findings"], summary["assets"], summary["vulnerabilities"], summary["batches"]) == (2, 1, 2, 1),
      f"dry-run pipeline: {summary['findings']} findings -> {summary['assets']} asset / {summary['batches']} batch")

pushed = []
namespace["byob_cortex"].requests.post = lambda url, json=None, headers=None, timeout=None: pushed.append(
    (url, json, headers))
namespace["record_run"](summary=summary)
result = namespace["status_command"](settings)
check(type(result).__name__ == "CommandResults" and result.outputs["last_status"] == "success",
      "status_command builds real CommandResults from demistomock integration context")
check("BYOS Azure Defender status" in result.readable_output, "real tableToMarkdown output")
check(pushed == [], "nothing was pushed")

# Full main() dispatch through the real return_results.
demisto.params = lambda: params
demisto.command = lambda: "byob-azure-status"
demisto.args = lambda: {}
captured = []
demisto.results = captured.append
namespace["main"]()
check(captured and "Status" in json.dumps(captured[0].get("EntryContext", {})), "main() dispatches byob-azure-status")

demisto.command = lambda: "no-such-command"
errors = []
demisto.results = errors.append
try:
    namespace["main"]()
except SystemExit:
    pass
check(errors and "not implemented" in str(errors[0].get("Contents", "")), "unknown command returns a clean error")

# XSIAM can reuse one Python process for several commands. Loggers are process-wide, so a log
# handler from an earlier run outlives that run's globals. Run the script again in fresh globals,
# with detailed logging on, after clearing the old globals the way a finished run's are discarded.
code = compile(csp_source + "\n" + unified["script"]["script"], "integration", "exec")
import logging  # noqa: E402


class ByobDemistoLogHandler(logging.Handler):
    """Stands in for a handler left by the previous build: same class name, no marker, broken emit()."""

    def emit(self, record):
        raise NameError("name 'logging' is not defined")


logging.getLogger("byob_core").addHandler(ByobDemistoLogHandler())
demisto.params = lambda: {**params, "detailed_logging": True}
demisto.command = lambda: "byob-azure-status"
reused = []
demisto.results = reused.append
for run in (1, 2, 3):
    run_globals = {"__name__": "__main__"}
    try:
        exec(code, run_globals)
    except SystemExit:
        pass
    run_globals.clear()

handlers = logging.getLogger("byob_core").handlers
bridges = [h for h in handlers if getattr(h, "_byob_demisto_bridge", False)]
check(len(reused) == 3 and all(r.get("Type") != 4 for r in reused),
      "three commands in a process reused after the old build all succeed (no 'name logging is not defined')")
check(len(bridges) == 1 and len(handlers) == 1,
      "the old build's handler is removed and only one handler stays attached")

print("\nAll container smoke checks passed.")
