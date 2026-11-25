"""Tests for scripts/build_xsiam_integration.py and the tenacity shim it embeds."""
import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from scripts import build_xsiam_integration as build

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_shim():
    path = REPO_ROOT / "xsiam" / "ByobAzureDefender" / "tenacity_shim.py"
    spec = importlib.util.spec_from_file_location("tenacity_shim_under_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def unified():
    return build.build_unified()


def test_unified_is_a_long_running_python3_integration(unified):
    script = unified["script"]
    assert unified["commonfields"] == {"id": "ByobAzureDefender", "version": -1}
    assert script["type"] == "python" and script["subtype"] == "python3"
    assert script["longRunning"] is True
    assert script["isfetch"] is False
    assert script["dockerimage"].startswith("demisto/python3:")
    assert unified["marketplaces"] == ["marketplacev2"]
    long_running_param = next(p for p in unified["configuration"] if p["name"] == "longRunning")
    assert long_running_param["type"] == 8 and long_running_param["defaultvalue"] == "true"
    assert "Security Reader" in unified["detaileddescription"]


def test_every_command_in_the_yml_is_dispatched_by_main(unified):
    script = unified["script"]["script"]
    for command in unified["script"]["commands"]:
        assert f'command == "{command["name"]}"' in script
    assert 'command == "long-running-execution"' in script
    assert 'command == "test-module"' in script


def test_every_parameter_read_by_the_code_is_declared(unified):
    declared = {p["name"] for p in unified["configuration"]}
    for name in ("auth_method", "managed_identity_client_id", "tenant_id", "azure_credentials",
                 "management_group_id", "subscription_ids", "cortex_url", "cortex_credentials",
                 "sync_interval_hours", "clamp_old_findings", "detailed_logging", "proxy", "longRunning"):
        assert name in declared


def test_detailed_logging_is_an_optional_checkbox_off_by_default(unified):
    param = next(p for p in unified["configuration"] if p["name"] == "detailed_logging")
    assert param["type"] == 8 and param["defaultvalue"] == "false" and param["required"] is False


def test_byos_endpoint_is_only_posted_to(unified):
    """The unified script must only POST to the BYOS submit endpoint, and never ask for job status."""
    script = unified["script"]["script"]
    integration_part = script.split("del _byob_bootstrap_modules", 1)[1]
    assert "JOB_PATH" not in integration_part
    assert "submit_all" not in integration_part
    assert "http.post(url" in integration_part


def test_auth_method_defaults_to_managed_identity_and_app_fields_are_optional(unified):
    params = {p["name"]: p for p in unified["configuration"]}
    auth = params["auth_method"]
    assert auth["type"] == 15
    assert auth["options"] == ["Managed Identity", "Client Secret"]
    assert auth["defaultvalue"] == "Managed Identity"
    for name in ("tenant_id", "azure_credentials", "managed_identity_client_id"):
        assert params[name]["required"] is False


def test_credentials_params_are_type_9(unified):
    types_by_name = {p["name"]: p["type"] for p in unified["configuration"]}
    assert types_by_name["azure_credentials"] == 9
    assert types_by_name["cortex_credentials"] == 9


def test_platform_imports_are_stripped_and_script_compiles(unified):
    script = unified["script"]["script"]
    for line in build.PLATFORM_IMPORTS:
        assert line not in script
    compile(script, "unified", "exec")
    # CSP is prepended at runtime, so a __future__ import would be a SyntaxError there.
    # (The embedded byob_core modules may use one: they are compiled separately.)
    integration_part = script.split("del _byob_bootstrap_modules", 1)[1]
    assert not re.search(r"^\s*from __future__ import", integration_part, re.MULTILINE)


def test_yaml_dump_round_trips(unified):
    assert yaml.safe_load(build.dump_yaml(unified)) == unified


def test_bootstrap_registers_isolated_modules(monkeypatch):
    """Executing the bootstrap must expose byob_core via sys.modules without leaking names into globals."""
    for name, _, _ in build.EMBEDDED_MODULES:
        monkeypatch.delitem(sys.modules, name, raising=False)
    namespace = {"__name__": "unified_under_test"}
    exec(compile(build.build_bootstrap(), "bootstrap", "exec"), namespace)

    from byob_core import normalizer
    from byob_core.collectors import azure_defender

    assert normalizer.__file__ == "<byob-bundle>/byob_core/normalizer.py"
    assert azure_defender._BASE_QUERY.startswith("securityresources")
    leaked = set(namespace) - {"__name__", "__builtins__"}
    assert leaked == set()


def test_bootstrap_uses_real_tenacity_when_available(monkeypatch):
    for name, _, _ in build.EMBEDDED_MODULES:
        monkeypatch.delitem(sys.modules, name, raising=False)
    exec(compile(build.build_bootstrap(), "bootstrap", "exec"), {"__name__": "x"})
    assert not getattr(sys.modules["tenacity"], "__file__", "").startswith("<byob-bundle>")


def test_bootstrap_uses_shim_when_tenacity_is_missing(monkeypatch):
    for name, _, _ in build.EMBEDDED_MODULES:
        monkeypatch.delitem(sys.modules, name, raising=False)
    # A None entry makes `import tenacity` raise ImportError, as in the stock demisto/python3 image.
    monkeypatch.setitem(sys.modules, "tenacity", None)
    exec(compile(build.build_bootstrap(), "bootstrap", "exec"), {"__name__": "x"})

    assert sys.modules["tenacity"].__file__ == "<byob-bundle>/xsiam/ByobAzureDefender/tenacity_shim.py"
    from byob_core import cortex_client

    assert cortex_client._submit_one.__wrapped__  # decorated by the shim's retry


def test_cli_writes_output(tmp_path):
    out = tmp_path / "integration.yml"
    result = subprocess.run([sys.executable, "scripts/build_xsiam_integration.py", "-o", str(out)],
                            cwd=REPO_ROOT, capture_output=True, text=True, check=True)
    assert "long running   : True" in result.stdout
    assert yaml.safe_load(out.read_text())["commonfields"]["id"] == "ByobAzureDefender"


# --- tenacity shim -----------------------------------------------------------------

def test_shim_retries_then_reraises_original_exception():
    shim = _load_shim()
    calls, sleeps = [], []

    @shim.retry(stop=shim.stop_after_attempt(3), wait=shim.wait_exponential(multiplier=2, min=5, max=30),
                sleep=sleeps.append)
    def flaky():
        calls.append(1)
        raise KeyError("nope")

    with pytest.raises(KeyError):
        flaky()
    assert len(calls) == 3
    assert sleeps == [5, 5]  # 2*2**0=2 -> min 5, 2*2**1=4 -> min 5


def test_shim_wait_matches_tenacity():
    shim = _load_shim()
    wait = shim.wait_exponential(multiplier=1, min=2, max=8)
    assert [wait(n) for n in range(1, 6)] == [2, 2, 4, 8, 8]


def test_shim_does_not_retry_excluded_exceptions():
    shim = _load_shim()
    calls = []

    @shim.retry(stop=shim.stop_after_attempt(5), retry=shim.retry_if_not_exception_type((ValueError,)),
                sleep=lambda s: None)
    def bad():
        calls.append(1)
        raise ValueError("validation")

    with pytest.raises(ValueError):
        bad()
    assert len(calls) == 1


def test_shim_returns_value_after_transient_failure():
    shim = _load_shim()
    attempts = iter([RuntimeError("x"), "ok"])

    @shim.retry(stop=shim.stop_after_attempt(3), sleep=lambda s: None)
    def sometimes():
        value = next(attempts)
        if isinstance(value, Exception):
            raise value
        return value

    assert sometimes() == "ok"
