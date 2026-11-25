#!/usr/bin/env python3
"""Build the importable Cortex XSIAM integration YML for BYOS Azure Defender.

    python3 scripts/build_xsiam_integration.py
    # -> dist/integration-ByobAzureDefender.yml

The output is a single "unified" integration file (metadata + code), which is
the format accepted by Settings > Integrations > Upload/Import in XSIAM.

What the build does
-------------------
XSIAM runs an integration as one Python script, with CommonServerPython
prepended into the same global namespace, inside a stock demisto/python3
container (no Azure SDK, no tenacity, no byob_core). To reuse byob_core
unchanged, the build:

1. Embeds each byob_core module the integration needs, and a small tenacity
   shim, as source strings in a bootstrap function. At runtime they are
   compiled into real module objects and registered in ``sys.modules``, so
   ``from byob_core import normalizer`` works and each module keeps its own
   namespace (nothing leaks into, or clashes with, CommonServerPython).
   The shim is only used when the real tenacity cannot be imported.
2. Strips the demistomock / CommonServerPython import lines from the
   integration source, which the platform supplies at runtime.
3. Writes ``script`` and ``detaileddescription`` into the metadata YML.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
INTEGRATION_DIR = REPO_ROOT / "xsiam" / "ByobAzureDefender"
DEFAULT_OUTPUT = REPO_ROOT / "dist" / "integration-ByobAzureDefender.yml"

# (module name, source path relative to the repo, is_package) in import order.
# Dependencies must come before the modules that import them.
EMBEDDED_MODULES: list[tuple[str, str, bool]] = [
    ("tenacity", "xsiam/ByobAzureDefender/tenacity_shim.py", False),
    ("byob_core", "byob_core/__init__.py", True),
    ("byob_core.models", "byob_core/models.py", False),
    ("byob_core.collectors", "byob_core/collectors/__init__.py", True),
    ("byob_core.collectors.azure_defender", "byob_core/collectors/azure_defender.py", False),
    ("byob_core.normalizer", "byob_core/normalizer.py", False),
    ("byob_core.cortex_client", "byob_core/cortex_client.py", False),
]

# Supplied by the platform at runtime; demisto-sdk's unify removes the same lines.
PLATFORM_IMPORTS = (
    "import demistomock as demisto",
    "from CommonServerPython import *",
    "from CommonServerUserPython import *",
)

BOOTSTRAP_TEMPLATE = '''\
def _byob_bootstrap_modules():
    """Register the embedded byob_core modules (and tenacity fallback) in sys.modules."""
    import importlib
    import sys
    import types

    modules = {modules}
    for name, (path, is_package, source) in modules.items():
        if name == "tenacity":
            try:
                importlib.import_module("tenacity")
                continue  # the real package is available in this image
            except ImportError:
                pass
        module = types.ModuleType(name)
        module.__file__ = "<byob-bundle>/" + path
        if is_package:
            module.__path__ = []
        # Register before executing: dataclasses and relative lookups resolve
        # the defining module through sys.modules.
        sys.modules[name] = module
        exec(compile(source, module.__file__, "exec"), module.__dict__)
        parent, _, child = name.rpartition(".")
        if parent:
            setattr(sys.modules[parent], child, module)


_byob_bootstrap_modules()
del _byob_bootstrap_modules
'''


def _read(rel_path: str) -> str:
    return (REPO_ROOT / rel_path).read_text(encoding="utf-8")


def build_bootstrap() -> str:
    entries = ",\n".join(
        f"        {name!r}: ({path!r}, {is_package!r}, {_read(path)!r})"
        for name, path, is_package in EMBEDDED_MODULES
    )
    return BOOTSTRAP_TEMPLATE.format(modules="{\n" + entries + ",\n    }")


def strip_platform_imports(source: str) -> str:
    kept = []
    for line in source.splitlines():
        stripped = line.split("#", 1)[0].strip()
        if stripped in PLATFORM_IMPORTS:
            continue
        kept.append(line)
    return "\n".join(kept).lstrip("\n") + "\n"


def build_script() -> str:
    integration = (INTEGRATION_DIR / "ByobAzureDefender.py").read_text(encoding="utf-8")
    script = build_bootstrap() + "\n\n" + strip_platform_imports(integration)
    # Fail the build rather than ship code that does not compile.
    compile(script, "ByobAzureDefender (unified)", "exec")
    return script


def build_unified() -> dict:
    metadata = yaml.safe_load((INTEGRATION_DIR / "ByobAzureDefender.yml").read_text(encoding="utf-8"))
    metadata["detaileddescription"] = (
        (INTEGRATION_DIR / "ByobAzureDefender_description.md").read_text(encoding="utf-8").strip()
    )
    metadata["script"]["script"] = build_script()
    return metadata


class _LiteralDumper(yaml.SafeDumper):
    """Emit multi-line strings (the script, the description) as readable | blocks."""


def _str_representer(dumper: yaml.SafeDumper, value: str):
    style = "|" if "\n" in value else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", value, style=style)


_LiteralDumper.add_representer(str, _str_representer)


def dump_yaml(data: dict) -> str:
    return yaml.dump(data, Dumper=_LiteralDumper, sort_keys=False, allow_unicode=True, width=4096)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("-o", "--output", type=Path, default=DEFAULT_OUTPUT,
                        help=f"Output file (default: {DEFAULT_OUTPUT.relative_to(REPO_ROOT)})")
    args = parser.parse_args(argv)

    unified = build_unified()
    text = dump_yaml(unified)
    # Round-trip check: the file we write must load back to exactly what we built.
    if yaml.safe_load(text) != unified:
        raise SystemExit("Internal error: unified YAML does not round-trip")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(text, encoding="utf-8")
    script = unified["script"]
    print(f"Wrote {args.output}")
    print(f"  integration id : {unified['commonfields']['id']}")
    print(f"  docker image   : {script['dockerimage']}")
    print(f"  long running   : {script['longRunning']}")
    print(f"  commands       : {', '.join(c['name'] for c in script['commands'])}")
    print(f"  script size    : {len(script['script']):,} chars")
    return 0


if __name__ == "__main__":
    sys.exit(main())
