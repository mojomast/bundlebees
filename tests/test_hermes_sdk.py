import importlib.util
import sys
from pathlib import Path

import yaml
from hermes_sdk.testing import FakeServices, TestHost


def test_sdk_plugin_activates_with_declared_tools_and_hooks():
    root = Path(__file__).resolve().parents[1] / '.'
    spec = importlib.util.spec_from_file_location(
        "sdk_migration_test_plugin", root / "__init__.py",
        submodule_search_locations=[str(root)],
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
        assert not hasattr(module, "register")
        manifest = yaml.safe_load((root / "plugin.yaml").read_text())
        with TestHost(module.plugin, services=FakeServices()):
            declared = module.plugin.declarations()
            assert declared["provides_tools"] == sorted(manifest.get("provides_tools") or [])
            assert declared["provides_hooks"] == sorted(manifest.get("provides_hooks") or [])
    finally:
        sys.modules.pop(spec.name, None)
