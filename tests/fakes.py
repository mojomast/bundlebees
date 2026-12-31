"""Fake PluginContext and plugin loader for unit tests. No network, no secrets.

The fake mirrors the real Hermes 0.23 ``PluginContext`` surface the plugin
uses: ``register_tool``, ``register_skill``, ``register_hook``,
``register_cli_command`` and ``get_config(key, default=None)``. It has no
``config`` attribute and no ``agent``, because real Hermes has neither.
Secrets come from a fake ``agent.secret_scope`` module (``secret_scope``),
the same import path real Hermes provides.
"""

from __future__ import annotations

import importlib
import importlib.util
import sys
import tempfile
import types
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

ROOT = Path(__file__).resolve().parents[1]


class FakeCtx:
    def __init__(self, settings: Mapping[str, Any] | None = None) -> None:
        self.settings: dict[str, Any] = dict(settings or {})
        self.tools: dict[str, dict[str, Any]] = {}
        self.skills: dict[str, Path] = {}
        self.hooks: dict[str, Callable[..., Any]] = {}
        self.cli_commands: dict[str, dict[str, Any]] = {}
        # Stand-in for plugin_data_dir("bundlebees"): leases, waves, metrics.
        # Real Hermes has no such attribute; tools fall back to plugin_data_dir.
        self.bundlebees_state_dir = Path(tempfile.mkdtemp(prefix="bundlebees-test-state-"))

    def register_tool(self, name: str, toolset: str, schema: dict, handler, description: str = "", emoji: str = "", **_kwargs):
        self.tools[name] = {
            "toolset": toolset,
            "schema": schema,
            "handler": handler,
            "description": description,
            "emoji": emoji,
        }
        return name

    def get_config(self, key: str, default: Any = None) -> Any:
        """Same contract as Hermes: one plugin-relative key, required."""
        if not isinstance(key, str) or not key:
            raise TypeError("get_config() needs a plugin-relative key")
        return self.settings.get(key, default)

    def register_skill(self, name: str, skill_md: Path) -> None:
        self.skills[name] = Path(skill_md)

    def register_hook(self, name: str, callback, **_kwargs) -> None:
        self.hooks[name] = callback

    def register_cli_command(self, name: str, help: str, setup_fn, handler_fn=None, description: str = ""):
        self.cli_commands[name] = {
            "help": help,
            "setup_fn": setup_fn,
            "handler_fn": handler_fn,
            "description": description,
        }
        return name


def load_plugin():
    """Load the plugin entry at repo-root __init__.py as package ``bundlebees``.

    Loaded from its file, so it works from any checkout directory name, including
    the sandbox's ``/work`` copy (Hermes itself installs the plugin as ``bundlebees``).
    """
    root = str(ROOT)
    if root not in sys.path:
        sys.path.insert(0, root)  # bundlebees_plugin is importable from the repo root
    sys.modules.pop("bundlebees", None)
    spec = importlib.util.spec_from_file_location(
        "bundlebees", ROOT / "__init__.py", submodule_search_locations=[root]
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load the plugin entry __init__.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["bundlebees"] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop("bundlebees", None)
        raise
    return module


@contextmanager
def secret_scope(values: Mapping[str, str | None] | None = None, *, raises: bool = False) -> Iterator[dict]:
    """Install a fake ``agent.secret_scope`` with ``get_secret(name, default=None)``."""
    store = dict(values or {})
    calls: dict[str, int] = {}

    def get_secret(name: str, default: str | None = None) -> str | None:
        calls[name] = calls.get(name, 0) + 1
        if raises:
            raise RuntimeError("no profile secret scope active")
        value = store.get(name)
        return default if value is None else value

    saved = {key: sys.modules.get(key) for key in ("agent", "agent.secret_scope")}
    agent_mod = types.ModuleType("agent")
    scope_mod = types.ModuleType("agent.secret_scope")
    scope_mod.get_secret = get_secret
    agent_mod.secret_scope = scope_mod
    sys.modules["agent"] = agent_mod
    sys.modules["agent.secret_scope"] = scope_mod
    from bundlebees_plugin import sdk_support

    class _Secrets:
        def get(self, name, default=None):
            return get_secret(name, default)

    class _Services:
        secrets = _Secrets()

        def __getattr__(self, item):
            raise ImportError("Hermes plugin services are not active")

    _token = sdk_support._current.set(_Services())
    try:
        yield calls
    finally:
        sdk_support._current.reset(_token)
        for key, value in saved.items():
            if value is None:
                sys.modules.pop(key, None)
            else:
                sys.modules[key] = value


def require_sandbox_interpreter(preferred: str = "auto") -> None:
    """Skip the caller when the sandbox cannot exec this coordinator's interpreter.

    ``firejail --private=<copy>`` masks the coordinator home, and ``--private-tmp`` masks ``/tmp``
    and ``/var/tmp``, so a pytest/Hermes interpreter living in either is unreachable inside the
    jail. ``sandbox.run_in_sandbox`` refuses that case with ``sandbox_interpreter_hidden`` and asks
    for ``verify_python``; tests that need a real python child skip here instead of asserting on a
    wrapper error that never started their script.
    """

    import shutil

    import pytest

    from bundlebees_plugin import sandbox

    # Backend detection runs first, before any interpreter question matters. A backend-less host is
    # refused by run_in_sandbox — but only without verify_allow_unsafe_local; with that override it
    # still runs unsandboxed (backend "none-unsafe-local"). This helper skips on such hosts so the
    # unsafe-local path is never exercised accidentally by tests that mean to test a real jail. On
    # a strong backend, interpreter reachability matters next, and staging makes it satisfiable.
    backend = sandbox.detect_backend(preferred)
    if backend is None:
        pytest.skip("no strong sandbox backend is usable on this host")
    if backend not in sandbox.HOME_HIDING_BACKENDS:
        return
    if sandbox.resolve_sandbox_python(""):
        return
    work = Path(tempfile.mkdtemp(prefix="bb-interp-probe-"))
    try:
        (work / "tmp").mkdir(parents=True, exist_ok=True)
        env = sandbox.sandbox_env(work, work / "tmp")
        if not sandbox.interpreter_visible_in_sandbox(backend, work, work, sys.executable, env):
            pytest.skip("the sandbox cannot exec the coordinator interpreter; set verify_python")
    finally:
        shutil.rmtree(work, ignore_errors=True)


def register_legacy(plugin, ctx) -> None:
    """Replay the pre-SDK register(ctx) calls from the SDK declarations, for tests written against FakeCtx."""
    from bundlebees_plugin import flags

    flags.log_startup()
    root = Path(plugin.__file__).resolve().parent
    if hasattr(ctx, "register_skill"):
        for ext in plugin.plugin.extensions:
            path = getattr(ext, "path", None)
            if path is not None:
                ctx.register_skill(ext.name, root / path)
    from bundlebees_plugin.tools import register_tools

    register_tools(ctx)

    if hasattr(ctx, "register_hook"):
        def approve(**kwargs):
            result = plugin.approve_attempt_change(**kwargs)
            return result
        ctx.register_hook("pre_tool_call", approve)
    if hasattr(ctx, "register_cli_command"):
        from bundlebees_plugin.cli import register_cli

        register_cli(ctx)
