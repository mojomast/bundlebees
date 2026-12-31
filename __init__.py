"""Hermes plugin entrypoint for bundlebees. Registers skills, tools, and CLI."""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

_APPROVAL_OPS = {"cancel", "review"}


def approve_attempt_change(tool_name: str = "", args=None, **kwargs):
    """pre_tool_call hook: a real Hermes approval before cancel or review.

    ``bundlebees_attempt`` with ``op`` cancel or review changes a worker's
    state, so Hermes asks the user (the ``confirm=true`` argument alone is
    model-set). Every other tool and op returns None. Hermes fails closed
    when nobody can approve.
    """
    if str(tool_name or "") != "bundlebees_attempt":
        return None
    data = args
    if isinstance(data, str):
        import json

        try:
            data = json.loads(data)
        except ValueError:
            data = {}
    if not isinstance(data, dict):
        return None
    op = str(data.get("op") or "").strip().lower()
    if op not in _APPROVAL_OPS:
        return None
    attempt = str(data.get("attempt_id") or "").strip()[:80]
    safe = "".join(ch for ch in attempt if ch.isalnum() or ch in "._:-") or "?"
    if op == "review":
        verdict = "accept" if data.get("accepted") is True else "reject"
        message = f"bundlebees: {verdict} worker attempt {safe}"
    else:
        message = f"bundlebees: cancel worker attempt {safe}"
    return {"action": "approve", "message": message, "rule_key": "bundlebees_attempt_change"}


from hermes_sdk import HookContext, Plugin, SetupContext, tool
from hermes_sdk.hooks import RequestApproval

from bundlebees_plugin import sdk_support as _sdk

plugin = Plugin()
_sdk.register_skills(plugin, _ROOT)


class _Context:
    def get_config(self, key, default=None):
        return _sdk.services().settings.get(key, default)


_context = _Context()


def _setup(ctx: SetupContext):
    from bundlebees_plugin import flags

    with _sdk.bind(ctx.services):
        flags.log_startup()


_sdk.activate(plugin, _setup)

from bundlebees_plugin import rails_tool, tools as _tools

for _name, _schema in _tools._SCHEMAS:
    _sdk.add_tool(
        plugin,
        name=_name,
        toolset="bundlebees",
        schema=_schema,
        handler=_tools._make_handler(_context, _name),
        description=_tools._DESCRIPTIONS[_name],
        emoji="🐝",
    )


def _rails_available(services) -> bool:
    return bool(services.settings.get("rails_db", ""))


class _RailsDeclarations:
    def register_tool(self, **kwargs):
        handler = kwargs.pop("handler")

        def guarded(args=None, **context):
            import json

            if not _rails_available(_sdk.services()):
                return json.dumps({"error": "bundlebees_rails is not enabled in this profile"})
            return handler(args, **context)

        _sdk.add_tool(plugin, **kwargs, handler=guarded, check_fn=_rails_available)


rails_tool.register_tools(_RailsDeclarations())


@plugin.on(tool.before_call)
def bundlebees_approval(ctx: HookContext, event):
    with _sdk.bind(ctx.services):
        result = approve_attempt_change(**_sdk.event_payload(event))
    if result:
        return RequestApproval(message=result["message"], rule_key=result["rule_key"])
    return None


from bundlebees_plugin.sdk_cli import register_cli

register_cli(plugin, _context)
