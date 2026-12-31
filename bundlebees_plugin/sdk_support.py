"""Shared support for this plugin's Hermes SDK declarations."""

from __future__ import annotations

import asyncio
import copy
import inspect
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Any

from hermes_sdk import SetupContext, ToolCall, ToolParams
from pydantic import ConfigDict, Field, create_model, model_validator

import sys as _sys
import types as _types

# Some plugins support both relative and direct imports of the same modules.
_shared_key = "_hermes_plugin_adapter:" + str(Path(__file__).resolve())
_shared = _sys.modules.setdefault(_shared_key, _types.ModuleType(_shared_key))
if not hasattr(_shared, "current"):
    _shared.current = ContextVar("hermes_plugin_services", default=None)
    _shared.activation = None
_current: ContextVar[Any] = _shared.current


@contextmanager
def bind(services):
    token = _current.set(services)
    try:
        yield
    finally:
        _current.reset(token)


def services():
    value = _current.get()
    if value is None:
        value = _shared.activation
    if value is None:
        # Standalone CLIs and tests keep their existing non-Hermes fallbacks.
        raise ImportError("Hermes plugin services are not active")
    return value


def data_dir():
    path = Path(services().data_dir)
    path.mkdir(parents=True, exist_ok=True)
    return path


def profile_home():
    return Path(services().profile_home)


def activate(plugin, on_setup=None):
    @plugin.setup
    def setup(ctx: SetupContext):
        active = ctx.services
        _shared.activation = active
        extra_cleanup = None
        if on_setup is not None:
            extra_cleanup = on_setup(ctx)

        def cleanup():
            try:
                if callable(extra_cleanup):
                    extra_cleanup()
            finally:
                if _shared.activation is active:
                    _shared.activation = None

        return cleanup


class _Inputs(ToolParams):
    model_config = ConfigDict(strict=True, extra="allow", allow_inf_nan=False)


def input_model(name, schema, validate_args=None):
    """Build SDK inputs that publish the existing schema and preserve supplied values."""
    parameters = copy.deepcopy(
        schema.get("parameters", {"type": "object", "properties": {}})
    )
    props = parameters.get("properties") or {}
    closed = parameters.get("additionalProperties") is False and not any(
        k in parameters for k in ("anyOf", "oneOf", "allOf", "$ref", "patternProperties")
    )
    mapping = {f"argument_{i}": key for i, key in enumerate(props)}
    fields = {
        internal: (Any, Field(default=None, alias=key))
        for internal, key in mapping.items()
    }

    class Inputs(_Inputs):
        @classmethod
        def model_json_schema(cls, *args, **kwargs):
            return copy.deepcopy(parameters)

        @model_validator(mode="before")
        @classmethod
        def check_arguments(cls, value):
            if isinstance(value, dict):
                if closed:
                    unknown = [key for key in value if key not in props]
                    if unknown:
                        raise ValueError(f"unknown argument(s): {', '.join(unknown)}")
                if validate_args is not None:
                    validate_args(value)
            return value

        def arguments(self):
            result = {
                mapping[key]: getattr(self, key)
                for key in mapping
                if key in self.model_fields_set
            }
            result.update(self.__pydantic_extra__ or {})
            return result

    return create_model(f"{name}_inputs", __base__=Inputs, **fields)


def call_handler(handler, ctx, params):
    args = params.arguments()
    context = {
        "session_id": ctx.session_id,
        "task_id": ctx.task_id,
        "conversation_id": ctx.conversation_id,
        "user_task": ctx.user_task,
    }
    context = {key: value for key, value in context.items() if value is not None}
    try:
        sig = inspect.signature(handler).parameters
    except (TypeError, ValueError):
        accepted = {}
    else:
        if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.values()):
            accepted = context
        else:
            accepted = {
                key: value
                for key, value in context.items()
                if key in sig
                and sig[key].kind
                in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
            }
    with bind(ctx.services):
        result = handler(args, **accepted)
        if inspect.isawaitable(result):

            async def wait():
                return await result

            try:
                asyncio.get_running_loop()
            except RuntimeError:
                result = asyncio.run(wait())
            else:
                import contextvars
                from concurrent.futures import ThreadPoolExecutor

                copied = contextvars.copy_context()
                with ThreadPoolExecutor(max_workers=1) as pool:
                    result = pool.submit(copied.run, lambda: asyncio.run(wait())).result()
        return result


def describe(name, schema, validate_args=None):
    """Give an SDK tool the existing tool name, description and input schema."""
    model = input_model(name, schema, validate_args)

    def decorate(fn):
        fn.__name__ = name
        fn.__qualname__ = name
        fn.__annotations__ = {"ctx": ToolCall, "params": model, "return": Any}
        fn.__doc__ = schema.get("description") or fn.__doc__ or name
        return fn

    return decorate


def add_tool(
    plugin,
    *,
    name,
    toolset,
    schema,
    handler,
    check_fn=None,
    requires_env=None,
    is_async=False,
    description="",
    emoji="",
    default_platforms=(),
    strict_args=False,
    validate_args=None,
):
    """Declare a tool from a plugin's table of tool specifications."""

    @plugin.tool(
        toolset=toolset,
        available=check_fn,
        summary=" ".join((description or "").splitlines()).strip(),
        emoji=emoji or "",
        requires_env=tuple(requires_env or ()),
        default_platforms=tuple(default_platforms or ()) or None,
    )
    @describe(name, schema if schema.get("description") else {**schema, "description": description}, validate_args)
    def declared(ctx: ToolCall, params):
        return call_handler(handler, ctx, params)

    return declared


def register_skills(plugin, root, directory="skills"):
    skills_dir = Path(root) / directory
    if skills_dir.is_dir():
        for child in sorted(path for path in skills_dir.iterdir() if path.is_dir()):
            skill_md = child / "SKILL.md"
            if skill_md.is_file():
                plugin.skill(child.name, skill_md.relative_to(root))


def dashboard_backend(router):
    """Supply request-profile services to an existing dashboard router."""

    class Backend:
        def build_router(self, dashboard):
            from fastapi import APIRouter, Depends

            async def dashboard_services():
                with bind(dashboard.services):
                    yield

            bound = APIRouter(dependencies=[Depends(dashboard_services)])
            bound.include_router(router)
            return bound

    return Backend()


def event_payload(event):
    """Convert an SDK event into the keyword payload used by existing handlers."""
    import dataclasses
    from collections.abc import Mapping

    def plain(value):
        if isinstance(value, Mapping):
            return {key: plain(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [plain(item) for item in value]
        return value

    payload = {}
    for field in dataclasses.fields(event):
        if field.name not in ("present", "empty_ids"):
            payload[field.name] = plain(getattr(event, field.name))
    for key in getattr(event, "empty_ids", ()):
        payload[key] = ""
    return payload


def get_secret(name):
    return services().secrets.get(name)


def plugin_data_dir(name):
    return Path(services().data_dir)
