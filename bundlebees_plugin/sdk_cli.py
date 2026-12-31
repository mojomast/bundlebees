"""Declare the existing Bundlebees command tree through the Hermes SDK."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from hermes_sdk import CliArgument, CliContext
from hermes_sdk.commands import CliResult

from . import cli, sdk_support as hermes_adapter


def _parts(parser):
    children = []
    actions = []
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            seen = set()
            for name, child in action.choices.items():
                if id(child) not in seen:
                    seen.add(id(child))
                    aliases = tuple(n for n, c in action.choices.items() if c is child and n != name)
                    children.append((name, child, aliases))
        elif not isinstance(action, argparse._HelpAction):
            actions.append(action)
    return children, actions


def register_cli(plugin, context):
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    cli._build_parser(subparsers)

    def walk(current, path):
        children, actions = _parts(current)
        for name, child, aliases in children:
            full = f"{path} {name}".strip()
            nested, _ = _parts(child)
            if nested:
                walk(child, full)
                continue
            _, child_actions = _parts(child)
            declared = []
            mapped = []
            for action in child_actions:
                # Keep the original argument addressable; the CLI's invalid
                # historical spelling "-- subscriber" cannot be declared.
                if action.option_strings and any(" " in option for option in action.option_strings):
                    continue
                flag = isinstance(action, argparse._StoreTrueAction)
                repeated = isinstance(action, (argparse._AppendAction, argparse._ExtendAction)) or action.nargs in ("+", "*", argparse.REMAINDER)
                kind = action.type if action.type in (str, int, float) else str
                sdk_name = action.option_strings[0] if action.option_strings else action.dest
                choices = tuple(action.choices or ())
                arg = CliArgument(
                    sdk_name,
                    help=action.help or "",
                    flag=flag,
                    kind=kind,
                    choices=choices,
                    optional=not action.option_strings and action.nargs == "?",
                    repeat=repeated,
                    aliases=tuple(action.option_strings[1:]),
                )
                declared.append(arg)
                mapped.append((action, arg, flag, repeated))

            def make(full=full, mapped=tuple(mapped)):
                def run(ctx: CliContext, args):
                    words = full.split()[1:]
                    options = []
                    positionals = []
                    remainder = []
                    for action, arg, flag, repeated in mapped:
                        value = args.get(arg.dest)
                        if value is None or (flag and not value):
                            continue
                        if not action.option_strings:
                            positionals.append(str(value))
                            continue
                        option = action.option_strings[0]
                        if flag:
                            options.append(option)
                        elif action.nargs == argparse.REMAINDER:
                            remainder.extend([option, *[str(v) for v in value]])
                        elif repeated:
                            for item in value:
                                options.append(f"{option}={item}")
                        else:
                            options.append(f"{option}={value}")
                    # Parse against the existing parser tree to retain its defaults,
                    # required arguments, conversions and mutually exclusive groups.
                    root = argparse.ArgumentParser()
                    sub = root.add_subparsers(dest="command", required=True)
                    cli._build_parser(sub)
                    captured = {"parser": None}
                    nodes = root
                    for word in ["bundlebees", *words]:
                        for action in nodes._actions:
                            if isinstance(action, argparse._SubParsersAction):
                                nodes = action.choices[word]
                                break
                    leaf_options = [*words, *options, *positionals]
                    try:
                        parsed = sub.choices["bundlebees"].parse_args(leaf_options + remainder)
                    except SystemExit as exc:
                        return CliResult("", int(exc.code or 0))
                    with hermes_adapter.bind(ctx.services):
                        result = cli._dispatch(context, parsed)
                    status = int(result or 0)
                    return CliResult("", status) if status else None
                return run

            help_text = ""
            for action in current._actions:
                if isinstance(action, argparse._SubParsersAction):
                    for choice in action._choices_actions:
                        if choice.dest == name:
                            help_text = choice.help or ""
            plugin.cli_command(full, description=help_text or full, arguments=tuple(declared),
                               aliases=aliases)(make())

    walk(subparsers.choices["bundlebees"], "bundlebees")
