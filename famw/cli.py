"""Command line entry point: `famw <tool> ...`.

Exit codes for the tools that judge something: 0 means nothing notable was
found, 1 means the tool found something worth a look, 2 means it could not
run. `famw ioc` only extracts, so it exits 0 whenever it ran.
"""

from __future__ import annotations

import argparse
import sys

from famw import __version__, deps, headers, ioc, jwt, phish, terminal, web, weblog

TOOLS = (phish, weblog, ioc, deps, headers, jwt, web)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="famw", description="Small security tools for everyday analyst work."
    )
    parser.add_argument("--version", action="version", version=f"famw {__version__}")
    sub = parser.add_subparsers(dest="tool", metavar="<tool>", required=True)
    for tool in TOOLS:
        tool.add_parser(sub)
    return parser


def _settle_streams() -> None:
    """Stop the system's own text encoding from deciding what can be read and printed.

    Windows hands a program whose input or output is a pipe or a file a one-byte
    encoding such as cp1252. Read that way, UTF-8 input comes out garbled or is
    refused; printed that way, a report that quotes Japanese or an emoji stops
    with an encoding error. Piped input is read as UTF-8, as files are, and a
    character the output cannot hold is printed as a code such as \\u65e5.
    """
    wanted = (
        (sys.stdin, {"encoding": "utf-8", "errors": "replace"}),
        (sys.stdout, {"errors": "backslashreplace"}),
        (sys.stderr, {"errors": "backslashreplace"}),
    )
    for stream, options in wanted:
        try:
            stream.reconfigure(**options)
        except (AttributeError, OSError, ValueError):
            pass  # not a stream of that kind (a test's, or a caller's), or one already in use


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    _settle_streams()
    try:
        return args.run(args)
    except (OSError, ValueError) as err:
        print(terminal.visible(f"famw {args.tool}: {err}"), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
