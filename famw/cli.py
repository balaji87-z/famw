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


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.run(args)
    except (OSError, ValueError) as err:
        print(terminal.visible(f"famw {args.tool}: {err}"), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
