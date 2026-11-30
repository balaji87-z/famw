"""Measure which lines of famw the tests run.

    python3 scripts/coverage_report.py             one line per module, and the total
    python3 scripts/coverage_report.py --missing   also the line numbers that never ran

It runs the same tests as `python3 -m unittest discover -s tests -t .` and
watches them with Python's own tracing hook, so nothing has to be installed.

What is counted is statements: a statement counts as run when its first line
ran. Docstrings are not statements here, and the block under
`if __name__ == "__main__":` is left out, because no test can import its way
into it.

It exits with 1 when a test fails, because the numbers of a failing run mean
nothing, and with 0 otherwise.
"""

from __future__ import annotations

import argparse
import ast
import io
import os
import sys
import threading
import types
import unittest
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "famw"


def _is_main_guard(test: ast.expr) -> bool:
    return (
        isinstance(test, ast.Compare)
        and isinstance(test.left, ast.Name)
        and test.left.id == "__name__"
        and len(test.comparators) == 1
        and isinstance(test.comparators[0], ast.Constant)
        and test.comparators[0].value == "__main__"
    )


def _lines_with_code(code: types.CodeType) -> set[int]:
    lines = {line for _, _, line in code.co_lines() if line}
    for constant in code.co_consts:
        if isinstance(constant, types.CodeType):
            lines |= _lines_with_code(constant)
    return lines


def statement_lines(source: str, filename: str = "<source>") -> set[int]:
    """The first line of every statement in the source that Python can execute."""
    tree = ast.parse(source, filename)
    left_out: set[int] = set()
    lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and _is_main_guard(node.test):
            left_out.update(range(node.body[0].lineno, node.end_lineno + 1))
        if not isinstance(node, ast.stmt):
            continue
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            continue
        lines.add(node.lineno)
    # Some statements leave nothing to execute (`global x`, a bare `x: int` in a function).
    return (lines & _lines_with_code(compile(source, filename, "exec"))) - left_out


class Tracer:
    """Records the lines that run in the files under one folder, in every thread."""

    def __init__(self, folder: Path) -> None:
        self.prefix = str(folder) + os.sep
        self.lines: dict[str, set[int]] = {}
        self._before: tuple = (None, None)

    def _call(self, frame, event, arg):
        if not frame.f_code.co_filename.startswith(self.prefix):
            return None
        return self._line

    def _line(self, frame, event, arg):
        self.lines.setdefault(frame.f_code.co_filename, set()).add(frame.f_lineno)
        return self._line

    def start(self) -> None:
        self._before = (sys.gettrace(), threading.gettrace())
        threading.settrace(self._call)
        sys.settrace(self._call)

    def stop(self) -> None:
        """Hand tracing back to whoever had it, so one measurement can run inside another."""
        sys.settrace(self._before[0])
        threading.settrace(self._before[1])


@dataclass
class Row:
    name: str
    statements: int
    missing: list[int]

    @property
    def run(self) -> int:
        return self.statements - len(self.missing)

    @property
    def percent(self) -> float:
        return 100.0 * self.run / self.statements if self.statements else 100.0


def ranges(lines: list[int]) -> str:
    """[3, 4, 5, 9] -> "3-5, 9"."""
    parts: list[str] = []
    start = previous = None
    for line in sorted(lines) + [None]:
        if start is not None and line == previous + 1:
            previous = line
            continue
        if start is not None:
            parts.append(str(start) if start == previous else f"{start}-{previous}")
        start = previous = line
    return ", ".join(parts)


def rows_for(tracer: Tracer, package: Path = PACKAGE, root: Path = ROOT) -> list[Row]:
    rows = []
    for path in sorted(package.rglob("*.py")):
        wanted = statement_lines(path.read_text(encoding="utf-8"), str(path))
        missing = sorted(wanted - tracer.lines.get(str(path), set()))
        rows.append(Row(path.relative_to(root).as_posix(), len(wanted), missing))
    return rows


def total_of(rows: list[Row]) -> Row:
    return Row("total", sum(row.statements for row in rows), [line for row in rows for line in row.missing])


def render(rows: list[Row], show_missing: bool = False) -> str:
    width = max(len(row.name) for row in rows + [Row("module", 0, [])])
    out = [f"{'module':<{width}}  statements    run  covered"]
    for row in rows + [total_of(rows)]:
        if row.name == "total":
            out.append("-" * len(out[0]))
        out.append(f"{row.name:<{width}}  {row.statements:>10}  {row.run:>5}  {row.percent:>6.1f}%")
        if show_missing and row.missing and row.name != "total":
            out.append(f"{'':<{width}}  not run: {ranges(row.missing)}")
    return "\n".join(out)


def run_tests(tracer: Tracer) -> tuple[unittest.TestResult, str]:
    """Run every test under the tracer. famw is imported in here, so its top-level lines count too."""
    stream = io.StringIO()
    tracer.start()
    try:
        suite = unittest.TestLoader().discover(str(ROOT / "tests"), top_level_dir=str(ROOT))
        result = unittest.TextTestRunner(stream=stream, verbosity=0).run(suite)
    finally:
        tracer.stop()
    return result, stream.getvalue()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Measure which lines of famw the tests run.")
    parser.add_argument("--missing", action="store_true", help="also print the line numbers that never ran")
    args = parser.parse_args(argv)

    # Import famw from this checkout, not from an installed copy or from this folder.
    sys.path[:] = [str(ROOT)] + [entry for entry in sys.path if Path(entry or ".").resolve() not in (ROOT, ROOT / "scripts")]
    # Some tests name sample files the way the README does, from the top of the repository.
    os.chdir(ROOT)
    tracer = Tracer(PACKAGE)
    result, output = run_tests(tracer)
    if not result.wasSuccessful():
        print(output, file=sys.stderr)
        print("The tests failed, so nothing was measured.", file=sys.stderr)
        return 1
    print(f"{result.testsRun} tests ran, {len(result.skipped)} skipped\n")
    print(render(rows_for(tracer), args.missing))
    return 0


if __name__ == "__main__":
    sys.exit(main())
