"""Tests for scripts/coverage_report.py.

They check the parts on small pieces of code. None of them runs the whole
report: that would run every test again, these included.
"""

import importlib.util
import sys
import tempfile
import textwrap
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

spec = importlib.util.spec_from_file_location("coverage_report", ROOT / "scripts" / "coverage_report.py")
report = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = report  # dataclasses looks its module up by name
spec.loader.exec_module(report)

SOURCE = textwrap.dedent(
    '''\
    """A module docstring."""
    import os

    LIMIT = 3


    def pick(value):
        """A function docstring."""
        global LIMIT
        if value > LIMIT:
            return "big"
        return os.path.join(
            "small",
            "value",
        )


    if __name__ == "__main__":
        print(pick(5))
    '''
)


class StatementLinesTests(unittest.TestCase):
    def test_first_line_of_each_statement_that_can_run(self):
        # Not the docstrings (1, 8), `global` (9), the rest of a long call (13-15) or blank lines.
        self.assertEqual(report.statement_lines(SOURCE), {2, 4, 7, 10, 11, 12, 18})

    def test_the_block_under_the_main_guard_is_left_out_but_the_guard_is_not(self):
        lines = report.statement_lines(SOURCE)
        self.assertIn(18, lines)
        self.assertNotIn(19, lines)

    def test_every_statement_of_the_script_itself_is_found_on_a_real_line(self):
        source = (ROOT / "scripts" / "coverage_report.py").read_text(encoding="utf-8")
        lines = report.statement_lines(source)
        self.assertGreater(len(lines), 80)
        self.assertLessEqual(max(lines), len(source.splitlines()))


class TracerTests(unittest.TestCase):
    def run_traced(self, call):
        """Import SOURCE as a module from a folder of its own while tracing, then run `call` on it."""
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder).resolve()
            path = folder / "traced_sample.py"
            path.write_text(SOURCE, encoding="utf-8")
            sample_spec = importlib.util.spec_from_file_location("traced_sample", path)
            sample = importlib.util.module_from_spec(sample_spec)
            tracer = report.Tracer(folder)
            before = (sys.gettrace(), threading.gettrace())
            tracer.start()
            try:
                sample_spec.loader.exec_module(sample)
                call(sample)
            finally:
                tracer.stop()
            self.assertEqual((sys.gettrace(), threading.gettrace()), before, "tracing is handed back")
            return tracer.lines.get(str(path), set()) & report.statement_lines(SOURCE)

    def test_lines_that_ran_are_recorded_and_the_others_are_not(self):
        self.assertEqual(self.run_traced(lambda sample: None), {2, 4, 7, 18})
        self.assertEqual(self.run_traced(lambda sample: sample.pick(9)), {2, 4, 7, 10, 11, 18})
        self.assertEqual(self.run_traced(lambda sample: sample.pick(1)), {2, 4, 7, 10, 12, 18})

    def test_lines_run_by_another_thread_are_recorded(self):
        def in_a_thread(sample):
            thread = threading.Thread(target=sample.pick, args=(9,))
            thread.start()
            thread.join()

        self.assertIn(11, self.run_traced(in_a_thread))

    def test_files_outside_the_folder_are_ignored(self):
        with tempfile.TemporaryDirectory() as folder:
            tracer = report.Tracer(Path(folder).resolve())
            tracer.start()
            try:
                textwrap.dedent("  x")
            finally:
                tracer.stop()
            self.assertEqual(tracer.lines, {})


class RenderTests(unittest.TestCase):
    def test_ranges(self):
        self.assertEqual(report.ranges([]), "")
        self.assertEqual(report.ranges([7]), "7")
        self.assertEqual(report.ranges([9, 3, 4, 5, 12, 13]), "3-5, 9, 12-13")

    def test_percentages(self):
        self.assertEqual(report.Row("a.py", 8, [2, 3]).percent, 75.0)
        self.assertEqual(report.Row("empty.py", 0, []).percent, 100.0)
        total = report.total_of([report.Row("a.py", 8, [2, 3]), report.Row("b.py", 2, [])])
        self.assertEqual((total.statements, total.run, total.percent), (10, 8, 80.0))

    def test_table_has_a_line_per_module_and_a_total(self):
        rows = [report.Row("famw/a.py", 8, [2, 3]), report.Row("famw/b.py", 2, [])]
        self.assertEqual(
            report.render(rows).splitlines(),
            [
                "module     statements    run  covered",
                "famw/a.py           8      6    75.0%",
                "famw/b.py           2      2   100.0%",
                "-------------------------------------",
                "total              10      8    80.0%",
            ],
        )

    def test_missing_lines_are_listed_only_when_asked_for(self):
        rows = [report.Row("famw/a.py", 8, [2, 3]), report.Row("famw/b.py", 2, [])]
        self.assertNotIn("not run", report.render(rows))
        self.assertEqual([line.strip() for line in report.render(rows, show_missing=True).splitlines() if "not run" in line], ["not run: 2-3"])

    def test_rows_for_a_folder_of_files(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder).resolve()
            (folder / "pkg").mkdir()
            path = folder / "pkg" / "sample.py"
            path.write_text(SOURCE, encoding="utf-8")
            tracer = report.Tracer(folder / "pkg")
            tracer.lines[str(path)] = {2, 4, 7, 10, 12, 18, 999}
            rows = report.rows_for(tracer, folder / "pkg", folder)
        self.assertEqual([(row.name, row.statements, row.missing) for row in rows], [("pkg/sample.py", 7, [11])])


if __name__ == "__main__":
    unittest.main()
