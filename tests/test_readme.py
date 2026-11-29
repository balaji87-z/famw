"""Keeps the README honest: its example output, its commands and the numbers it quotes."""

import contextlib
import io
import os
import re
import shlex
import unittest
from pathlib import Path

import famw
from famw import domains, ioc, jwt
from famw.cli import build_parser, main

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")

# Example blocks look like a terminal: "$ python3 -m famw ..." and then what it printed.
EXAMPLES = re.findall(r"```\n\$ python3 -m famw ([^\n]+)\n(.*?)```", README, re.S)
# These two ask a real service, so what they print changes from day to day.
ONLINE = ("deps", "headers")


def run(arguments):
    """Run a command from the repository folder, as the README shows it."""
    out = io.StringIO()
    before = os.getcwd()
    os.chdir(ROOT)
    try:
        with contextlib.redirect_stdout(out):
            code = main(arguments)
    finally:
        os.chdir(before)
    return code, out.getvalue().splitlines()


def find_run(lines, wanted, start):
    """Where the lines `wanted` appear one after another in `lines`, at or after `start`."""
    for index in range(start, len(lines) - len(wanted) + 1):
        if lines[index : index + len(wanted)] == wanted:
            return index
    return None


class ExampleOutputTests(unittest.TestCase):
    def test_there_is_an_example_for_every_tool(self):
        self.assertEqual({command.split()[0] for command, _ in EXAMPLES}, {"phish", "logs", "ioc", "deps", "headers", "jwt"})

    def test_examples_show_what_the_tools_really_print(self):
        # A line holding only "..." stands for lines left out; everything else must be real output, in order.
        for command, shown in EXAMPLES:
            if command.split()[0] in ONLINE:
                continue
            with self.subTest(command=command):
                _, printed = run(shlex.split(command))
                pieces = [[]]
                for line in shown.splitlines():
                    if line.strip() == "...":
                        pieces.append([])
                    else:
                        pieces[-1].append(line)
                position = 0
                for number, piece in enumerate(pieces):
                    if not piece:
                        continue
                    found = find_run(printed, piece, position)
                    self.assertIsNotNone(found, f"not in the output, or out of order:\n" + "\n".join(piece))
                    if number == 0:
                        self.assertEqual(found, 0, "the example must start where the output starts")
                    position = found + len(piece)
                if pieces[-1]:
                    self.assertEqual(position, len(printed), "the example ends before the output does, without '...'")

    def test_every_command_in_the_readme_is_one_the_program_accepts(self):
        commands = re.findall(r"python3 -m famw ([^\n`|]+)", README)
        self.assertGreater(len(commands), 8)
        for command in commands:
            arguments = shlex.split(command.strip())
            with self.subTest(command=command), contextlib.redirect_stderr(io.StringIO()):
                try:
                    build_parser().parse_args(arguments)
                except SystemExit:
                    self.fail(f"famw does not accept: {command}")

    def test_files_named_in_the_readme_exist(self):
        for path in set(re.findall(r"`((?:samples|scripts|docs|famw|tests)/[\w./-]+)`", README)) | set(re.findall(r"\]\((docs/[\w./-]+)\)", README)):
            if "*" not in path:
                self.assertTrue((ROOT / path).exists(), path)


class QuotedNumberTests(unittest.TestCase):
    def test_the_public_suffix_list_date_and_size(self):
        known = domains.suffix_list()
        self.assertIn(f"- Snapshot: {known.date} ", README)
        self.assertIn(f"{len(known.tlds):,} in the bundled", README)

    def test_the_counts_of_built_in_lists(self):
        self.assertIn(f"There are {len(ioc.AMBIGUOUS_TLDS)} such endings", README)
        self.assertIn(f"one of the {len(ioc.AMBIGUOUS_TLDS)} ambiguous endings", README)
        self.assertIn(f"{len(jwt.COMMON_SECRETS)} common secrets", README)
        self.assertIn(f"famw's own list of {len(domains.SHARED_HOSTS)} ", README)

    def test_the_changelog_has_an_entry_for_this_version(self):
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertRegex(changelog, rf"(?m)^## {re.escape(famw.__version__)} ")


if __name__ == "__main__":
    unittest.main()
