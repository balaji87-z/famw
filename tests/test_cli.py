"""The `famw` command itself: how it is started and how it ends."""

import contextlib
import io
import runpy
import sys
import unittest
from unittest import mock

import famw
from famw import ioc
from famw.cli import main


class CommandTests(unittest.TestCase):
    def test_python_m_famw_is_the_same_command(self):
        out = io.StringIO()
        with mock.patch.object(sys, "argv", ["famw", "--version"]), contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as stopped:
                runpy.run_module("famw", run_name="__main__")
        self.assertEqual(stopped.exception.code, 0)
        self.assertEqual(out.getvalue(), f"famw {famw.__version__}\n")

    def test_python_m_famw_passes_the_exit_code_on(self):
        with mock.patch.object(sys, "argv", ["famw", "phish", "no-such-file.eml"]), contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as stopped:
                runpy.run_module("famw", run_name="__main__")
        self.assertEqual(stopped.exception.code, 2)

    def test_a_tool_must_be_named(self):
        for arguments in ([], ["no-such-tool"]):
            with self.assertRaises(SystemExit) as stopped, contextlib.redirect_stderr(io.StringIO()):
                main(arguments)
            self.assertEqual(stopped.exception.code, 2, arguments)

    def test_ctrl_c_ends_a_tool_quietly(self):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(ioc, "run", side_effect=KeyboardInterrupt):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main(["ioc"])
        self.assertEqual((code, out.getvalue(), err.getvalue()), (130, "", ""))


if __name__ == "__main__":
    unittest.main()
