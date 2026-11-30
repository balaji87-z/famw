"""The `famw` command itself: how it is started and how it ends."""

import contextlib
import io
import runpy
import sys
import tempfile
import unittest
from pathlib import Path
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


def windows_pipe(data=b""):
    """A stream as Windows gives a program whose input or output is a pipe or a file: its own
    one-byte encoding, which has no Japanese and no emoji, and no patience with what it cannot write."""
    return io.TextIOWrapper(io.BytesIO(data), encoding="cp1252", newline="")


class SystemEncodingTests(unittest.TestCase):
    """The reports must not depend on which text encoding the system happens to use."""

    EMAIL = (
        "From: Alex <alex@example.org>\n"
        "To: someone@inbox.example\n"
        "Subject: =?utf-8?b?5pel5pys6KqeIPCfkYs=?=\n"  # Japanese, and a waving hand
        "\n"
        "hello\n"
    )

    def test_a_report_with_letters_the_system_encoding_lacks_is_still_printed(self):
        out, err = windows_pipe(), windows_pipe()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "mail.eml"
            path.write_text(self.EMAIL, encoding="utf-8")
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main(["phish", str(path)])
        out.flush()
        err.flush()
        printed = out.buffer.getvalue()
        self.assertEqual((code, err.buffer.getvalue()), (0, b""))
        self.assertIn(b"NO STRONG SIGNS OF PHISHING", printed)
        self.assertIn(b"Subject:     \\u65e5\\u672c\\u8a9e \\U0001f44b", printed, "what cannot be written is shown as a code")

    def test_an_error_about_a_file_with_such_letters_in_its_name_is_still_printed(self):
        err = windows_pipe()
        with contextlib.redirect_stderr(err):
            code = main(["phish", "\u65e5\u672c\u8a9e.eml"])
        err.flush()
        self.assertEqual(code, 2)
        self.assertIn(b"famw phish:", err.buffer.getvalue())

    def test_piped_input_is_read_as_utf8_like_a_file_is(self):
        # In cp1252 the second byte of this "\u00c1" (0x81) stands for nothing at all, so reading it that way fails.
        piped = windows_pipe("r\u00e9sum\u00c1 at http://evil.example/caf\u00e9 \u65e5\u672c\n".encode("utf-8"))
        out = io.StringIO()
        with mock.patch.object(sys, "stdin", piped), contextlib.redirect_stdout(out):
            code = main(["ioc", "--json"])
        self.assertEqual(code, 0)
        self.assertIn("http://evil.example/caf\\u00e9", out.getvalue())

    def test_input_that_is_not_utf8_is_read_anyway(self):
        piped = windows_pipe(b"see http://evil.example/a \xff\xfe and 203.0.113.7\n")
        out = io.StringIO()
        with mock.patch.object(sys, "stdin", piped), contextlib.redirect_stdout(out):
            code = main(["ioc"])
        self.assertEqual(code, 0)
        self.assertIn("203.0.113.7", out.getvalue())

    def test_streams_that_cannot_be_changed_are_left_alone(self):
        # What the tests themselves use, and what a program that calls main() may have put there.
        out = io.StringIO()
        with mock.patch.object(sys, "stdin", io.StringIO("1.2.3.4 is 8.8.8.8\n")), contextlib.redirect_stdout(out):
            self.assertEqual(main(["ioc"]), 0)
        self.assertIn("8.8.8.8", out.getvalue())


if __name__ == "__main__":
    unittest.main()
