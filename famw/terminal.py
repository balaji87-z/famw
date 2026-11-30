"""Keeps text that came from the input from taking over the terminal.

The reports quote what an attacker wrote: an email's subject, a log line, a
claim in a token, a package name. Printed as it is, such text can carry
terminal escape codes that recolour, hide or overwrite parts of the report,
a line break that starts a made-up report line, or a character that makes
what follows read right to left. Every text report goes through
`join_lines`, which shows those characters as visible codes instead.

JSON output does not need this: JSON writes them as escapes already.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

# Control characters (with the 8-bit ones some terminals obey), the two
# Unicode line breaks, the characters that embed or override text direction,
# and lone surrogates, which cannot be printed at all.
RISKY = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069\ud800-\udfff]")
_NAMED = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _code(match: re.Match[str]) -> str:
    character = match.group()
    number = ord(character)
    return _NAMED.get(character) or (f"\\x{number:02x}" if number < 0x100 else f"\\u{number:04x}")


def visible(text: str) -> str:
    """`text` with every risky character written out as a code such as \\x1b, on one line."""
    return RISKY.sub(_code, text)


def join_lines(lines: Iterable[str]) -> str:
    """The lines of a report as one text. Only the breaks between the lines survive as breaks."""
    return "\n".join(visible(line) for line in lines)
