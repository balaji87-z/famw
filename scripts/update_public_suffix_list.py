"""Fetch the current Public Suffix List into famw/data/.

    python3 scripts/update_public_suffix_list.py

The list is only replaced when the download reads as a complete list. After
running this, update the snapshot date in README.md (a test checks that the
two agree) and run the tests.
"""

from __future__ import annotations

import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from famw.domains import SUFFIX_LIST_FILE, parse_suffix_list  # noqa: E402

# The address the list's maintainers ask everyone to use.
SOURCE = "https://publicsuffix.org/list/public_suffix_list.dat"


def main() -> int:
    with urllib.request.urlopen(SOURCE, timeout=60) as response:
        data = response.read()
    text = data.decode("utf-8")
    new = parse_suffix_list(text)
    if not new.version or len(new.rules) < 5000 or "Mozilla Public" not in text[:400]:
        print("The download does not look like the whole list; nothing was changed.", file=sys.stderr)
        return 1
    old = parse_suffix_list(SUFFIX_LIST_FILE.read_text(encoding="utf-8"))
    SUFFIX_LIST_FILE.write_bytes(data)
    print(f"Public Suffix List: {old.version} ({len(old.rules):,} rules) -> {new.version} ({len(new.rules):,} rules)")
    print(f"Now set the snapshot date in README.md to {new.date} and run the tests.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
