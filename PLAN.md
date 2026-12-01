# Plan for famw

Written on 29 November 2026 from what is in this repository only: the code,
the tests, the CI workflow, the README and the changelog. Each step is small
enough to finish, test and commit on its own.

## Where things stand

- Version 1.0.1. Six tools and the web page, all standard library, MIT.
- 352 tests pass (1 skipped on purpose: it needs the real osv.dev).
- The tests run 95.7% of the statements (2,833 of 2,960), measured with
  `scripts/coverage_report.py`. Lowest: `famw/__main__.py` 0% (3 statements),
  `famw/headers.py` 90.2%, `famw/web.py` 94.1%, `famw/jwt.py` 94.6%.
- CI runs the tests on Linux with Python 3.10 to 3.15 and checks an installed
  copy. It does not run the coverage script, and it does not run on macOS or
  Windows.
- The last commit added the coverage script and says: "Running it in CI with
  a floor is a separate step." That step is still open (step 3 below).

## Part 1: fix what is wrong today

Both of these were found while writing this plan and were reproduced by
running the code.

### Step 1. `famw headers` follows a redirect to an address that is not a web address

**Done on 30 November 2026**, together with the small fix below. Not released
yet.

`check_url` only accepts `http://` and `https://` for the address you type,
but `fetch` follows whatever the `Location` header says. A site that answers
with `Location: file:///some/file` makes famw open that file on this machine.
Nothing from the file is shown or sent anywhere: the report holds only the
results of the checks. But famw should not open a local file because a
website said so, and what follows is wrong: with `--json` the file is graded
as if it were a page, and without `--json` the command crashes. `ftp://` is
opened the same way. `famw web` runs the same code.

- Follow a redirect only when it leads to `http` or `https`; otherwise stop
  with a clear message and exit `2`.
- Add a test with a small local server that redirects to `file://`.
- Done when: that test fails on today's code and passes after the fix.

### Step 2. `famw phish` calls a file that is not an email "no strong signs of phishing"

**Done on 30 November 2026.** Also fixed with it: an email with a byte order
mark or blank lines before its headers was read as a message with no headers.

Given an Outlook `.msg` file, or any text file, it prints "NO STRONG SIGNS OF
PHISHING (score 20/100)" and exits `0`. The README tells Outlook users to use
"Save as", and Outlook on Windows saves `.msg` unless told otherwise, so this
is easy to hit. `famw deps` already does the right thing in the same
situation: it exits `2` instead of calling the file clean.

- When the file has no email headers at all, say it is not a saved email and
  exit `2`. For a `.msg` file, say how to save it as `.eml`.
- The same answer in `famw web`.
- Correct the Outlook line in the README.
- Done when: a `.msg` file and a plain text file both give exit `2`, and the
  three sample emails still give the same reports.

### Small fix to do with step 1

`famw headers` introduces itself to servers as `famw-headers/0.1`
(`USER_AGENT` in `famw/headers.py`). Use the real version. **Done.**

### Found while doing step 1

Both were reproduced by running the code, and both are fixed.

**Step 1b. A redirect that is not a valid address crashes `famw headers`.**
**Done on 30 November 2026.** Pointing it at something that is not a web
server (an SSH port, say) crashed the same way and is fixed with it. A site that answers with `Location: /a b` (a space, which real sites do send)
or `Location: http://host:abc/` makes the command end in a Python traceback,
and `famw web` answers "The tool failed". Browsers encode such an address and
carry on.

- Encode what a browser would encode and follow it; for a target that still
  cannot be read, stop with a clear message and exit `2`.
- Done when: neither case shows a traceback.

**Step 1c. Text from the input can send control codes to the terminal.**
**Done on 30 November 2026** for all six tools. The reports quote what an
attacker wrote, and the command line printed it as it was. An email whose
subject or attachment name held terminal escape codes could recolour or hide
lines of the `famw phish` report or change the window title, and a line break
inside a value could start a made-up report line. The same was true of a
browser string in a log, a claim in a token, a package name in a lockfile, a
header a server sent and a URL in a text.

- Every text report now goes through one place, `famw/terminal.py`, which
  prints control characters, line breaks inside a value and right-to-left
  overrides as visible codes.
- `tests/test_terminal.py` gives each tool input with such characters in
  every quoted field and checks that none reaches the output.
- `--json` was already safe, because JSON escapes these characters.
- Still open: `famw web` is safe from escape codes, but whether a
  right-to-left override in an attachment name reorders the text on the page
  has not been checked. Step 6 (the browser checks) is the place for it.

Release these as **1.0.2**.

## Part 2: make the tests guard more

### Step 3. Run the coverage script in CI with a floor

**Done on 30 November 2026** with a floor of 95%, raised to 97% after step 4
brought the tests to 97.9%. The floor is the number after `--fail-under` in
`.github/workflows/tests.yml`. The numbers on GitHub's Linux matched the ones
measured on a Mac, module by module.

- Add a CI job that runs `scripts/coverage_report.py` and fails when the
  total drops below a floor. Suggested floor: 95%, just under today's 95.7%.
- Give the script a `--fail-under N` option so the floor lives in one place.
- Done when: CI is green today and goes red if a new untested function is
  added.

### Step 4. Test the HTTPS code of `famw headers` without the internet

**Done on 30 November 2026.** `famw/headers.py`, `famw/web.py`, `famw/cli.py`
and `famw/__main__.py` are at 100%, the total is 97.9% and the floor is 97%.
The certificates come from `scripts/make_test_certificates.py`. Not covered:
a site on port 443 (the tests cannot open that port, so the plain-HTTP check
is tested on its own) and a server that still speaks TLS 1.0 or 1.1, which
today's OpenSSL will not do.

The tests already run `fetch` against a server started on `127.0.0.1`, but
only over plain HTTP. The 34 statements of `famw/headers.py` that never run
are mostly the HTTPS ones: all of `tls_info` (TLS version, trust, expiry),
the second fetch after a certificate is refused, and a timeout.

- Start a local HTTPS server in the test, with a test certificate kept in
  `tests/`, and cover: an untrusted certificate, an expired one, the TLS
  version, a timeout.
- Also cover `python3 -m famw` (`famw/__main__.py`) and the start and stop of
  `famw web` (`run` in `famw/web.py`).
- Done when: `famw/headers.py` is above 95% and the floor from step 3 can be
  raised to 96%.

### Step 5. Run the tests on macOS and Windows too

**Started on 30 November 2026; macOS is green, Windows is not yet.** Done so
far, all on a Mac: CI jobs for macOS (Python 3.15) and Windows (Python 3.10
and 3.15), a `.gitattributes` that keeps line endings the same on every
system, and a fix for the one Windows problem that could be shown without
Windows: reading piped input and printing a report in the system's one-byte
encoding.

The first run on GitHub (30 November): Linux and macOS passed; both Windows
jobs stopped in the test that starts `famw web` on a port that is taken, and
were cancelled after six hours. On Windows the second server got the port,
so it served instead of refusing. Fixed on 1 December, not yet run on
Windows: `famw web` asks for its port exclusively there, that test can no
longer wait for ever, every CI job has a ten-minute limit, and the macOS and
Windows jobs list each test as it finishes. That test hid every test after
it, so the next run may show more.

CI is Linux only. The tools read files, open sockets and print text, and
nothing in the repository shows they were ever run on Windows.

- Add one macOS job and one Windows job (one Python version each is enough).
- Fix whatever fails: file encodings, line endings and paths are the likely
  ones.
- Done when: all three systems are green, or the README names what does not
  work on Windows.

### Step 6. Put the browser checks into the repository

The README says the page was checked in three browser engines and passes the
axe-core accessibility rules, but no file here repeats those checks.
`famw/webui/app.js` is 1,400 lines with no test of its own; the Python tests
cover only the server side.

- Add a script under `scripts/` that opens every tool with every sample in a
  real browser and fails on a page error or an accessibility finding.
- It needs a browser driver, so keep it out of the default test run and out
  of what `famw` itself installs. A separate CI job can run it.
- Done when: the claim in the README can be re-checked with one command.

## Part 3: keep it current and easy to release

### Step 7. Refresh the Public Suffix List on a schedule

The bundled list is the snapshot of 27 November 2026 and the README says it
changes every few weeks. Updating is by hand today: run the script, then edit
the date in the README.

- Let `scripts/update_public_suffix_list.py` also write the new snapshot date
  into the README.
- Add a monthly CI job that runs it and opens a pull request when the list
  changed.
- Done when: a new list arrives as a pull request with green tests and
  nothing to edit by hand.

### Step 8. Make a release one action

Releases are tags made by hand (`v1.0.0`, `v1.0.1`), and the README installs
from the Git address.

- Add a CI job that runs on a `v*` tag: check the tag matches the version in
  `pyproject.toml`, build the wheel, run `scripts/check_install.py` on it,
  and attach it to the GitHub release with that version's changelog section.
- Decision for you: also publish to PyPI, so `pip install famw` works. The
  job can do it once the name is registered.

### Step 9. Say how to report a security problem

famw reads emails, logs and tokens that an attacker wrote, and it has a local
web server. There is no `SECURITY.md`.

- Add a short `SECURITY.md`: where to report, what is in scope (the `famw
  web` protections listed in the README, the parsers), what is not.

## Part 4: close the limits the README names

Each of these is a limit the README already admits. In the order I would do
them; release as **1.1.0**.

### Step 10. `famw deps`: more lockfiles

The README lists seven that are not read. Start with the two Python ones,
because the Poetry reader and the TOML parser are already here:

1. `uv.lock` and `Pipfile.lock`.
2. `Cargo.lock` and `composer.lock`.
3. `go.sum`, `Gemfile.lock`, `bun.lock`.

Also: a tarball address on the public registry is listed as not checked
today; read the name and version from it and check it.

### Step 11. `famw logs`: small probes and addresses that work together

The README says what it missed on a real log: addresses that ask for only a
few WordPress folder or web shell names, and password guessing spread across
many addresses.

- Flag a known web shell or backup name at low severity even on the first
  request.
- Add one report section that looks across addresses: many addresses hitting
  the same login in the same window, or the same rare path.
- Check it again on the same kind of real log and write the numbers into the
  README, as before.

### Step 12. `famw ioc`: the names it still misses

From the README: a name in another script that is not in `xn--` form
(`münchen.de`), a name with a leading dot (`.evil.com`), and a name with no
space around it in a script that does not use spaces.

### Step 13. `famw phish`: brands and hosting platforms

- `--brands FILE` to add your own brand names; the built-in list is about 30.
- Use the private section of the Public Suffix List for hosting platforms
  (`github.io`, `uk.com`) instead of only famw's own list of 44, so two sites
  under one platform are told apart.

### Step 14. `famw jwt`: secrets by value, not only by name

Today a secret under a harmless claim name such as `data` is missed. Look at
the values too: private key blocks, well-known API key prefixes, another JWT
inside the payload, card numbers that pass the Luhn check.

## Left out on purpose

- Checking `RS256`, `ES256` and `EdDSA` signatures. It needs a cryptography
  library, and famw installs nothing.
- Reading the inside of an Outlook `.msg` file. Step 2 makes famw say so
  clearly instead.
- A network mode or a login for `famw web`. The README explains why it is
  local only.

## Decisions for you

1. The coverage floor in step 3: it is set to 97%, just under the measured
   97.9%; say if you want another number.
2. PyPI in step 8: publish or stay with the Git address.
3. Which lockfiles in step 10 matter most to you.
