# Changelog

What changed in each version of famw, newest first.

## Unreleased

### Fixed

- `famw phish` no longer gives a verdict on a file that is not an email. An
  Outlook `.msg` file, a PDF, a text file or an empty file was parsed as an
  email with no headers and reported as "no strong signs of phishing" with
  exit code `0`. Such a file is now refused with a message and exit code `2`,
  and a `.msg` file is named as one, with how to get an `.eml` instead. The
  page of `famw web` had a check for this that any text with a colon in its
  first lines got past; it uses the same check now.
- `famw phish` reads an email that has a byte order mark or blank lines in
  front of its headers. It used to read such a file as a message with no
  headers at all, and so missed every sender check.
- Text from the input can no longer send control codes to the terminal. The
  text reports of all six tools printed what they quoted as it was, so an
  email whose subject or attachment name held terminal escape codes could
  recolour or hide lines of the `famw phish` report or change the window
  title, and a line break inside a quoted value could start a made-up report
  line. The same went for a browser string in a log, a claim in a token, a
  package name in a lockfile, a header a server sent and a URL in a text.
  Control characters, line breaks inside a value and right-to-left overrides
  are now printed as visible codes (`\x1b`, `\n`, `\u202e`), in the reports,
  in `famw ioc --csv` and in error messages. `--json` output was never
  affected.
- `famw jwt` prints its report for a token whose claims hold half of a
  surrogate pair (`"\ud800"`). It stopped with a codec error before.
- `famw headers` no longer follows a redirect that leaves the web. A site
  could answer with `Location: file:///some/file` (or an `ftp:` or `data:`
  address) and famw opened it. Nothing from the file was shown or sent
  anywhere, but famw should not open a local file because a website said so,
  and what came next was wrong: with `--json`, and in `famw web`, the file was
  graded as if it were a page, and without `--json` the command crashed. Now
  only `http` and `https` addresses are ever opened, and such a redirect stops
  the check with a message and exit code `2`.
- `famw headers` no longer crashes on a redirect that a browser copes with.
  A `Location` with a space or an accented letter in it (`/new page`) ended
  the command in a Python traceback, and `famw web` said "The tool failed".
  Such an address is now percent-encoded the way a browser does it and
  followed, and so is an address you type. A redirect that cannot be read at
  all (a port that is not a number), and an answer that is not from a web
  server, stop the check with a message and exit code `2`.
- The reports no longer depend on the system's text encoding, which matters
  on Windows with Python 3.14 and older. There, output sent to a file or a
  pipe uses a one-byte encoding such as cp1252, so a report that quoted
  Japanese or an emoji stopped with an encoding error, and an error message
  about a file with such a name ended in a traceback. A character the output
  cannot hold is now printed as a code such as `\u65e5`. Piped input
  (`famw ioc`, `famw logs -`, `famw jwt -`) is read as UTF-8, the way files
  already were; before, it was read in that one-byte encoding.
- On Windows, `famw web` no longer starts on a port that is already in use.
  It asked for the port the way servers on Linux and macOS do, and on Windows
  that lets two programs listen on the same port: a second `famw web` started
  beside the first instead of saying the port was taken, and another program
  could have listened there too and answered in famw's place. The port is now
  asked for exclusively on Windows, so the second one gets the message and
  exit code `2`, as on the other systems. Found by the first test run on
  Windows, which waited six hours on that second server.
- `famw headers` names the address when a server hangs up before answering.
  The message was only the system's "Connection reset by peer".
- `famw headers` tells the server its real version. It said
  `famw-headers/0.1` whatever the version was.

### Added

- `scripts/coverage_report.py` shows which statements of famw the tests run,
  module by module, using only the standard library. With `--fail-under N`
  it exits with `1` when the total is under N percent, and CI now runs it
  that way with a floor of 97%.
- Tests for the HTTPS side of `famw headers`, run against a server started on
  this machine with the test certificates in `tests/certs/`: a certificate in
  order, an expired one, one for another host name and one nobody vouches
  for. With tests for `python3 -m famw` and for starting and stopping
  `famw web`, the tests now run 97.9% of the statements, up from 95.7%.

## 1.0.1 (2026-11-29)

Fixes to `famw ioc` from a review of how it finds domains. The other tools
are unchanged.

### Fixed

- The host behind any URL scheme is found. `ldap://evil.com/a` (as in a
  Log4Shell string), `ssh://`, `tcp://`, `wss://` and the like listed nothing
  before; now the URL and its host are both listed. A host is also read from
  a link without a scheme (`//cdn.evil.com/x.js`), a network share
  (`\\files.evil.com\share`), a wildcard (`*.evil.com`) and a URL with
  escaped slashes (`http:\/\/evil.com\/a`).
- An ending written alone no longer marks every file with that ending as a
  domain. One `[.]md` or one regular expression such as `\.zip$` used to make
  `README.md` or `invoice.zip` appear in the domain list.
- An escaped dot (`setup\.sh`) is still read as a dot but no longer counts as
  defanged.
- A function call (`logger.info(...)`, `match.group(1)`) and an ending on its
  own (`co.uk`) are no longer listed as domains.
- A URL host written with a trailing dot (`http://evil.com./x`) is listed as
  a domain.
- A name made of one number is found: `163.com`, `360.cn`, `51.la`. Times
  (`10.30.am`, `10.am`) and list numbers (`1.in`) are still left out.
- A name with one of the 55 ambiguous endings is listed when it starts with
  `www.` (`www.evil.zip`).
- Two sentences run together (`dropped.It then ran`) are no longer read as a
  domain.
- Large inputs no longer take time that grows with the square of their size.
  20,000 defanged domains took 13 seconds and a 200,000-character string
  with no spaces took 57 seconds on the machine they were measured on; both
  now take under a tenth of a second.

### Added

- 27 tests for `famw ioc`, covering these fixes and rules that had no test:
  what may come before and after a name, all 55 ambiguous endings, and the
  text after a URL or an email address.

## 1.0.0 (2026-11-28)

The first version meant to be installed and relied on. The six tools and the
web page are the same ones as in 0.1.0; this version closes the gaps the
README used to list as limits, and adds the checks that keep it working.

### Added

- `famw deps` reads `yarn.lock` (Yarn 1 and Yarn 2+), `pnpm-lock.yaml`
  (lockfile versions 5, 6 and 9) and `poetry.lock`, next to
  `package-lock.json` and `requirements.txt`. The kind of file is recognised
  from its contents, so a pasted lockfile works in the web page too.
- `famw deps --exclude NAME` keeps a package name off the network. Yarn 2+
  and pnpm lockfiles do not record which registry a package came from, so
  private packages cannot be held back automatically there; the report says
  so, and this option covers it.
- `famw deps` scores CVSS 4.0 vectors. An advisory that carries only a 4.0
  vector now has a score, and gets a level from it when the database states
  none.
- The Public Suffix List is bundled (snapshot 2026-11-27). `famw phish` uses
  it to find the registered part of a domain name and `famw ioc` uses it to
  know which endings exist: 1,446 instead of the roughly 440 famw knew
  before. `scripts/update_public_suffix_list.py` fetches a newer copy.
- `famw logs` reads lines that begin with `vhost:port` (Apache's
  `vhost_combined` format) and recognises four more known exploits: DedeCMS
  `sys_verifies.php`, UEditor `catchimage`, Joomla SP Page Builder and
  FCKeditor's file manager.
- Tests run on GitHub for every push and pull request, on Python 3.10 to
  3.15, and a second job installs famw and checks the installed copy with
  `scripts/check_install.py`.
- A licence: famw is under the MIT licence (`LICENSE`).
- This changelog.

### Changed

- `famw ioc` treats 55 endings that are mostly file extensions or words in
  code (`.sh`, `.zip`, `.name`, `.map` and others) as domains only when the
  text marks the name as one. There were 14 before; the wider list of
  endings needed 41 more to keep code from being read as domains.
- `famw web`: the faint text and the severity colours are darker in the
  light theme and lighter in the dark one, so that small text meets the
  4.5:1 contrast that WCAG AA asks for. Section titles are second-level
  headings instead of third-level, and the narrow segments of the indicator
  bar are at least 24 pixels wide.
- The version is 1.0.0.

### Fixed

- An installed famw (`pip install .`) had no sample files, so `famw web`
  showed no sample buttons. The samples now ship inside the package.
- `famw deps` labelled an npm alias that is a direct dependency as indirect.
- `famw deps` suggested no fix for an advisory whose affected range starts
  above the installed version.
- `famw logs` called any request containing `file://` path traversal. Only
  `file:///` and `file://localhost/` count now; the looser rule was wrong on
  a real log.
- The example output in the README had lines left out without saying so.
  Every gap is now marked with `...`, and a test fails if an example stops
  matching what the tool prints.

### Checked

- The lockfile readers against the tools that own each format (PyYAML,
  `@yarnpkg/lockfile`, `tomllib`) on real lockfiles from React, Babel, Yarn,
  Vite, Vue and Poetry: the same packages every time.
- CVSS 4.0 scores against the Red Hat calculator and the `cvss` Python
  library on 95,977 generated vectors: no differences.
- `famw logs` on three public access logs (202,066 lines). The numbers are in
  the README.
- `famw web` in Chromium, and in the Linux builds of Firefox and WebKit that
  Playwright ships. Safari itself has not been checked.
- `famw web` against the automated accessibility rules of axe-core, on every
  page with every sample in both themes. It flagged 372 elements, nearly all
  of them text contrast; all are fixed. No screen reader was used.
- `famw logs` on a `vhost_combined` log written by a real Apache 2.4.

## 0.1.0 (2026-11-28)

The first six tools, each a subcommand with `--json` output and made-up
samples to try: `famw phish`, `famw logs`, `famw ioc`, `famw deps`,
`famw headers` and `famw jwt`. `famw web` serves all six as one page on
`127.0.0.1`.
