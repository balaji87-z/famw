# famw

[![tests](https://github.com/balaji87-z/famw/actions/workflows/tests.yml/badge.svg)](https://github.com/balaji87-z/famw/actions/workflows/tests.yml)

Small security tools for everyday analyst work. One command per tool, plain
Python, no packages to install. Use them from the terminal, or run
`famw web` for the same tools as a page in your browser.

| Command | What it does |
| --- | --- |
| `famw phish` | Checks a saved email for signs of phishing |
| `famw logs` | Finds attacks in a web server access log |
| `famw ioc` | Pulls IPs, domains, URLs, hashes and CVE numbers out of any text |
| `famw deps` | Checks a lockfile for vulnerable or malicious package versions |
| `famw headers` | Grades a website's security headers, cookies and HTTPS setup |
| `famw jwt` | Reads a JSON Web Token and reports what is wrong with it |
| `famw web` | Opens all of the above as one page in your browser |

## Running it

Python 3.10 or newer is all you need.

```sh
python3 -m famw phish samples/phish/paypal_account_limited.eml
```

Or install the `famw` command: `pip install .` from a copy of this
repository, or without one:

```sh
pip install git+https://github.com/balaji87-z/famw@v1.0.1
```

Every tool takes `--json` for machine-readable output. The tools that judge
something exit with `0` when they found nothing notable, `1` when they found
something worth a look, and `2` when they could not run. `famw ioc` only
extracts, so it exits `0` whenever it ran.

The reports quote text an attacker wrote: a subject line, a log line, a claim
in a token. So that such text cannot take over your terminal, the text
reports print control characters, line breaks inside a quoted value and
right-to-left overrides as visible codes such as `\x1b`, `\n` and `\u202e`.
`--json` output writes them as JSON escapes, as JSON always does.

Run the tests with:

```sh
python3 -m unittest discover -s tests -t .
```

The tests do not use the network. Set `FAMW_LIVE=1` to also run the ones that
talk to real services.

To see how much of the code the tests run, module by module:

```sh
python3 scripts/coverage_report.py --missing
```

That runs the same tests and lists the statements they never reached. It uses
Python's own tracing hook, so there is still nothing to install. Add
`--fail-under 97` to make it exit with `1` when the tests run less than 97% of
the statements; CI does that on every push, so the number cannot drop
unnoticed.

What changed in each version is in [CHANGELOG.md](CHANGELOG.md).

## `famw web`: every tool in your browser

```sh
python3 -m famw web
```

That starts a small server on this machine and opens the page. Each tool has
its own kind of readout: a verdict dial and sender seals for an email, traffic
over time for a log, a grade ring for a site, the three colour-coded parts of
a token. Press `Ctrl+C` in the terminal to stop it.

![The overview page: six tools, each with a small picture of its readout](docs/web-overview.png)

| | |
| --- | --- |
| ![Phishing analyzer: score dial, sender checks and the envelope](docs/web-phish.png) | ![Web log attack finder: traffic over time with flagged addresses in red](docs/web-logs.png) |

Nothing extra to install. The server is Python's own `http.server` and the
page is three files in `famw/webui/` with no framework, no build step and
nothing loaded from the internet, so it works offline. The four offline tools
stay offline; `deps` still asks osv.dev and `headers` still fetches the address
you name, and the page says so before you run them.

Using it:

- Paste into the box, drop a file onto it, or use "Choose file". Each tool has
  sample buttons that load a file from `samples/` and run it.
- `.gz` logs are unpacked in the browser. Files up to 25 MB.
- `1` to `6` switch tools, `0` goes to the overview, `/` jumps to the input,
  `Ctrl+Enter` (`⌘+Enter` on a Mac) runs, `T` switches between the dark and
  light themes.
- "Copy JSON" and "Save" give the same report the command line prints with
  `--json`. "Print" lays the readout out for paper or PDF.

Options: `--port PORT` (default 8765; `0` picks any free port) and
`--no-browser`.

How it is kept safe, since a page in a browser can be reached by other pages:

- It listens on `127.0.0.1` only. There is no option to open it to a network.
- It answers only when the `Host` header names this machine, which stops
  another website reaching it by pointing its own domain at `127.0.0.1`.
- Requests that run a tool must come from the page itself and must be JSON,
  so a form or script on another site open in the same browser cannot make
  the server fetch an address or read anything back.
- The page is served with a Content-Security-Policy of `default-src 'none'`
  plus its own files, and every report is drawn with `textContent`, never
  `innerHTML`. That matters here more than usual: the reports quote emails,
  log lines and tokens that an attacker wrote.
- What you paste stays in the tab's memory. No history, nothing written to
  disk; the only thing saved is your theme choice.

Limits to know about:

- It is a local tool, not a service. Putting it behind a reverse proxy to
  share it would defeat the `Host` check on purpose; there is no login.
- Other programs running on this machine can call it, the same as they could
  run `famw` themselves.
- A very large log is slow to paste into a text box; choose the file instead,
  or use the command line.
- The pictures need JavaScript. Without it the page says so and points at the
  command line.
- The page was checked in three browser engines at desktop and phone widths,
  in both themes: Chromium on macOS and Linux, and Firefox and WebKit (the
  engine inside Safari) as the Linux builds Playwright ships. Safari itself
  and Firefox on macOS or Windows have not been checked.
- Every page, with every sample, passes the automated accessibility rules of
  axe-core (WCAG 2.2 A and AA) in both themes: contrast, headings, names and
  button sizes. Those rules catch what a program can measure; nobody has
  used the page with a screen reader.

## `famw phish`: phishing email analyzer

Give it an email saved as `.eml` (in Gmail: "Download message"; in Outlook on
the web, the new Outlook and Outlook for Mac: "Save as" or "Download"). It
reads the file only. It never opens a link, never runs an attachment and
never goes online.

```
$ python3 -m famw phish samples/phish/paypal_account_limited.eml
Phishing check: samples/phish/paypal_account_limited.eml
Verdict: LIKELY PHISHING (score 100/100)
  ...
Sender checks (recorded by mx.inbox.example)
  SPF   fail
  DKIM  none
  DMARC fail

Findings (10)
  [HIGH  ] Sender name claims to be paypal but the address is at paypa1-support.example
           "PayPal Support" <service@paypa1-support.example>
  [HIGH  ] Sender domain paypa1-support.example swaps characters to look like 'paypal'
           service@paypa1-support.example
  [HIGH  ] DMARC failed: paypa1-support.example did not authorise this message
           The receiving server could not tie the message to the domain in the From line.
  [HIGH  ] Link text shows paypal.com but the link goes to paypa1-support.example
           Shown as "https://www.paypal.com/signin", really http://paypa1-support.example/signin?id=8841
  ...
```

What it checks:

- **Sender checks.** The SPF, DKIM and DMARC results the receiving mail server
  wrote into the message. Only the topmost `Authentication-Results` header is
  trusted, because the sender can put fake ones lower down.
- **Who it claims to be.** A sender name that uses a brand ("PayPal Support")
  while the address is on another domain, a sender name that shows a different
  email address, and a Reply-To that sends answers somewhere else.
- **Lookalike domains.** Swapped characters (`paypa1`, `arnazon`), one letter
  off (`paypall`), a brand name on someone else's domain
  (`paypal-secure-login.com`, `paypal.com.account-check.xyz`), and non-Latin
  characters.
- **Links.** Text that shows one site while the link goes to another, raw IP
  addresses, the `@` trick, link shorteners, `javascript:` links, unusual
  ports, pages on free hosting platforms (`pages.dev`, `blogspot.com`,
  `vercel.app` and others), and forms inside the email. Outlook Safe Links,
  Proofpoint and Google redirect wrappers are unwrapped first so the real
  target is checked.
- **Attachments.** Programs and scripts, programs disguised as documents
  (`Invoice.pdf.exe`), Office files with macros, web page files, and archives.
- **Wording.** Phrases that push the reader to act fast.

Each finding adds to a score: high 40, medium 20, low 8, capped at 100. A score
of 60 or more is "likely phishing", 25 or more is "suspicious".

Limits to know about:

- A low score is not proof that a message is safe. The tool only sees what is
  in the file. A message sent from a hacked real account passes every sender
  check.
- It does not look inside attachments or follow links, so it cannot say what a
  shortened link or a file really contains.
- It reads `.eml` only. Classic Outlook for Windows saves `.msg` files, which
  it cannot read. Given one of those, or any other file that does not start
  with email headers, it says so and exits with `2` instead of giving a
  verdict.
- Brand matching covers about 30 well-known names (see `famw/domains.py`). A
  brand that is not on the list is not detected.
- Most real phishing links do not imitate a brand in the address at all. Of
  289 hostnames in the OpenPhish public feed on 27 November 2026, the
  lookalike check matched 27; another 218 were plain pages on free hosting
  platforms, which the tool only notes at low severity because honest sites
  use those platforms too.
- Where a registry's part of a name ends (`co.uk`, `com.kw`, `k12.ca.us`) comes
  from a bundled copy of the [Public Suffix List](#the-public-suffix-list),
  so two companies under a rare country ending are told apart. Only the
  list's registry section is used. Endings run by companies, such as `uk.com`
  or `github.io`, are not: two different sites under `uk.com` count as one
  domain, and hosting platforms come from famw's own list of 44 (see
  `famw/domains.py`).
- The emails in `samples/phish/` are made up for testing. They use reserved
  example domains and addresses.

## `famw ioc`: IOC extractor

Paste or pipe in any text (a threat report, an alert, an email, a chat log)
and get back the indicators of compromise in it. Reports usually write
indicators "defanged" so nobody clicks them (`hxxp://evil[.]com`,
`1[.]2[.]3[.]4`, `user[@]evil[.]com`); those are read as the real thing.

```
$ python3 -m famw ioc samples/ioc/threat_report.txt
20 indicators found

URLs (4)
  https://invoice-portal.example/view?id=4471
  http://203.0.113.45:8080/view.php
  ...
Domains (4)
  invoice-portal.example
  cdn-updates.example  (x2)
  panel.papercrane.sh
  ...
SHA-256 hashes (1)
  d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592  (x2)

CVE numbers (2)
  CVE-2026-21887
  CVE-2025-0411
```

It finds URLs, domains, IPv4 and IPv6 addresses, email addresses, MD5, SHA-1,
SHA-256 and SHA-512 hashes, and CVE numbers. Repeats are merged and counted.

A URL can have any scheme, not only `http` and `ftp`: `ldap://evil.com/a`
inside a Log4Shell string, `ssh://`, `tcp://` and `wss://` are listed, and so
is the host of each. A host is also read from a link without a scheme
(`//cdn.evil.com/x.js`), from a network share (`\\files.evil.com\share`), from
a wildcard (`*.evil.com`) and from a URL whose slashes are escaped
(`http:\/\/evil.com\/a`), as in JSON.

Options:

- `--csv` or `--json` for output you can load into a spreadsheet or a SIEM.
  Each row has the type, the value, how many times it appeared and the line
  it first appeared on.
- `--defang` prints URLs, domains, IPs and emails in the safe style, ready to
  paste into a ticket or a chat.
- `--types ip,hash` keeps only some types.
- `--internal` keeps private and loopback addresses (`10.0.0.5`,
  `192.168.1.20`, `127.0.0.1`), which are dropped by default because they mean
  nothing outside one network.

With no file name it reads standard input, so this works:

```sh
pbpaste | python3 -m famw ioc --defang
```

A name counts as a domain when its ending is a real top-level domain: all
1,446 in the bundled [Public Suffix List](#the-public-suffix-list), plus
`.example`, `.test`, `.local`, `.internal` and `.lan`, which reports and
internal hosts use.

Things it deliberately leaves out: version numbers that look like IP
addresses (`version 1.2.0.4`, `10.0.19045.3803`), clock times that look like
IPv6, and names whose ending is a real top-level domain but far more often
something else. There are 55 such endings: file extensions (`setup.sh`,
`README.md`, `payload.zip`, `update.cab`, `Main.java`), words in code
(`os.name`, `file.read`, `array.map`) and the tail of app identifiers
(`com.bank.android`). A name ending in one of them is listed only when the
text marks it as a domain, by writing it defanged (`evil[.]name`), using it
in a URL or starting it with `www.` (`www.evil.zip`). The full list is
`AMBIGUOUS_TLDS` in `famw/ioc.py`. A backslash
before the dot (`setup\.sh`) is not such a mark, because that is how a regular
expression writes a file name.

Four more things are left out whatever their ending: a name directly followed
by `(`, which is a function call (`logger.info(...)`, `match.group(1)`); an
ending on its own (`co.uk`), which nobody can register; two sentences run
together (`dropped.It then ran`); and numbers that are a time or a list
number (`10.30.am`, `1.in`). A name made of one longer number, such as
`163.com`, is listed.

Limits to know about:

- It extracts; it does not judge. A domain in the output is a domain that was
  mentioned, not a domain that is known to be bad. A report that names
  `google.com` as the thing being imitated will list `google.com`.
- A real domain with one of the 55 ambiguous endings, written plainly
  (`cvv2.name`), is missed. That is the price of not listing `os.name` from
  every code snippet. If it is part of a URL, the URL and the domain are both
  listed.
- Code still produces false matches on endings that are mostly domains:
  `socket.io`, `self.id`, `System.Net`. Read the domain list of a report that
  quotes code with that in mind.
- Some real names are still missed: a name in another script unless it is
  written in its `xn--` form (`münchen.de`), a name with a leading dot
  (`.evil.com`), and a name with no space between it and text in a script
  that does not use spaces (`访问evil.com下载`).
- The 55 endings were chosen by measurement on 28 November 2026. Against the
  earlier built-in list of about 440 endings, the full list found 115 more
  domains across 48 endings (`.casa`, `.ooo`, `.ovh`, `.moe` and others) in 190
  of Palo Alto Unit 42's public indicator files, and added 20 false matches
  in 5 MB of Python and JavaScript source, where the 440-ending list already
  made 534.
- A 32-character hex string is called an MD5 hash even if it is really
  something else of the same shape, such as an ID.
- Checked against real data once: on the OpenPhish public feed of 27 November
  2026 it returned all 300 URLs exactly and listed all 289 hostnames.
  `samples/ioc/threat_report.txt` is made up.

## `famw deps`: dependency checker

Give it a lockfile. It asks the public [OSV database](https://osv.dev) about
every exact version in the file and reports the ones with known
vulnerabilities or reported as malicious.

| File | Written by |
| --- | --- |
| `package-lock.json` | npm (lockfile versions 1, 2 and 3) |
| `yarn.lock` | Yarn 1, and Yarn 2 and later (two different formats under one name) |
| `pnpm-lock.yaml` | pnpm (lockfile versions 5, 6 and 9) |
| `poetry.lock` | Poetry |
| `requirements.txt` | pip, with exact versions (`name==1.2.3`) |

The kind of file is worked out from what is in it, not from its name, so a
renamed or pasted file works too.

```
$ python3 -m famw deps samples/deps/package-lock.json
Dependency check: samples/deps/package-lock.json
  8 npm package versions checked against osv.dev, 6 with known problems
  1 entry not checked:
    - @acme/internal-ui 2.4.1: comes from npm.acme.example, not the public npm registry

flatmap-stream 0.1.1  (indirect)  [MALICIOUS]
  malicious  MAL-2025-20690
             Malicious code in flatmap-stream (npm)
  ...
  what to do: remove it, and treat any secret on a machine that installed it as stolen
  ...
minimist 1.2.0  (indirect, dev only)  [CRITICAL]
  critical   GHSA-xvch-5gv4-984h  CVE-2021-44906
             Prototype Pollution in minimist
             fixed in: 1.2.6
  ...
  what to do: upgrade to 1.2.6 or later (nothing is known against 1.2.6)
  ...
lodash 4.17.15  (direct)  [HIGH]
  ...
  what to do: upgrade past 4.18.0; that version fixes these but has 1 other known problem, so take the newest release

Total: 1 malicious, 4 critical, 15 high, 20 moderate, 1 low
```

For each affected package it shows whether you depend on it directly, whether
it is only used for development, the worst three advisories (`--all` lists
every one), and the version that fixes each. The suggested upgrade is itself
looked up, so the tool tells you when that version has newer problems of its
own.

Options: `--min-severity high` to hide lesser problems, `--no-dev` to leave
out development-only packages, `--exclude NAME` to keep a package name off
the network (`*` matches anything, as in `--exclude '@acme/*'`; repeat it for
more), `--all`, `--json`.

This tool needs internet access, and it sends package names and versions to
`api.osv.dev`. Packages that the lockfile says came from somewhere other than
the public registry (a private registry, a git repository, a tarball, a folder)
are not sent, so their names stay private; they are listed as not checked.
That works for `package-lock.json`, Yarn 1's `yarn.lock` and `poetry.lock`,
which record where each package came from. **Yarn 2+ and pnpm lockfiles do not
record the registry**, so famw cannot tell a private package from a public one
in them and sends every name. Use `--exclude` for those; the report reminds
you each time.

Which packages are "direct" and "dev only":

- `package-lock.json` and `pnpm-lock.yaml` say both themselves.
- `yarn.lock` does not. famw reads the `package.json` in the same folder (and
  the workspaces it names) to find out. Without one, a Yarn 1 file gets no
  labels and a Yarn 2+ file gets "direct" but not "dev only", and `--no-dev`
  leaves everything in.
- `poetry.lock` says which packages are development-only (the `groups` or
  `category` field; some Poetry 1.x releases, 1.8 among them, write neither),
  but not
  which you depend on directly.

A package is called development-only when something in `devDependencies`
leads to it and nothing in the ordinary dependencies does.

Limits to know about:

- It reports what is known. A package version with no advisory is not proven
  safe, and a malicious version is only flagged once someone has reported it.
- It does not check whether your code actually uses the vulnerable part of a
  package.
- `requirements.txt` entries without an exact version (`flask>=2`) cannot be
  checked and are listed as skipped. If nothing in a file can be checked, the
  tool says so and exits with `2` instead of calling the file clean.
- The YAML and TOML lockfiles are read by small parsers written for what
  Yarn, pnpm and Poetry actually write, not by a full YAML or TOML library,
  because famw installs nothing. They were compared with the real thing on 28
  November 2026: the same packages as PyYAML, `@yarnpkg/lockfile` and Python's
  `tomllib` find in the lockfiles of React (2,041 packages), Babel (1,561),
  Yarn itself (2,050), Vite at three pnpm lockfile versions (1,057 to 1,212),
  Vue (643) and Poetry at three versions (77 to 83). A hand-edited file that
  uses YAML or TOML features those tools never write may be misread.
- Not read: `Pipfile.lock`, `uv.lock`, `bun.lock`, `Cargo.lock`, `go.sum`,
  `Gemfile.lock` and `composer.lock`.
- A package installed from a tarball address is listed as not checked even
  when the address is on the public registry.
- The severity level is the one the advisory database gives. Where it gives
  none, the level comes from the advisory's CVSS score, 3.x or 4.0, and an
  advisory with neither shows as "unrated". The 4.0 scoring follows the
  method and tables FIRST publishes; on 95,977 generated vectors it gave the
  same score as the Red Hat calculator and the `cvss` Python library every
  time, and on the sample lockfile the five advisories that carry only a 4.0
  vector land on the level GitHub states for them.
- Checked on 27 November 2026 against `npm audit` on the sample lockfile: both
  flag the same six packages with the same number of advisories each, apart
  from the malicious-package record, which only OSV has. Two real project
  lockfiles (226 and 147 packages) came back clean in both tools.

## `famw headers`: security header grader

Give it a web address. It fetches the page the way a browser would, follows
redirects, and grades the protections the server switches on. It sends a few
ordinary GET requests and nothing else, so it is safe to point at any site.
A redirect is followed only to another `http` or `https` address; if a site
redirects anywhere else, such as to a `file:` address, famw stops and says so.

```
$ python3 -m famw headers example.com
Security headers: https://example.com
Grade: F (20/100)

  FAIL  Content-Security-Policy  (-25)
        missing, so the browser will run any script an attacker manages to inject
        fix: start from  Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'  and loosen it only where the site breaks
  FAIL  Strict-Transport-Security  (-20)
        missing, so a first visit over HTTP can be intercepted before the redirect
        fix: add  Strict-Transport-Security: max-age=31536000; includeSubDomains
  ...
  PASS  Certificate
        trusted, expires 2027-02-22 (86 days left)
  ...
```

What it checks, and the most each can cost out of 100:

| Check | Points | What fails it |
| --- | --- | --- |
| HTTPS | 100 | Page served over plain HTTP |
| Certificate | 100 | Not trusted by browsers (expired, wrong host name, self-signed); 5 if it expires within 14 days |
| Content-Security-Policy | 25 | Missing, report-only, or allows inline scripts, `eval()` or scripts from anywhere |
| Strict-Transport-Security | 20 | Missing; 8 if shorter than 180 days |
| TLS version | 20 | Connection used TLS 1.0 or 1.1 |
| Cross-origin access | 20 | Server trusts any website that asks, with cookies included |
| HTTP to HTTPS redirect | 15 | Plain HTTP address serves content instead of redirecting |
| Clickjacking protection | 10 | No `X-Frame-Options` and no CSP `frame-ancestors` |
| Cookies | 12 | Missing `Secure`, `HttpOnly` on session-like cookies, or `SameSite` |
| X-Content-Type-Options | 5 | Not `nosniff` |
| Referrer-Policy | 5 | Missing or a value that leaks full addresses |
| Software details | 5 | `Server` or `X-Powered-By` advertise version numbers |
| Permissions-Policy | 2 | Missing |

Grades: A is 90 or more, B 75, C 60, D 45, F below that. The command exits
with `1` when the grade is below B; change that with `--fail-below`.

Every failed check comes with the header line to add.

Limits to know about:

- Headers show what the server asks the browser to enforce. A perfect grade
  does not mean the application behind it has no vulnerabilities, and a poor
  grade does not mean it has been broken into.
- It grades one address. Other pages on the same site, and anything behind a
  login, can send different headers and cookies.
- The Content Security Policy check looks for the common weaknesses only. It
  does not prove a policy is free of bypasses.
- It reports the TLS version this machine negotiated. It does not test
  whether the server would also accept older versions or weak ciphers; use a
  dedicated TLS scanner for that.
- The scoring weights are this tool's own. Compared with Mozilla's HTTP
  Observatory on 27 November 2026: github.com is A here (98) and A+ there;
  example.com is F in both.

## `famw logs`: web log attack finder

Give it one or more nginx or Apache access logs (the usual "combined" or
"common" format, also with the site name in front as Apache's
`vhost_combined` writes it; `.gz` files and `-` for standard input also work).
It groups what it finds by client address, worst first.

```
$ python3 -m famw logs samples/logs/access.log
Web log check: samples/logs/access.log
  643 requests from 66 addresses, 24 Nov 2026 01:05 to 24 Nov 2026 21:55 (UTC)
  1 of 644 lines were not in a format this tool reads

Addresses with attack activity: 5 (5 high)
  ...

203.0.113.9  [HIGH]  62 requests
  browser string: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.3
  Password guessing [high]: 61 login attempts, mostly on /wp-login.php; busiest: 61 in 5 min from 24 Nov 10:14
      answers: 60 x 200, 1 x 302
      possible successful login: answer changed to 302 at 24 Nov 10:17:03 after 60 x 200
  ...

203.0.113.140  [HIGH]  31 requests
  browser string: Mozilla/5.0 (compatible; scanner)
  Probing for sensitive files [high]: 8 requests, on /.env, /.git/config, /.aws/credentials
      answers: 7 x 404, 1 x 200
      server answered with success, so these may be exposed: /backup.sql
  ...
```

What it recognises:

- **Password guessing.** Many login attempts from one address inside a short
  window (10 in 5 minutes by default). A login attempt is a `POST` to a login
  address such as `/login` or `/wp-login.php`, or any request answered `401`.
  If the answer changes after a long run of identical ones, it says a login
  may have succeeded.
- **Injection attempts** in the requested address: SQL injection, cross-site
  scripting, path traversal and command injection. The address is URL-decoded
  twice first, so double-encoded payloads are caught.
- **Known exploits**, such as Log4Shell (also when it is sent in the browser
  string), the Apache `cgi-bin` traversal, old router bugs and upload holes in
  common content management systems and editors (ThinkPHP, DedeCMS, UEditor,
  FCKeditor).
- **Probing for sensitive files** such as `/.env`, `/.git/` and database
  backups. This becomes high severity when the server answered with success,
  because the file may really be exposed.
- **Scanners**: tools that name themselves in the browser string (sqlmap,
  nikto, nuclei and others), and any address that asks for 20 or more
  different addresses that do not exist.

Injection findings are medium severity when every request was refused and high
when at least one got a success answer.

Useful options: `--login-threshold`, `--window` (minutes), `--scan-threshold`,
`--top` (how many addresses to show).

Limits to know about:

- It only sees what the log records. The body of a `POST` is not logged, so
  attacks sent in a form are invisible, and so is which password was tried.
- A success answer does not prove an attack worked, and a redirect after many
  failed logins does not prove a break-in. Both are leads to check.
- Matching is by pattern, so unusual payloads are missed and an odd but
  harmless address can be flagged.
- Everything behind one shared address (an office, a proxy, a CDN) is counted
  as one client. If your server sits behind a proxy, log the real client
  address first.
- Password guessing spread slowly across many addresses stays under the
  per-address threshold.
- Times with no time zone in the log are read as UTC.
- `samples/logs/access.log` is made up (`scripts/make_sample_log.py` writes
  it).

Checked against real logs on 28 November 2026. None of them is in this
repository; the addresses are below.

| Log | Lines | Read | Addresses flagged |
| --- | --- | --- | --- |
| nginx, a package download server, 19 days in 2015 ([Elastic examples](https://github.com/elastic/examples/tree/master/Common%20Data%20Formats/nginx_logs)) | 51,462 | all | 0 of 2,660 |
| Apache, a personal site, 4 days in 2015 ([Elastic examples](https://github.com/elastic/examples/tree/master/Common%20Data%20Formats/apache_logs)) | 10,000 | all | 1 of 1,753 |
| Apache, [secrepo.com](http://www.secrepo.com/self.logs/)'s own log, 10 September to 25 November 2026 | 140,604 | all | 163 of 31,802 |

What the real logs showed:

- Every line was read, including IPv6 clients and requests that name the
  whole address the way a proxy would.
- The nginx log is clean and the tool says so. Two thirds of its answers
  are 404, but for the same two download addresses over and over, which is
  not scanning.
- The one address flagged in the small Apache log asked for an FCKeditor
  upload page that does not exist there: a real probe.
- On secrepo.com it flagged 3 addresses at high severity (a ThinkPHP exploit
  and a file-write attempt that got success answers), 111 at medium (68
  sending known exploits, 41 scanning for addresses, 2 path traversal) and 49
  at low (asking for `/.env` and the like, none answered with success).
- Two things were wrong and are fixed. A crawler following a broken link
  that contained `file://` was reported as path traversal. And four kinds of
  exploit attempt present in the log were not recognised at all: before the
  fix the same log gave 96 flagged addresses, not 163.
- What it still misses there: small probes. An address that asks for only a
  handful of WordPress folder names (`/wp`, `/old`, `/backup`) or web shell
  names (`/1.php`, `/ak.php`) stays under the threshold of 20 missing
  addresses, and nothing ties different addresses together.
- Search engine and AI crawlers that replay addresses they found in
  published logs are flagged for the exploit they repeat. The browser string
  is shown with each address so you can tell.
- None of the three public logs uses the `vhost_combined` format. It was
  checked on a test server instead: Apache 2.4 with two sites and Debian's
  `vhost_combined` definition, sent 65 requests over IPv4 and IPv6, including
  ones that are not HTTP at all. Every line was read, and the report was the
  same as the one from the plain `combined` log of the same requests.

## `famw jwt`: JWT inspector

Give it a JSON Web Token: the token itself, a file holding one, or `-` to read
one from standard input. Anything around the token (a `Bearer` prefix, a line
from a log, a field in a JSON response) is ignored. It works offline and never
contacts the service that issued the token.

```
$ python3 -m famw jwt samples/jwt/weak_secret.jwt
JWT check: samples/jwt/weak_secret.jwt
Algorithm: HS256   Signature: 32 bytes, verified

Header
  alg           HS256
  typ           JWT

Payload
  sub           2002  <- who it is about
  email         user@example.com
  api_key       live_51H0redacted
  iat           1794560400 (2026-11-13 09:00:00 UTC)  <- issued at

Findings (5)
  [HIGH  ] The signing secret is guessable: 'secret'
           It was found by trying 74 common secrets, so anyone can mint valid tokens.
           fix: Sign with at least 32 random bytes from a password manager or secrets store, and rotate now.
  [HIGH  ] The token never expires
           There is no 'exp' claim, so a stolen copy keeps working until the key changes.
           fix: Set 'exp' to a short lifetime, minutes for an access token, and use a refresh token for the rest.
  [HIGH  ] The payload carries a secret-looking claim: api_key
           Anyone holding the token can read the payload; it is only base64, not encryption.
  ...
```

What it checks:

- **The signature.** `alg: none`, a missing `alg`, an empty signature section,
  and an algorithm name it does not recognise.
- **The secret.** For `HS256`, `HS384` and `HS512` it tries a built-in list of
  74 common secrets (`secret`, `changeme`, `your-256-bit-secret` and the
  like). If one of them signs the token, anyone can mint valid tokens.
  `--wordlist FILE` uses your own list instead; `--no-crack` skips this.
  `--secret SECRET` checks the signature against a secret you already have.
- **Header fields that pick the key.** `jku`, `x5u`, `jwk` and `x5c` all tell
  the verifier where to find the key. A verifier that trusts them lets whoever
  holds the token choose the key that checks it.
- **The key id.** A `kid` containing `../`, a null byte, shell characters or
  SQL keywords is someone trying to make the verifier read a file, run a
  command or change a query.
- **Lifetime.** No `exp` at all, an `exp` already passed, a lifetime longer
  than a day, an `iat` in the future, an `nbf` not reached yet, and time
  claims written as text instead of numbers.
- **What the payload carries.** Claim names that look like a password, an API
  key, a card number or a national id, at any depth. A JWT payload is base64,
  not encryption: anyone holding the token can read it.
- **Replay protection.** A missing `iss`, `aud` or `jti`.

Findings are high, medium, low or information, worst first. The command exits
with `1` when anything high or medium was found.

`RS256`, `PS256`, `ES256` and `EdDSA` signatures are reported but not checked:
that needs the issuer's public key and a cryptography library, and famw uses
only what comes with Python.

Limits to know about:

- It reads the token. It cannot tell you whether the service that issued it
  actually checks the signature, the expiry or the audience. A token with no
  findings can still be accepted by a server that verifies nothing, and the
  only way to know is to test the server.
- Guessing the secret only covers the built-in list or the list you give it.
  Nothing found means nothing in that list matched, not that the secret is
  strong. For a real attempt use hashcat mode 16500 with a large wordlist.
- The secret-in-payload check matches claim names, not values. A secret stored
  under a harmless name such as `data` is missed.
- Expiry is judged against this machine's clock in UTC.
- `samples/jwt/*.jwt` are made up; `scripts/make_sample_jwt.py` writes them.
  The samples deliberately include an unsigned token, a token signed with
  `secret`, and one whose header tries to redirect the key lookup.

## The Public Suffix List

`famw/data/public_suffix_list.dat` is a copy of the
[Public Suffix List](https://publicsuffix.org), maintained by Mozilla and the
community: the list browsers use to tell where a registry's part of a domain
name ends. `famw phish` uses it to split names and `famw ioc` uses it to know
which endings exist. It is read from the file on this machine; nothing is
fetched when the tools run.

- Snapshot: 2026-11-27 (the `VERSION` line at the top of the file).
- It is included unchanged and is licensed under the
  [Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/), as the notice at
  the top of the file says. That licence covers that one file only.
- The list changes every few weeks. `python3 scripts/update_public_suffix_list.py`
  fetches the current one. An ending added after the snapshot is not known
  until then.

## CVSS 4.0 scoring

`famw/cvss4.py` scores CVSS 4.0 vectors with the method, the 270-entry score
table and the worst-case vectors of the
[reference calculator](https://github.com/FIRSTdotorg/cvss-v4-calculator)
that FIRST publishes. Those come under a BSD 2-Clause licence, and the notice
is kept at the top of that file; it covers that one file only.

## Licence

famw is released under the [MIT licence](LICENSE): you may use, change and
share it, as long as the copyright notice stays with it. Two bundled files
keep their own licences, described above: the Public Suffix List (MPL 2.0)
and the CVSS 4.0 score table in `famw/cvss4.py` (BSD 2-Clause).
