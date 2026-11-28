# famw

Small security tools for everyday analyst work. One command per tool, plain
Python, no packages to install.

| Command | What it does |
| --- | --- |
| `famw phish` | Checks a saved email for signs of phishing |
| `famw logs` | Finds attacks in a web server access log |

## Running it

Python 3.10 or newer is all you need.

```sh
python3 -m famw phish samples/phish/paypal_account_limited.eml
```

Or install the `famw` command with `pip install -e .`.

Every tool takes `--json` for machine-readable output and exits with `0` when
it found nothing notable, `1` when it found something worth a look, and `2`
when it could not run.

Run the tests with:

```sh
python3 -m unittest discover -s tests -t .
```

## `famw phish`: phishing email analyzer

Give it an email saved as `.eml` (in Gmail: "Download message"; in Outlook:
"Save as"). It reads the file only. It never opens a link, never runs an
attachment and never goes online.

```
$ python3 -m famw phish samples/phish/paypal_account_limited.eml
Phishing check: samples/phish/paypal_account_limited.eml
Verdict: LIKELY PHISHING (score 100/100)

Sender checks (recorded by mx.inbox.example)
  SPF   fail
  DKIM  none
  DMARC fail

Findings (10)
  [HIGH  ] Sender name claims to be paypal but the address is at paypa1-support.example
  [HIGH  ] Sender domain paypa1-support.example swaps characters to look like 'paypal'
  [HIGH  ] Link text shows paypal.com but the link goes to paypa1-support.example
  [MEDIUM] Link goes to a raw IP address (203.0.113.45)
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
  ports, and forms inside the email. Outlook Safe Links, Proofpoint and Google
  redirect wrappers are unwrapped first so the real target is checked.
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
- Brand matching covers about 30 well-known names (see `famw/domains.py`). A
  brand that is not on the list is not detected.
- Domain splitting uses a short built-in list of endings such as `co.uk`, not
  the full public suffix list, so rare endings can be split wrongly.
- The emails in `samples/phish/` are made up for testing. They use reserved
  example domains and addresses.

## `famw logs`: web log attack finder

Give it one or more nginx or Apache access logs (the usual "combined" or
"common" format; `.gz` files and `-` for standard input also work). It groups
what it finds by client address, worst first.

```
$ python3 -m famw logs samples/logs/access.log
Web log check: samples/logs/access.log
  643 requests from 66 addresses, 24 Nov 2026 01:05 to 24 Nov 2026 21:55 (UTC)

Addresses with attack activity: 5 (5 high)

203.0.113.9  [HIGH]  62 requests
  Password guessing [high]: 61 login attempts, mostly on /wp-login.php; busiest: 61 in 5 min from 24 Nov 10:14
      answers: 60 x 200, 1 x 302
      possible successful login: answer changed to 302 at 24 Nov 10:17:03 after 60 x 200

203.0.113.140  [HIGH]  31 requests
  Probing for sensitive files [high]: 8 requests, on /.env, /.git/config, /.aws/credentials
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
  string), the Apache `cgi-bin` traversal and old router bugs.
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
  it). The tool was also run against a real log from Python's built-in web
  server, but not yet against a production nginx or Apache log.
