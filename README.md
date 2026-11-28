# famw

Small security tools for everyday analyst work. One command per tool, plain
Python, no packages to install.

| Command | What it does |
| --- | --- |
| `famw phish` | Checks a saved email for signs of phishing |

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
