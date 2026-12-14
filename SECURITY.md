# Security policy

## Reporting a vulnerability

Email **security@kissops.io**, or use GitHub's private vulnerability
reporting (Security tab → *Report a vulnerability*). Do not open a public
issue, pull request or discussion.

Include what you found, how to reproduce it, the version (shown on the
Instance health page, and in the first line the server logs at start), and
what an attacker gets. A rough report sent early beats a polished one sent
late.

## Supported versions

KissOPS is pre-1.0. Security fixes are released for the **latest minor
version only** (for example, while 0.4.x is current, 0.3.x gets no fixes):
upgrade to receive them. This will be revisited at 1.0.

| Version | Supported |
|---|---|
| latest 0.x minor | yes |
| older 0.x minors | no |

## What to expect

- **3 working days**: acknowledgement from a person. If you hear nothing,
  assume the mail went astray and write again: silence is a failure on our
  side, not a decision.
- **10 working days**: an assessment: whether it is a vulnerability, how
  severe, and a rough fix timeline.
- **90 days**: coordinated disclosure. We aim to release a fix well before
  then and will agree a disclosure date with you. After 90 days from your
  report you are free to disclose publicly, whatever state we are in.
- **Credit**: with your agreement, the release notes and the advisory name
  you.

Fixes are published as a new release and a GitHub security advisory on this
repository.

There is no bug bounty. This is a small project and pretending otherwise would
waste your time.

## Scope

In scope: this repository — the server, the agent, the CLI, the installers.

Out of scope, though still worth telling us about:

- Findings against a public demo instance that are really about its demo
  data.
- Missing `Content-Security-Policy` outside public status pages. Known; it
  needs nonces in the templates first. The other headers are set by the app itself.
- Reports from automated scanners with no demonstrated impact.

## Credentials, in one table

Each credential is accepted by one family of routes and refused everywhere
else. Configuration is written only by a signed-in owner or admin, or by an
API key. Data credentials carry data in and never write configuration, with
one documented exception.

| Credential | Accepted on | Can | Refused on |
|---|---|---|---|
| Session cookie | the UI and `/api/v1/*` | what the member's role allows | ingest routes |
| API key `kops_` | `/api/v1/*` | org admin, minus members, invitations and keys | the UI, `/api/v1/apikeys`, `/members`, `/invitations` |
| Server DSN (`KISSOPS_DSN`) | ingest routes | errors, logs, alerts, pings, backups, host metrics | `/api/v1/*`, the UI; **any request from a browser** |
| Public DSN (`pub_…`) | `/api/{id}/envelope/` and `/store/` | error events only, 120 a minute, listed origins, bodies capped at 1 MiB | every other route |
| Routing key `rk_` | `/v1/alerts` | open and resolve alerts | everything else |
| Ping token | `/ping/{token}` | one heartbeat | everything else |

The exception: `POST /v1/backup/schedule` lets a server DSN declare the
cadence of its own project's backup source, so a backup sidecar needs no
session. It is the only configuration write a data credential can make.

A server DSN sent from a browser is refused with a message naming the fix,
recorded on the token, and raised as a warning alert until the token is
rotated. Treat that alert as a leaked secret: rotate, then ship the page a
public DSN.

The origin allowlist on a public DSN is abuse reduction, not an access
boundary. `Origin` is a header the browser sets; any non-browser caller
(curl, a script) can send whatever value it likes, so the allowlist only
stops other browser pages from posting with your key — not a deliberate
attacker who has it. A public key is world-readable by design, so treat it
as leaked regardless of which origins are listed. Its blast radius is bounded
to what the table above allows: error events only, 120 a minute, 1 MiB each,
and nothing else on the instance. To cut off abuse, revoke the key and issue
a new one from the project page.

## For operators

Worth knowing when you run KissOPS yourself:

- **The debug bar is off unless you turn it on.** `KISSOPS_DEBUG_BAR=1` enables
  per-request SQL capture (SQLite and Postgres) and the `/debug` pages, restricted
  to owners and admins. Captures are process-wide: on an instance with several
  organisations, every organisation's statement shapes and query plans are
  visible to every organisation's owners and admins — plans carry table-wide
  row estimates (totals across organisations), never the values in a
  statement — and the server logs a warning at boot
  when that is the case. Turn it on to diagnose, then off. Never on a shared,
  multi-customer instance.
- **The vitals agent runs as root**, because host metrics come from `/proc` and
  the Docker socket. The systemd unit it installs is hardened accordingly —
  `ProtectSystem=strict`, `ProtectHome`, `NoNewPrivileges`, `PrivateTmp`, and a
  memory cap. Read `internal/installer/install.sh` before running it; it is short, and
  that is the point.
- **Outbound destinations are checked.** Uptime probes, webhook channels and
  the archive client refuse link-local and cloud-metadata addresses always,
  and private ranges on the SaaS. A self-hosted install allows private ranges
  so LAN and Tailscale monitors work; `KISSOPS_OUTBOUND_ALLOW_PRIVATE=false`
  turns that off. These clients ignore `HTTP_PROXY`/`HTTPS_PROXY`: a proxy
  picked up from the environment would dial on the app's behalf and bypass
  the destination check.
- **An outbound proxy is used only when named.** `KISSOPS_OUTBOUND_PROXY`
  sends every outbound client through the operator's proxy, except the
  destinations in `KISSOPS_OUTBOUND_NO_PROXY`, loopback and `localhost`,
  which keep the direct, checked path. Through the proxy, KissOPS does not
  resolve names: it still refuses a target written as a forbidden IP literal
  (link-local, cloud metadata, and private ranges when they are refused), but
  **the private-address protection for names becomes the proxy's job**,
  including unusual address spellings (`2130706433`, `0x7f.0.0.1`) that are
  not IP literals to KissOPS and are passed on as names. Run it with an
  allowlist. The connection to the proxy itself is not checked:
  the operator named it. The setting is refused on the SaaS, where the
  destination check keeps tenants apart. A proxy's credentials are never
  logged, shown or put in a support bundle.
- **Login is throttled** at 10 attempts per account email and 100 per client IP
  per 15 minutes. Behind a proxy, set `KISSOPS_TRUSTED_PROXIES` or every
  user shares the proxy's budget.

KissOPS never phones home. There is no telemetry, no usage reporting, and no
licence check — a self-hosted install makes no outbound connection except the
ones you configure.

## Data scrubbing at ingest (Shield): what it does and does not do

Shield is a fixed set of rules that KissOPS applies to error events,
transaction names, log lines, alerts and backup report output on arrival,
before anything is grouped, stored, archived or shown in the live tail. A
removed value becomes `[Filtered]`. There is no setting; every install runs
the same rules.

### What Shield removes

- **Values under credential names, in structured data.** Request headers
  and body fields (form-encoded, or a JSON object/array body sent as a
  string), request cookies (replaced whole), `extra`, `tags`, frame
  variables, breadcrumb data, alert payloads and the keys of JSON log lines.
  A name matches when one of its segments is a credential word such as
  `password`, `secret`, `token`, `api_key`, `auth`, `session`, `cookie` or
  `card_number`; `author` and `tokens_used` do not. Boolean and null values
  are kept.
- **Sensitive URL query parameters**, in any URL, query string or
  form-encoded body: `?token=abc&lang=fr` becomes `?token=[Filtered]&lang=fr`.
- **Credential shapes, in what Shield scans as text:** exception and log
  messages, exception values, code context lines, frame file paths, URLs,
  the string values of headers/tags/extra/frame vars/body fields, breadcrumb
  messages and data values, log lines, alert titles/summaries/payloads, and
  backup report output. The shapes: `Bearer` and `Basic` credentials, JWTs,
  PEM, OpenSSH and PGP private key blocks, URL userinfo
  (`https://user:pass@host`), Slack and Discord webhook URLs, API keys with a
  well-known prefix (`sk_live_`, `ghp_`, `AKIA`, `xoxb-`, `kops_` and
  others), and card numbers that pass an issuer, length and Luhn check.
  Identifiers are not scanned for these shapes: exception type, function and
  module names, release, environment, log source and map keys pass through
  even when they happen to look like one.

### What Shield does not do

- **It does not parse free text.** `key=value`, `key: value` and JSON
  fragments inside a plain-text log line, an exception message or source code
  context are not examined. `login failed password=hunter2`, sent as a
  plain-text log line, is stored as sent.
- **It does not detect personal data.** Names, email addresses, IP addresses
  and user ids are stored as sent.
- **It cannot recognise every secret.** A credential with no sensitive name
  and no known shape passes through. Shield is defence in depth, not a
  substitute for keeping secrets out of telemetry. The inverse also happens:
  a numeric id that happens to pass the card check (issuer prefix, that
  issuer's length and a valid Luhn checksum) is filtered too.
- **It does not rewrite stored data.** Data ingested before an upgrade keeps
  the rules that applied when it arrived.
- **It cannot reach the log archive.** Archived files are write-once:
  KissOPS has no way to delete them, so anything that reaches the archive
  stays there.

### Recommendations

- Keep `send_default_pii` off in your Sentry SDKs.
- Log structured JSON, so key names are checked.
- Never log credentials, in any format.
- Rotate any secret you find in your telemetry. Filtering it later does not
  undo the exposure.

## Pseudonymization for agents (Lens): what it does and does not do

Lens runs when an agent key reads data through `/api/v1/agent/*`. It replaces
personal data in the response with a pseudonym such as `‹email:3f9a1c20b4›`:
the first 10 hex characters of an HMAC-SHA256 keyed by a random secret held
per organisation. The same value always gives the same pseudonym within one
organisation, so an agent can still correlate events; two organisations give
different pseudonyms, and without the secret a pseudonym cannot be reversed
by guessing. Lens changes what leaves, never what is stored: people in the
dashboard see data as it was ingested, and a key created in raw mode (owners
and admins only) receives it unmodified. Running Lens again on its own
output is a no-op on realistic input; a pathological glued shape (two
addresses joined by another dot, or an IPv6 address glued directly to a
port number, say) may tokenize further on a second pass.

### What Lens replaces

- **The user fields of an error event**, whatever they hold: `user.id`,
  `user.email`, `user.username` and `user.ip_address`; and the source IP of
  a monitor ping.
- **In every string of an agent response** (titles, messages, log lines,
  URLs, frame variables, breadcrumbs, alert payloads): email addresses;
  public IPv4 and IPv6 addresses; phone numbers written in international
  E.164 form (`+33612345678`); IBANs that pass the mod-97 check.
- **The query string and body of every agent call**, before they are written
  to the agent audit log, after Shield has removed recognised credentials.

### What Lens does not do

- **It does not detect names, postal addresses, or phone numbers in national
  formats** (`06 12 34 56 78`, `(555) 123-4567`), **or an international
  number written with spaces, dashes or parentheses** (`+33 6 12 34 56 78`,
  `+1 (202) 555-0143`) — only compact E.164 is recognised. It also does not
  decode percent-encoding: a percent-encoded email or phone in a URL
  (`alice%40example.com`, `%2B33612345678`) reaches the agent as ingested,
  and an email immediately followed by a percent-escape, as when two
  addresses are joined in a query string
  (`?to=alice@example.com%2Cbob@example.org`), is kept raw entirely — `%` is
  itself a valid local-part character, so the escape reads as more of the
  same word on both sides of it. An IPv6 address glued directly onto a key
  with no space (`ip:2001:db8::1`) is read as part of that key, not as a
  standalone address, and is kept.
- **The email local part is ASCII-only.** An apostrophe or a non-ASCII
  letter breaks the match there: whatever comes after it, if it looks like
  a valid local part on its own, is tokenized on its own, leaving a
  name-shaped prefix in the clear — `alice.o'hara@example.com` becomes
  `alice.o'` + a token for `hara@example.com`, and `jörg@example.de`
  becomes `jö` + a token for `rg@example.de`. NFD-normalized text (a letter
  followed by a separate combining mark, rather than one precomposed
  character) is affected the same way. When nothing usable follows the
  break, as in `café@example.com`, the whole address is kept raw instead.
- **It keeps infrastructure signal**: private, loopback and link-local IP
  addresses (`10.0.0.0/8`, `192.168.0.0/16`, `127.0.0.1`, `fe80::/10`),
  UUIDs, numeric ids, hostnames and stack paths. A dotted quad whose last
  three parts are all zero (`120.0.0.0`, how Chromium and Linux write a
  build number) is kept too: that shape is practically never a host
  address. Two IBANs written compact and glued together with no separator
  (`DE89370400440532013000ES9121000418450200051332`) are also kept: only a
  space lets Lens back off to find the boundary between them.
- **It pseudonymizes a few shapes it cannot tell apart from personal data**:
  an SSH remote such as `git@github.com`, a file name such as `logo@2x.png`,
  a systemd unit instance such as `user@1000.service`, and URL userinfo such
  as `postgres://app@db.internal` all look like email addresses; a
  four-part version such as `6.1.0.25` looks like an IP address (unless its
  last three parts are all zero, see above).
- **Pseudonymized data is still personal data** under the GDPR (Recital 26).
  Lens reduces what an AI provider receives; it does not anonymize.
- **It does not remove credentials.** Shield does that at ingest, for raw
  keys too (see above).

### Recommendations

- Give agents pseudonymized keys unless the model runs on infrastructure you
  control.
- Keep names and postal addresses out of free-text log lines that agents
  will read.
