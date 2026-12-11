# SDK envelope corpus

Real Sentry-protocol envelopes, captured from the official SDKs, used by
`internal/ingest/corpus_test.go` (and later by the fuzz seed corpus and the
e2e journey tests) as the "one real envelope per SDK must keep parsing the
same way" contract.

## Files

| SDK | error envelope | transaction envelope | expect.json | how it was made |
|---|---|---|---|---|
| Python | `python_error.envelope` | `python_transaction.envelope` | `python_error.expect.json` | captured, `sentry-sdk==2.69.1` |
| Node | `node_error.envelope` | `node_transaction.envelope` | `node_error.expect.json` | captured, `@sentry/node@8.55.2` |
| Go | `go_error.envelope` | — (not produced; see Findings) | `go_error.expect.json` | captured, `github.com/getsentry/sentry-go v0.49.0` |
| Ruby | `ruby_error.envelope` | — | `ruby_error.expect.json` | **synthetic** — hand-written from the documented `sentry-ruby` 5.x envelope/`Sentry::StacktraceInterface` shape; no `sentry-ruby` install available in the capture environment |
| Browser | `browser_error.envelope` | — | `browser_error.expect.json` | **synthetic** — hand-written from the documented `@sentry/browser` 8.x envelope shape (no `length` headers, `session` + `client_report` items, URL filenames, `contexts.browser`/`os`) |
| Python, log event | `python_logentry.envelope` | — | — (asserted by `TestSentryEnvelope_PythonLogEntry`; the corpus test wants frames, which a log event never has) | **synthetic** — hand-written from `sentry-sdk` 2.55.0 `integrations/logging.py`: a `logger.error()` without an exception, so `logentry` + `logger` and no top-level `message`/`exception` (spec `2026-09-16-logentry-events.md`) |

Every captured file is the literal HTTP body KissOPS' ingest endpoint would
receive, post-scrub. Nothing about the JSON shape is hand-edited after
capture other than what the dump server scrubs (below).

## How to regenerate

```
make capture-sdk
```

Runs `internal/ingest/testdata/sdk/capture/run.sh`, which needs `python3`,
`node` (>=20) and `go` on PATH. It spins up
`internal/ingest/testdata/sdk/capture/dump_server.go` — a throwaway "Sentry"
that listens on a random localhost port, scrubs each envelope it receives, and
writes it to `testdata/sdk/<sdk>_<error|transaction>.envelope` — then runs
each SDK's capture program (`capture/python`, `capture/node`, `capture/go`)
against it with `traces_sample_rate=1.0` so Python and Node also emit one
transaction. The capture programs pin no SDK version, so re-running picks up
whatever the current `sentry-sdk==2.*` / `@sentry/node@^8` /
`sentry-go@latest` resolve to; re-run `-update-corpus` (below) afterwards and
re-check the printed versions against this README.

After a capture, regenerate the matching `expect.json` fixtures:
```
go test ./internal/ingest -run TestCorpusEnvelopesParse -update-corpus
go test -race -count=1 ./internal/ingest -run TestCorpusEnvelopesParse -v
```
Read every `expect.json` by eye before committing: `culprit` must name the
capture's in-app function (`checkout`, `renderCart`, `line_items`) and
`frames_count` must be > 0. An empty culprit or zero frames on a *real*
capture is a parser bug — fix the parser or report it, never hand-edit the
fixture to make it pass.

## Scrub rules (`capture/dump_server.go`)

The dump server removes anything that identifies the machine that ran the
capture, before the envelope ever touches disk:
- `server_name` is rewritten to `"capture-host"`.
- The machine's hostname (wherever it appears, not just `server_name`) is
  replaced with `capture-host`.
- The capturing user's home directory is replaced with `/home/capture-user`
  (checked before the username, so a home dir like `/Users/alice` doesn't
  get half-rewritten into `/home/alice`), then the username itself is
  replaced with `capture-user`.

It also drops any envelope that carries neither an `event` nor a
`transaction` item (`session`, `client_report`, ...) instead of writing it —
those are real traffic the SDKs send but aren't part of the corpus, and
letting one consume a `-count` slot would silently swap it in for the error
or transaction the caller actually wanted.

Envelope items are parsed apart (header line, then body) rather than
scrubbed as one text blob, and files are named by what item type they
actually carry rather than by arrival order — see "Findings" for why.

## Findings from this capture

**Length-header artifact (fixed).** The Python and Go SDKs frame their event
item with an explicit byte count: `{"type":"event","length":N}` followed by
exactly `N` bytes (`internal/ingest/sentry.go`'s `extractItemsFromEnvelope`
honors this — it reads exactly `hdr.Length` bytes when `length` is present,
and only falls back to newline-delimited reading when it's absent). Scrubbing
`server_name` or a home-directory path changes the byte length of that item,
so a scrubber that rewrites the raw envelope as one blob leaves `length`
lying and the parser reads a truncated/misaligned body. `dump_server.go`
avoids this by parsing the envelope into item header + body pairs, scrubbing
each body independently, and recomputing `length` from the *post-scrub* body
before re-emitting the item (`envelope.scrubbed()`). Verified: `go_error`'s
and `python_error`'s item-header `length` matches the actual body byte count
in the committed files.

**Go SDK's exception shape (fixed — plan Task 15).**
`sentry-go` v0.49.0 marshals an event's exception list as a bare JSON array:
```
"exception": [ {"type": "...", ...}, {"type": "...", ...} ]
```
(`github.com/getsentry/sentry-go@v0.49.0/interfaces.go:397` —
`Exception []Exception \`json:"exception,omitempty"\``), not as
`{"values": [...]}` the way Python, Node and Ruby's SDKs do. That's the shape
`internal/ingest/sentry.go`'s `sentryStorePayload.Exception` field originally
expected, so `extractItemsFromEnvelope` hard-failed to parse
`go_error.envelope`:
```
json: cannot unmarshal array into Go struct field sentryStorePayload.exception of type ingest.sentryExceptionWrapper
```
This wasn't an edge case in this one capture — the Go SDK's `Exception` field
is always `[]Exception`, so **every** real error from a Go application failed
to parse through KissOPS' Sentry-compatible ingest endpoint. Fixed by giving
`sentryExceptionWrapper` a custom `UnmarshalJSON` that accepts either shape.
`go_error.envelope` captures a chained error (`os.Open` failure wrapped by
`fmt.Errorf("%w", ...)`, unwrapped once before `CaptureException`), which
sentry-go reports as two exception values ordered oldest-cause-first; the
parser was also changed to read the *last* value (the one carrying the
stacktrace) rather than the first, which is a no-op for Python/Node/Ruby
since they never send more than one value. `TestCorpusEnvelopesParse/go` and
`go_error.expect.json` are now the live regression test for this. It also
unblocks Task 11's `journey_errors_test.go`, which posts this same envelope
through the live HTTP ingest endpoint and asserts `.MustOK()`.

**Node's captured path is not stable across re-captures.** Node's SDK puts
the full absolute path in a frame's `filename` (unlike Python, which uses a
short relative-looking name), and `run.sh` runs `capture.mjs` from a fresh
`mktemp -d` copy each time so that copy's random directory name ends up
baked into the in-app frame's path, and therefore into `culprit` and
`group_hash` in `node_error.expect.json`
(`internal/grouping/normalize.go`'s `normalizeFilename` keeps the last three
path segments of an absolute filename, one of which is the tmp dir). This is
expected SDK/grouping behavior, not a bug: re-running `make capture-sdk`
will change `node_error.envelope` and require `-update-corpus` to pick up
the new `node_error.expect.json`, even though nothing about parsing
regressed. Python, Go and Ruby's captures don't have this problem (short
filenames or a stable capture path).

## Pinned versions (last capture)

```
sentry-sdk==2.69.1
@sentry/node@8.55.2
github.com/getsentry/sentry-go v0.49.0
sentry-ruby 5.22.0 (synthetic, hand-written — see Files above)
```
