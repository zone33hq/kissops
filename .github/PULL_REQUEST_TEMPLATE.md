<!-- Say why, not what. The diff already says what. -->

## Why

## Checklist

- [ ] Commits are signed off (`git commit -s`). I certify the DCO and submit
      this contribution under the Apache License 2.0, as described in
      `CONTRIBUTING.md`. KissOPS ships it under the AGPL-3.0.
- [ ] A failing test came first, where one was possible.
- [ ] `make test` and `make lint` pass.
- [ ] Template classes changed → `make tailwind`.
- [ ] UI changed → a screenshot is attached.
- [ ] Storage or tenant scoping changed → `make test-pg` passes.
- [ ] Preset or monitor kind added → `go run ./tools/docs-lists --check` exits 0.
