#!/usr/bin/env bash
# Regenerates the SDK corpus. Needs python3, node>=20, go. Run from repo root:
#   make capture-sdk
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(cd "$here/.." && pwd)
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

# start_dump must run in THIS shell, not in a command substitution: a
# background job started inside $( ) belongs to the subshell and the parent
# cannot wait on it. It sets $port and $dump_pid instead of printing.
start_dump() { # $1=outfile $2=count
  : > "$tmp/addr"
  go run "$here/dump_server.go" -out "$1" -count "$2" > "$tmp/addr" &
  dump_pid=$!
  for _ in $(seq 100); do [ -s "$tmp/addr" ] && break; sleep 0.1; done
  [ -s "$tmp/addr" ] || { echo "dump_server did not report a port" >&2; exit 1; }
  port=$(sed 's/.*://' "$tmp/addr")
}
wait_dump() { wait "$dump_pid"; }

echo "== python"
python3 -m venv "$tmp/venv"; "$tmp/venv/bin/pip" -q install -r "$here/python/requirements.txt"
start_dump "$out/python_error.envelope" 2
"$tmp/venv/bin/python" "$here/python/capture.py" "$port"; wait_dump
"$tmp/venv/bin/pip" freeze | grep -i sentry

echo "== node"
cp -r "$here/node" "$tmp/node"; (cd "$tmp/node" && npm i --silent)
start_dump "$out/node_error.envelope" 2
(cd "$tmp/node" && node capture.mjs "$port"); wait_dump
(cd "$tmp/node" && npm ls @sentry/node --depth=0 | grep '@sentry/node@')

echo "== go"
mkdir "$tmp/go"; sed '/^\/\/go:build ignore/d' "$here/go/main.go" > "$tmp/go/main.go"
(cd "$tmp/go" && go mod init capture >/dev/null 2>&1 && go get github.com/getsentry/sentry-go@latest >/dev/null 2>&1)
start_dump "$out/go_error.envelope" 1
(cd "$tmp/go" && go run . "$port"); wait_dump
(cd "$tmp/go" && go list -m github.com/getsentry/sentry-go)

echo "done: $(ls "$out"/*.envelope)"
