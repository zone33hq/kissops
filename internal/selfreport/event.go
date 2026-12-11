// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package selfreport

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/privacy"
	"github.com/zone33hq/kissops/internal/selflog"
)

// modulePrefix marks frames that are ours (in_app): a frame's Function always
// carries its full import path, trimpath or not, so this check is reliable
// in both a `go test` binary and the trimpath'd production build.
const modulePrefix = "github.com/zone33hq/kissops/"

type frame struct {
	Function string `json:"function"`
	Module   string `json:"module,omitempty"`
	Filename string `json:"filename,omitempty"`
	AbsPath  string `json:"abs_path,omitempty"`
	Lineno   int    `json:"lineno"`
	InApp    bool   `json:"in_app"`
}

// Options describes this instance in every event.
type Options struct {
	Release    string // app.Version
	ServerName string // host of BASE_URL
	// Transport carries envelopes; nil is http.DefaultTransport. Set from
	// netguard.Policy.FixedTransport so the outbound proxy applies.
	Transport http.RoundTripper
}

// BuildEnvelope turns one Error record into a Sentry envelope (I12). The
// exception type is "kissops.Error" for a logged error and "panic" when the
// record carries a selflog.Stack (a recovered panic); the value is the
// constant message, or the shielded panic text. Frames come from the Stack
// if present, else from the record's own PC. site ("file.go:NN" of the
// crash frame) keys the forwarder's rate limit.
func BuildEnvelope(r slog.Record, opts Options, now time.Time) (site string, body []byte) {
	excType, value, level := "kissops.Error", privacy.ShieldString(r.Message), "error"
	extra := map[string]string{}
	var pcs []uintptr
	r.Attrs(func(a slog.Attr) bool {
		if st, ok := a.Value.Any().(selflog.Stack); ok && a.Key == "stack" {
			pcs = st
			return true
		}
		v := privacy.ShieldString(a.Value.Resolve().String())
		if a.Key == "panic" {
			excType, value, level = "panic", v, "fatal"
			return true
		}
		if isPersonAttrKey(a.Key) {
			// Defence in depth: this forwarder crosses an instance boundary
			// (KISSOPS_SELF_DSN may point at a project on another instance
			// entirely), so a person-like attr is dropped here regardless of
			// what a call site chose to log locally — ShieldString only
			// catches recognisable secret shapes (tokens, keys), not plain
			// email addresses or names, and the local log (internal/selflog)
			// is deliberately left raw for the operator (I9).
			return true
		}
		extra[a.Key] = v
		return true
	})
	if pcs == nil && r.PC != 0 {
		pcs = []uintptr{r.PC}
	}
	frames := framesOf(pcs)
	if n := len(frames); n > 0 {
		site = fmt.Sprintf("%s:%d", filepath.Base(frames[n-1].AbsPath), frames[n-1].Lineno)
	}

	id := eventID()
	ev := map[string]any{
		"event_id":    id,
		"timestamp":   r.Time.UTC().Format(time.RFC3339Nano),
		"platform":    "go",
		"level":       level,
		"logger":      "kissops",
		"release":     opts.Release,
		"server_name": opts.ServerName,
		"exception": []any{map[string]any{
			"type":       excType,
			"value":      value,
			"stacktrace": map[string]any{"frames": frames},
		}},
		"extra": extra,
	}
	header, _ := json.Marshal(map[string]any{"event_id": id, "sent_at": now.UTC().Format(time.RFC3339Nano)})
	payload, _ := json.Marshal(ev)
	item, _ := json.Marshal(map[string]any{"type": "event", "length": len(payload)})
	body = append(append(append(append(append(header, '\n'), item...), '\n'), payload...), '\n')
	return site, body
}

// framesOf resolves PCs innermost-first, drops runtime frames, and returns
// them oldest-first as Sentry expects (crash site last) — mirroring
// internal/ingest/testdata/sdk/go_error.envelope, the accepted Go-SDK shape.
func framesOf(pcs []uintptr) []frame {
	var out []frame
	it := runtime.CallersFrames(pcs)
	for {
		f, more := it.Next()
		if f.Function != "" && !strings.HasPrefix(f.Function, "runtime.") {
			out = append(out, frame{
				Function: f.Function,
				Module:   packageOf(f.Function),
				Filename: moduleRelativeFilename(f.Function, f.File),
				AbsPath:  f.File,
				Lineno:   f.Line,
				InApp:    strings.HasPrefix(f.Function, modulePrefix),
			})
		}
		if !more {
			break
		}
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// moduleRelativeFilename is the Filename a frame reports: the module-relative
// path ("internal/retention/pruner.go") for a frame inside this module, or
// the bare basename for anything else (stdlib, a dependency).
//
// It is derived from function (the frame's fully-qualified Function), not
// file (the frame's File): a Go function name always carries its complete
// package import path, with or without -trimpath, so CutPrefix-ing
// modulePrefix off packageOf(function) reliably finds the module root
// regardless of where the module happens to be checked out or whether the
// binary was built with -trimpath. File, by contrast, is only guaranteed to
// start with the module path in a -trimpath build (what the Dockerfile
// uses for cmd/kissops); in an untrimmed local build or `go test` run it is
// just the real absolute path on whatever machine compiled it, which a
// file-path-substring rule would have to go hunting for and can simply fail
// to find (e.g. a checkout or worktree not literally named
// "kissops"). Only file's basename is used, which is stable either
// way.
//
// internal/grouping/normalize.go's normalizeFilename only falls back to
// AbsPath when Filename is empty; whenever Filename is set and relative (as
// both branches here always produce — neither starts with "/"), it is used
// as-is and AbsPath is never consulted. So grouping never depends on the
// absolute path a frame happened to be compiled at, regardless of which
// branch below fires.
func moduleRelativeFilename(function, file string) string {
	if rel, ok := strings.CutPrefix(packageOf(function), modulePrefix); ok {
		return rel + "/" + filepath.Base(file)
	}
	return filepath.Base(file)
}

// packageOf extracts the package import path from a frame's fully-qualified
// function name, e.g. "github.com/zone33hq/kissops/internal/retention.pruneOnce"
// -> "github.com/zone33hq/kissops/internal/retention", and
// "main.main" -> "main". The package name sits between the last "/" (if
// any) and the first "." after it.
func packageOf(fn string) string {
	start := 0
	if i := strings.LastIndex(fn, "/"); i >= 0 {
		start = i + 1
	}
	if j := strings.Index(fn[start:], "."); j >= 0 {
		return fn[:start+j]
	}
	return fn
}

// personAttrSuffixes are the extra-attr key suffixes that BuildEnvelope
// never forwards (see isPersonAttrKey), checked case-insensitively against
// the key's last dot-segment.
var personAttrSuffixes = []string{
	"email", "e-mail", "mail", "phone", "username", "user_name",
	"name", "first_name", "last_name", "address", "ip",
}

// isPersonAttrKey reports whether key identifies a person (email, name,
// phone, address, IP, ...) rather than an opaque ID, so BuildEnvelope can
// drop it instead of forwarding it. It matches on the key's last
// dot-segment, lower-cased, so a group-qualified key like "db.email" or
// "caller.IP" is caught the same as a bare "email".
func isPersonAttrKey(key string) bool {
	seg := key
	if i := strings.LastIndex(key, "."); i >= 0 {
		seg = key[i+1:]
	}
	seg = strings.ToLower(seg)
	for _, suffix := range personAttrSuffixes {
		if strings.HasSuffix(seg, suffix) {
			return true
		}
	}
	return false
}

func eventID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // crypto/rand does not fail on supported platforms; an all-zero id is still a valid event
	return hex.EncodeToString(b[:])
}
