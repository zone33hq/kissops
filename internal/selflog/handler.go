// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package selflog

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"runtime"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/privacy"
	"github.com/zone33hq/kissops/internal/support/selfstat"
)

// Handler is the process-wide slog handler (I4): it writes every record at
// Info and above to out (text, or JSON for a SIEM), counts its call site for
// the support bundle, and hands Warn and Error records to the sink.
type Handler struct {
	inner  slog.Handler
	attrs  []slog.Attr // accumulated by WithAttrs, keys already group-qualified
	prefix string      // group prefix for keys added later, "a.b."
}

// NewHandler writes to out; json selects slog's JSON format.
func NewHandler(out io.Writer, json bool) *Handler {
	opts := &slog.HandlerOptions{Level: slog.LevelInfo}
	var inner slog.Handler = slog.NewTextHandler(out, opts)
	if json {
		inner = slog.NewJSONHandler(out, opts)
	}
	return &Handler{inner: inner}
}

func (h *Handler) Enabled(ctx context.Context, l slog.Level) bool { return h.inner.Enabled(ctx, l) }

func (h *Handler) Handle(ctx context.Context, r slog.Record) error {
	site := siteOf(r.PC)
	selfstat.Log.Count(site)
	if r.Level >= slog.LevelWarn {
		h.forward(r, site)
	}
	if r.Level >= slog.LevelError {
		if rep := currentReporter(); rep != nil {
			// A plain r.Clone() can't be fixed up afterward: the record's own
			// inline attrs (added at the call site, e.g. Error(msg, "table",
			// "logs")) still carry their bare keys, not qualified by the
			// active WithGroup prefix the way the sink's forward() qualifies
			// them. So build the reporter's record fresh instead of cloning,
			// applying h.prefix to the record's attrs exactly like forward()
			// does, and keep values unresolved (the forwarder needs the raw
			// selflog.Stack value, not its string form).
			rec := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
			rec.AddAttrs(h.attrs...)
			r.Attrs(func(a slog.Attr) bool {
				a.Key = h.prefix + a.Key
				rec.AddAttrs(a)
				return true
			})
			rep.Report(rec)
		}
	}
	return h.inner.Handle(ctx, r)
}

func (h *Handler) forward(r slog.Record, site string) {
	attrs := make(map[string]string, len(h.attrs)+r.NumAttrs())
	for _, a := range h.attrs {
		attrs[a.Key] = privacy.ShieldString(a.Value.Resolve().String())
	}
	r.Attrs(func(a slog.Attr) bool {
		attrs[h.prefix+a.Key] = privacy.ShieldString(a.Value.Resolve().String())
		return true
	})
	// recordOrBuffer hands this straight to the sink when one is installed,
	// or holds it in the bounded pre-sink buffer when none is yet (startup):
	// a record logged before SetSink runs is not lost, just delayed.
	recordOrBuffer(domain.InstanceEvent{
		At: r.Time, LastAt: r.Time, Level: r.Level.String(),
		Site: site, Msg: r.Message, Attrs: attrs, Repeats: 1,
	})
}

func (h *Handler) WithAttrs(as []slog.Attr) slog.Handler {
	c := *h
	c.inner = h.inner.WithAttrs(as)
	c.attrs = append([]slog.Attr(nil), h.attrs...)
	for _, a := range as {
		c.attrs = append(c.attrs, slog.Attr{Key: h.prefix + a.Key, Value: a.Value})
	}
	return &c
}

func (h *Handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	c := *h
	c.inner = h.inner.WithGroup(name)
	c.prefix = h.prefix + name + "."
	return &c
}

// siteOf renders a PC the way log.Lshortfile does ("file.go:NN"), so sites
// counted before and after the slog switch read the same in a bundle.
func siteOf(pc uintptr) string {
	if pc == 0 {
		return ""
	}
	f, _ := runtime.CallersFrames([]uintptr{pc}).Next()
	if f.File == "" {
		return ""
	}
	return fmt.Sprintf("%s:%d", filepath.Base(f.File), f.Line)
}
