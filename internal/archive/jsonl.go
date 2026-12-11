// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package archive copies sealed hours of logs into gzip JSON Lines objects on
// an S3-compatible bucket, records them in a hash-chained manifest, verifies
// the bucket cannot be tampered with, and searches archived windows.
package archive

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// Format is the manifest's format tag for objects this codec writes.
const Format = "jsonl.gz"

// tsLayout matches the hot store's timeFmt: fixed width, nanoseconds, UTC.
// Fixed width keeps a text scan of the file trivially sortable.
const tsLayout = "2006-01-02T15:04:05.000000000Z"

// maxLineBytes bounds one line on read. Raw is capped at 16 KB on ingest;
// JSON escaping can at most double it, and the envelope adds a few dozen
// bytes. 1 MB is generous and still stops a corrupt file from eating memory.
const maxLineBytes = 1 << 20

// line is the on-disk shape. Field order is the JSON field order: ts first.
type line struct {
	TS     string          `json:"ts"`
	Level  string          `json:"level"`
	Source string          `json:"source,omitempty"`
	Raw    json.RawMessage `json:"raw"`
}

// WriteResult describes one written object.
type WriteResult struct {
	Rows  int64
	MinTS time.Time
	MaxTS time.Time
}

// WriteJSONL drains next into w as one gzip stream, one JSON object per line.
// Rows are written in the order next yields them; the caller orders by ts.
// An object-valued raw is embedded as an object; anything else is a string.
func WriteJSONL(w io.Writer, next func() (domain.LogEvent, bool, error)) (WriteResult, error) {
	var res WriteResult
	zw, err := gzip.NewWriterLevel(w, gzip.DefaultCompression)
	if err != nil {
		return res, err
	}
	bw := bufio.NewWriterSize(zw, 256*1024)
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)
	for {
		e, ok, err := next()
		if err != nil {
			return res, err
		}
		if !ok {
			break
		}
		l := line{TS: e.Timestamp.UTC().Format(tsLayout), Level: e.Level, Source: e.Source, Raw: rawJSON(e.Raw)}
		if err := enc.Encode(&l); err != nil { // Encode appends '\n'
			return res, err
		}
		if res.Rows == 0 || e.Timestamp.Before(res.MinTS) {
			res.MinTS = e.Timestamp
		}
		if e.Timestamp.After(res.MaxTS) {
			res.MaxTS = e.Timestamp
		}
		res.Rows++
	}
	if err := bw.Flush(); err != nil {
		return res, err
	}
	return res, zw.Close()
}

// rawJSON returns raw as an embedded object when it is one, else as a JSON
// string. json.Valid plus a leading '{' is the same test ingest applies when
// it re-serialises object bodies.
func rawJSON(raw []byte) json.RawMessage {
	if len(raw) > 0 && raw[0] == '{' && json.Valid(raw) {
		return json.RawMessage(raw)
	}
	b, _ := json.Marshal(string(raw))
	return b
}

// ScanJSONL decodes every line of one object, applies f, and calls fn for
// each match until fn returns false. It returns the number of matches passed
// to fn. Substring search runs on the decoded text, so a raw string holding a
// double quote is found by its literal text and not its escaped form.
func ScanJSONL(r io.Reader, f domain.RowFilter, fn func(domain.LogEvent) bool) (int64, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return 0, fmt.Errorf("gzip: %w", err)
	}
	defer zr.Close()
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 64*1024), maxLineBytes)
	var matches int64
	var lineNo int
	for sc.Scan() {
		lineNo++
		b := sc.Bytes()
		if len(b) == 0 {
			continue
		}
		var l line
		if err := json.Unmarshal(b, &l); err != nil {
			return matches, fmt.Errorf("line %d: %w", lineNo, err)
		}
		ts, err := time.Parse(tsLayout, l.TS)
		if err != nil {
			return matches, fmt.Errorf("line %d: ts %q: %w", lineNo, l.TS, err)
		}
		e := domain.LogEvent{Timestamp: ts, Level: l.Level, Source: l.Source, Raw: decodeRaw(l.Raw)}
		if !f.Match(e) {
			continue
		}
		matches++
		if !fn(e) {
			return matches, nil
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return matches, fmt.Errorf("line %d exceeds %d bytes", lineNo+1, maxLineBytes)
		}
		return matches, err
	}
	return matches, nil
}

// decodeRaw inverts rawJSON: a JSON string becomes its text, anything else is
// kept as the compact JSON it was written as.
func decodeRaw(raw json.RawMessage) []byte {
	if len(raw) > 0 && raw[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			return []byte(s)
		}
	}
	return []byte(raw)
}
