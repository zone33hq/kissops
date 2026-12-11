// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

//go:build ignore

// dump_server accepts Sentry envelopes on POST /api/{id}/envelope/, scrubs
// host identity, writes each one to a file named after the item it carries,
// and exits once it has -count of them. It is the "Sentry" the capture
// programs talk to.
//
// Naming is by content, not arrival order: the SDKs flush the error and the
// transaction in whichever order their queue happens to drain, and they also
// send envelopes we do not want in the corpus (session, client_report). Those
// are acknowledged and dropped so they cannot consume a -count slot.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"regexp"
	"strings"

	"github.com/andybalholm/brotli"
)

func main() {
	out := flag.String("out", "", "file to write the error envelope to; must contain _error.")
	want := flag.Int("count", 1, "how many error/transaction envelopes to capture before exiting")
	flag.Parse()
	if *out == "" || !strings.Contains(*out, "_error.") {
		fmt.Fprintln(os.Stderr, "-out required, and must contain _error.")
		os.Exit(2)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	fmt.Println(ln.Addr().String()) // the capture script reads this line
	got := 0
	done := make(chan struct{})
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		env := parseEnvelope(decompress(raw, r.Header.Get("Content-Encoding")))
		w.WriteHeader(200)
		w.Write([]byte(`{}`))
		kind := env.kind()
		if kind == "" {
			fmt.Fprintln(os.Stderr, "dump_server: ignoring envelope with no event/transaction item")
			return
		}
		body := env.scrubbed()
		name := strings.Replace(*out, "_error.", "_"+kind+".", 1)
		if err := os.WriteFile(name, body, 0o644); err != nil {
			panic(err)
		}
		fmt.Fprintf(os.Stderr, "dump_server: wrote %s (%d bytes)\n", name, len(body))
		got++
		if got >= *want {
			close(done)
		}
	})}
	go srv.Serve(ln)
	<-done
	// Shutdown, not Close: Close cuts the connection the last response is
	// still on, and the SDK reports that as a transport error and exits
	// non-zero, which fails the capture script.
	_ = srv.Shutdown(context.Background())
}

// envelope is a parsed Sentry envelope: a header line and a list of items,
// each an item header line plus a body.
//
// The envelope is taken apart rather than scrubbed as one blob because
// scrubbing changes byte counts (a home directory is not the same length as
// "/home/capture-user") and the Python SDK frames its items with an explicit
// "length". Rewriting the blob in place leaves every length header lying, and
// the parser under test then reads a truncated item.
type envelope struct {
	header []byte
	items  []envelopeItem
	ok     bool
	raw    []byte
}

type envelopeItem struct {
	header []byte
	body   []byte
	typ    string
	framed bool // item header carried an explicit "length"
}

var lengthRe = regexp.MustCompile(`"length"\s*:\s*\d+`)

func parseEnvelope(b []byte) envelope {
	env := envelope{raw: b}
	r := bufio.NewReader(bytes.NewReader(b))
	head, err := r.ReadBytes('\n')
	if err != nil {
		return env
	}
	env.header = bytes.TrimRight(head, "\r\n")
	for {
		line, err := r.ReadBytes('\n')
		if len(line) == 0 && err != nil {
			env.ok = true
			return env
		}
		line = bytes.TrimRight(line, "\r\n")
		if len(line) == 0 {
			if err != nil {
				env.ok = true
				return env
			}
			continue
		}
		var hdr struct {
			Type   string `json:"type"`
			Length int    `json:"length"`
		}
		if json.Unmarshal(line, &hdr) != nil {
			return env
		}
		it := envelopeItem{header: line, typ: hdr.Type, framed: hdr.Length > 0}
		if hdr.Length > 0 {
			it.body = make([]byte, hdr.Length)
			if _, err := io.ReadFull(r, it.body); err != nil {
				return env
			}
			_, _ = r.ReadByte() // trailing newline
		} else {
			body, err := r.ReadBytes('\n')
			if err != nil && err != io.EOF {
				return env
			}
			it.body = bytes.TrimRight(body, "\r\n")
		}
		env.items = append(env.items, it)
	}
}

// kind reports what the envelope is for the corpus: "error" for one carrying
// an event item, "transaction" for one carrying a transaction, "" for
// anything else (session, client_report).
//
// It reads the item headers rather than grepping the blob for
// `"type":"event"`, because that string also occurs inside an event payload —
// mechanism.type is one — and a grep would mislabel envelopes.
func (e envelope) kind() string {
	for _, it := range e.items {
		switch it.typ {
		case "event":
			return "error"
		case "transaction":
			return "transaction"
		}
	}
	return ""
}

// scrubbed re-emits the envelope with host identity removed and every framed
// item's "length" header corrected to the post-scrub byte count.
func (e envelope) scrubbed() []byte {
	if !e.ok {
		fmt.Fprintln(os.Stderr, "dump_server: envelope did not parse, scrubbing it as one blob")
		return scrub(e.raw)
	}
	var out bytes.Buffer
	out.Write(scrub(e.header))
	out.WriteByte('\n')
	for _, it := range e.items {
		body := scrub(it.body)
		header := it.header
		if it.framed {
			header = lengthRe.ReplaceAll(header, fmt.Appendf(nil, `"length":%d`, len(body)))
		}
		out.Write(header)
		out.WriteByte('\n')
		out.Write(body)
		out.WriteByte('\n')
	}
	return out.Bytes()
}

// decompress undoes the transport encoding the SDK chose. The Python SDK
// gzips envelopes by default, and reaches for brotli whenever the brotli
// package is importable; either blob is useless as a fixture, because the
// corpus stores what the ingest handler sees after readBody, so the file is
// text, greppable, and reviewable in a diff.
//
// This has to understand every encoding readBody does. When it did not, a
// brotli-compressing SDK got its body written out still compressed, with
// only a line on stderr to say so — a corrupt fixture produced by the very
// tool used to capture fixtures.
func decompress(b []byte, enc string) []byte {
	var src io.Reader
	switch {
	case strings.EqualFold(enc, "br"):
		src = brotli.NewReader(bytes.NewReader(b))
	case strings.EqualFold(enc, "gzip") || (len(b) > 2 && b[0] == 0x1f && b[1] == 0x8b):
		gz, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			panic(err)
		}
		defer gz.Close()
		src = gz
	default:
		if enc != "" && !strings.EqualFold(enc, "identity") {
			fmt.Fprintf(os.Stderr, "dump_server: unsupported Content-Encoding %q, writing body raw\n", enc)
		}
		return b
	}
	plain, err := io.ReadAll(src)
	if err != nil {
		panic(err)
	}
	return plain
}

var hostRe = regexp.MustCompile(`"server_name"\s*:\s*"[^"]*"`)

// scrub removes the capturing machine's identity. Home directory first, then
// username: the other order rewrites the username inside the home path and
// leaves "/Users/capture-user" behind instead of "/home/capture-user".
func scrub(b []byte) []byte {
	b = hostRe.ReplaceAll(b, []byte(`"server_name":"capture-host"`))
	if h, err := os.Hostname(); err == nil && h != "" {
		b = bytes.ReplaceAll(b, []byte(h), []byte("capture-host"))
	}
	if u, err := user.Current(); err == nil && u.Username != "" {
		if u.HomeDir != "" {
			b = bytes.ReplaceAll(b, []byte(u.HomeDir), []byte("/home/capture-user"))
		}
		b = bytes.ReplaceAll(b, []byte(u.Username), []byte("capture-user"))
	}
	return b
}
