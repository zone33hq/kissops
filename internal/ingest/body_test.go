// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"bytes"
	"compress/gzip"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/zone33hq/kissops/internal/domain"
)

// These are the first tests in the repo to set Content-Encoding at all,
// which is why a modern Sentry SDK could lose every event to an unexplained
// 400 without anything going red: the gzip branch had been in production
// unexercised, and brotli was not handled.

// testing.TB, not *testing.T, so the fuzz seed corpus can build inputs with
// the *testing.F it already has.
func gzipBytes(tb testing.TB, plain []byte) []byte {
	tb.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(plain); err != nil {
		tb.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		tb.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func brotliBytes(tb testing.TB, plain []byte) []byte {
	tb.Helper()
	var buf bytes.Buffer
	bw := brotli.NewWriter(&buf)
	if _, err := bw.Write(plain); err != nil {
		tb.Fatalf("brotli write: %v", err)
	}
	if err := bw.Close(); err != nil {
		tb.Fatalf("brotli close: %v", err)
	}
	return buf.Bytes()
}

func bodyRequest(body []byte, enc string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/api/1/store/", bytes.NewReader(body))
	if enc != "" {
		req.Header.Set("Content-Encoding", enc)
	}
	return req
}

func TestReadBodyEncodings(t *testing.T) {
	plain := []byte(`{"hello":"world"}`)

	cases := []struct {
		name    string
		enc     string
		body    []byte
		want    []byte
		wantErr error
	}{
		{name: "no encoding", enc: "", body: plain, want: plain},
		{name: "identity", enc: "identity", body: plain, want: plain},
		{name: "identity is case-insensitive", enc: "IDENTITY", body: plain, want: plain},
		{name: "gzip", enc: "gzip", body: gzipBytes(t, plain), want: plain},
		{name: "gzip is case-insensitive", enc: "GZIP", body: gzipBytes(t, plain), want: plain},
		{name: "brotli", enc: "br", body: brotliBytes(t, plain), want: plain},
		{name: "brotli is case-insensitive", enc: "BR", body: brotliBytes(t, plain), want: plain},

		// The whole point of the change: an encoding we cannot decode is
		// named and refused, instead of being passed through as raw bytes to
		// a parser that then reports a 400 explaining nothing.
		{name: "unknown encoding", enc: "zstd", body: plain, wantErr: errUnsupportedEncoding},
		{name: "deflate is not silently accepted", enc: "deflate", body: plain, wantErr: errUnsupportedEncoding},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readBody(bodyRequest(tc.body, tc.enc))
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !bytes.Equal(got, tc.want) {
				t.Fatalf("body = %q, want %q", got, tc.want)
			}
		})
	}
}

// The refusal has to name the encoding, or it is just another opaque error.
func TestReadBodyUnsupportedEncodingNamesIt(t *testing.T) {
	_, err := readBody(bodyRequest([]byte("x"), "zstd"))
	if err == nil {
		t.Fatal("want an error")
	}
	if !strings.Contains(err.Error(), "zstd") {
		t.Errorf("error does not name the encoding: %v", err)
	}
}

func TestReadBodyRejectsCorruptStreams(t *testing.T) {
	for _, enc := range []string{"gzip", "br"} {
		t.Run(enc, func(t *testing.T) {
			_, err := readBody(bodyRequest([]byte("this is not compressed at all"), enc))
			if err == nil {
				t.Fatal("want an error for a corrupt stream")
			}
			// A corrupt stream is a bad body, not an unsupported encoding:
			// the encoding was understood, the bytes were not.
			if errors.Is(err, errUnsupportedEncoding) {
				t.Errorf("corrupt %s stream misreported as unsupported: %v", enc, err)
			}
		})
	}
}

// Oversize used to truncate silently at the cap, so the parser received half
// a payload and reported a 400 that explained nothing — the same failure
// shape this change exists to remove.
func TestReadBodyRejectsOversizeInsteadOfTruncating(t *testing.T) {
	oversize := bytes.Repeat([]byte("a"), maxBodyBytes+1)
	if _, err := readBody(bodyRequest(oversize, "")); !errors.Is(err, errBodyTooLarge) {
		t.Fatalf("err = %v, want errBodyTooLarge", err)
	}

	atCap := bytes.Repeat([]byte("a"), maxBodyBytes)
	got, err := readBody(bodyRequest(atCap, ""))
	if err != nil {
		t.Fatalf("a body exactly at the cap must be accepted: %v", err)
	}
	if len(got) != maxBodyBytes {
		t.Fatalf("len = %d, want %d", len(got), maxBodyBytes)
	}
}

func TestWriteBodyErrorStatuses(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"unsupported encoding", errUnsupportedEncoding, http.StatusUnsupportedMediaType},
		{"too large", errBodyTooLarge, http.StatusRequestEntityTooLarge},
		{"anything else", errors.New("boom"), http.StatusBadRequest},
		{"wrapped unsupported", errors.Join(errors.New("ctx"), errUnsupportedEncoding), http.StatusUnsupportedMediaType},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			writeBodyError(rec, tc.err)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d", rec.Code, tc.want)
			}
		})
	}
}

// The drop-in claim, proven end to end through a handler: the same event
// compressed two different ways must be stored identically. This is what a
// current Sentry SDK does when the brotli package happens to be installed.
func TestSentryHandlerAcceptsBrotliAndGzipIdentically(t *testing.T) {
	payload := samplePayload("evt_enc")

	store := func(t *testing.T, body []byte, enc string) domain.ErrorEvent {
		t.Helper()
		bus := &fakeBus{}
		tok := &domain.IngestToken{Token: "pubkey", OrgID: "org_1", ProjectID: "p_1"}
		h := NewSentryHandler(&fakeTokenLookup{tok: tok}, bus, fakeHasher{})

		req := bodyRequest(body, enc)
		req.Header.Set("X-Sentry-Auth", "Sentry sentry_version=7, sentry_key=pubkey, sentry_client=test/1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusAccepted {
			t.Fatalf("%s: status = %d, want 202 (%s)", enc, rec.Code, rec.Body.String())
		}
		if len(bus.events) != 1 {
			t.Fatalf("%s: want 1 event, got %d", enc, len(bus.events))
		}
		return bus.events[0]
	}

	viaGzip := store(t, gzipBytes(t, payload), "gzip")
	viaBrotli := store(t, brotliBytes(t, payload), "br")

	if !reflect.DeepEqual(viaGzip, viaBrotli) {
		t.Fatalf("brotli and gzip produced different events:\ngzip:   %+v\nbrotli: %+v", viaGzip, viaBrotli)
	}
}

// The anti-regression for the whole silent-failure class: at the handler
// level an encoding we cannot decode is a 415 that says so, never a bare
// 400 from whichever parser was handed compressed bytes.
func TestSentryHandlerRefusesUnknownEncodingWith415(t *testing.T) {
	bus := &fakeBus{}
	tok := &domain.IngestToken{Token: "pubkey", OrgID: "org_1", ProjectID: "p_1"}
	h := NewSentryHandler(&fakeTokenLookup{tok: tok}, bus, fakeHasher{})

	req := bodyRequest(samplePayload("evt_enc"), "zstd")
	req.Header.Set("X-Sentry-Auth", "Sentry sentry_version=7, sentry_key=pubkey, sentry_client=test/1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("status = %d, want 415; body: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "zstd") {
		t.Errorf("415 does not name the encoding: %s", rec.Body.String())
	}
	if len(bus.events) != 0 {
		t.Errorf("nothing should have been published: %+v", bus.events)
	}
}

// FuzzReadBody drives bytes through readBody itself with varied encodings.
// The existing envelope fuzzer runs below readBody on already-decoded bytes,
// so none of the decoding paths had fuzz coverage. readBody must never
// panic, and must never return both a body and an error.
func FuzzReadBody(f *testing.F) {
	plain := []byte(`{"a":1}`)
	f.Add("", plain)
	f.Add("identity", plain)
	f.Add("gzip", gzipBytes(f, plain))
	f.Add("br", brotliBytes(f, plain))
	f.Add("zstd", plain)
	f.Add("gzip", []byte("not gzip"))
	f.Add("br", []byte("not brotli"))

	f.Fuzz(func(t *testing.T, enc string, body []byte) {
		got, err := readBody(bodyRequest(body, enc))
		if err != nil && got != nil {
			t.Fatalf("returned a body alongside an error: body=%q err=%v", got, err)
		}
		if err == nil && len(got) > maxBodyBytes {
			t.Fatalf("returned %d bytes, over the %d cap", len(got), maxBodyBytes)
		}
	})
}
