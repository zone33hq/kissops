// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/support"
)

func stubBuilder(src string) BundleBuilder {
	return func(context.Context) (map[string][]byte, support.Manifest, error) {
		return map[string][]byte{"version.json": []byte(`{"x":1}`)},
			support.Manifest{SchemaVersion: support.SchemaVersion, Source: src}, nil
	}
}

// sendStubBuilder is stubBuilder plus the two fields Send puts in headers, so
// tests can assert the intake receives them.
func sendStubBuilder(fingerprint, version string) BundleBuilder {
	return func(context.Context) (map[string][]byte, support.Manifest, error) {
		return map[string][]byte{"version.json": []byte(`{"x":1}`)},
			support.Manifest{
				SchemaVersion: support.SchemaVersion,
				Source:        "server",
				Fingerprint:   fingerprint,
				Generator:     support.Generator{Version: version},
			}, nil
	}
}

func TestDownloadStreamsAParseableBundle(t *testing.T) {
	h := NewSupportBundleHandler(stubBuilder("server"), func() time.Time {
		return time.Date(2026, 9, 13, 10, 30, 0, 0, time.UTC)
	}, "", "", nil)
	rec := httptest.NewRecorder()
	h.Download(rec, httptest.NewRequest(http.MethodGet, "/settings/support-bundle", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	cd := rec.Header().Get("Content-Disposition")
	if !strings.Contains(cd, "kissops-support-") || !strings.Contains(cd, "attachment") {
		t.Fatalf("Content-Disposition = %q", cd)
	}
	parsed, err := support.Parse(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("the downloaded bytes are not a bundle: %v", err)
	}
	if parsed.Manifest.Source != "server" {
		t.Fatalf("Source = %q, want server — this is the whole point of the route",
			parsed.Manifest.Source)
	}
}

func TestDownloadReportsABuilderFailure(t *testing.T) {
	boom := func(context.Context) (map[string][]byte, support.Manifest, error) {
		return nil, support.Manifest{}, errors.New("collector exploded at /var/lib/kissops.db")
	}
	h := NewSupportBundleHandler(boom, time.Now, "", "", nil)
	rec := httptest.NewRecorder()
	h.Download(rec, httptest.NewRequest(http.MethodGet, "/settings/support-bundle", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "/var/lib/kissops.db") {
		t.Fatal("the error body leaked a filesystem path to the browser")
	}
}

// --- Send: the route is off when no intake is configured ---

func TestSendRefusesWithNotFoundWhenNoIntakeConfigured(t *testing.T) {
	h := NewSupportBundleHandler(stubBuilder("server"), time.Now, "", "", nil)
	rec := httptest.NewRecorder()
	h.Send(rec, httptest.NewRequest(http.MethodPost, "/settings/support-bundle/send", nil))

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 — an unconfigured intake must refuse, not attempt a send", rec.Code)
	}
}

// --- Send: one test per row of the contract's status table ---

func TestSendSurfacesTheClaimURLOn201(t *testing.T) {
	var gotToken, gotFingerprint, gotVersion, gotContentType string
	intake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotToken = r.Header.Get("X-KissOPS-Support-Token")
		gotFingerprint = r.Header.Get("X-KissOPS-Fingerprint")
		gotVersion = r.Header.Get("X-KissOPS-Product-Version")
		gotContentType = r.Header.Get("Content-Type")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"claim_url": "https://support.kissops.io/claims/abc123"})
	}))
	defer intake.Close()

	h := NewSupportBundleHandler(sendStubBuilder("fingerprint-abc", "1.4.0"), time.Now,
		intake.URL, "shh-secret-token", intake.Client())
	rec := httptest.NewRecorder()
	h.Send(rec, httptest.NewRequest(http.MethodPost, "/settings/support-bundle/send", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "https://support.kissops.io/claims/abc123") {
		t.Fatalf("response does not surface the claim URL; body: %s", body)
	}
	if gotToken != "shh-secret-token" {
		t.Fatalf("intake got token header %q, want shh-secret-token", gotToken)
	}
	if gotFingerprint != "fingerprint-abc" {
		t.Fatalf("intake got fingerprint header %q, want fingerprint-abc", gotFingerprint)
	}
	if gotVersion != "1.4.0" {
		t.Fatalf("intake got version header %q, want 1.4.0", gotVersion)
	}
	if gotContentType != "application/gzip" {
		t.Fatalf("intake got Content-Type %q, want application/gzip", gotContentType)
	}
	if strings.Contains(body, "shh-secret-token") {
		t.Fatal("the token leaked into the response body shown to the operator")
	}
}

func TestSendTokenNeverAppearsInResponseBodyOnFailure(t *testing.T) {
	intake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer intake.Close()

	h := NewSupportBundleHandler(sendStubBuilder("fp", "1.0.0"), time.Now,
		intake.URL, "another-secret", intake.Client())
	rec := httptest.NewRecorder()
	h.Send(rec, httptest.NewRequest(http.MethodPost, "/settings/support-bundle/send", nil))

	if strings.Contains(rec.Body.String(), "another-secret") {
		t.Fatal("the token leaked into the response body shown to the operator")
	}
}

// TestSendNeverLogsTheSupportToken redirects the standard logger for the
// duration of a successful send and asserts the token never reaches it.
// Response-body assertions (above) don't cover this: a log line goes to
// stderr and from there into the container log, a real read path for both
// the operator and us, and that property currently rests on code discipline
// rather than a test.
func TestSendNeverLogsTheSupportToken(t *testing.T) {
	const token = "tok_supersecret_canary"

	var logged bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(old) })

	intake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"claim_url":"https://example.invalid/b/abc"}`))
	}))
	defer intake.Close()

	h := NewSupportBundleHandler(sendStubBuilder("fp", "1.0.0"), time.Now, intake.URL, token, intake.Client())
	rec := httptest.NewRecorder()
	h.Send(rec, httptest.NewRequest(http.MethodPost, "/settings/support-bundle/send", nil))

	if strings.Contains(logged.String(), token) {
		t.Fatalf("the support token reached the log:\n%s", logged.String())
	}
}

// TestSendNeverLogsTheSupportTokenOnFailure is the same guard on a failure
// path — the branch most likely to grow a diagnostic log.Printf later, and
// exactly where someone would be tempted to log "what did we send".
func TestSendNeverLogsTheSupportTokenOnFailure(t *testing.T) {
	const token = "tok_supersecret_canary_failure"

	var logged bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(old) })

	intake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer intake.Close()

	h := NewSupportBundleHandler(sendStubBuilder("fp", "1.0.0"), time.Now, intake.URL, token, intake.Client())
	rec := httptest.NewRecorder()
	h.Send(rec, httptest.NewRequest(http.MethodPost, "/settings/support-bundle/send", nil))

	if strings.Contains(logged.String(), token) {
		t.Fatalf("the support token reached the log on a failure path:\n%s", logged.String())
	}
}

// TestSendLogsOnlyTheIntakeHost pins the second half of the same leak the
// KISSOPS_SUPPORT_URL reclassification fixed (internal/support/allowlist.go).
// The audit line used to print the configured URL in full. That URL is a
// free-form value the operator sets, so its path and query can carry a
// customer identifier and an upload key — and a container log is read by
// more people, for longer, than the bundle ever is. The host answers what an
// audit line is for: which intake this bundle went to.
func TestSendLogsOnlyTheIntakeHost(t *testing.T) {
	var logged bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(old) })

	intake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"claim_url":"https://example.invalid/b/abc"}`))
	}))
	defer intake.Close()

	configured := intake.URL + "/intake?customer=acme-hospital-internal&k=s3cr3t-upload-key"
	h := NewSupportBundleHandler(sendStubBuilder("fp", "1.0.0"), time.Now, configured, "", intake.Client())
	rec := httptest.NewRecorder()
	h.Send(rec, httptest.NewRequest(http.MethodPost, "/settings/support-bundle/send", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; body: %s", rec.Code, rec.Body.String())
	}
	out := logged.String()
	for _, fragment := range []string{"acme-hospital-internal", "s3cr3t-upload-key", "/intake?"} {
		if strings.Contains(out, fragment) {
			t.Fatalf("the configured support URL leaked %q into the log:\n%s", fragment, out)
		}
	}
	host := strings.TrimPrefix(intake.URL, "http://")
	if !strings.Contains(out, host) {
		t.Fatalf("the audit line should still name the intake host %q:\n%s", host, out)
	}
	if !strings.Contains(out, "https://example.invalid/b/abc") {
		t.Fatalf("the audit line should still carry the claim URL:\n%s", out)
	}
}

// TestSendOnConnectionFailureLogsNeitherPathNorQuery is the failure-path
// sibling of TestSendLogsOnlyTheIntakeHost. http.Client.Do wraps a transport
// error in a *url.Error that carries the FULL request URL — net/http's
// internal stripPassword only removes a password from userinfo, never the
// path or query — so a naive "%v" of that error puts the configured intake's
// query string (a customer identifier, an upload key) straight into the
// server log. This dials a real closed port so the failure is a genuine
// connection refusal, not a stub.
func TestSendOnConnectionFailureLogsNeitherPathNorQuery(t *testing.T) {
	var logged bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(old) })

	// Bind a listener to claim a free port, then close it immediately so the
	// port is provably not accepting connections.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()

	configured := "http://" + addr + "/intake?customer=CANARY-HOSPITAL&k=CANARY-UPLOAD-KEY"
	h := NewSupportBundleHandler(sendStubBuilder("fp", "1.0.0"), time.Now,
		configured, "", &http.Client{Timeout: 2 * time.Second})
	rec := httptest.NewRecorder()
	h.Send(rec, httptest.NewRequest(http.MethodPost, "/settings/support-bundle/send", nil))

	out := logged.String()
	for _, fragment := range []string{"CANARY-HOSPITAL", "CANARY-UPLOAD-KEY", "/intake", "customer=", "k="} {
		if strings.Contains(out, fragment) {
			t.Fatalf("a failed send logged %q from the configured intake URL:\n%s", fragment, out)
		}
	}
	if !strings.Contains(out, addr) {
		t.Fatalf("a failed send should still log the intake host %q:\n%s", addr, out)
	}
}

// TestSendOnMalformedURLLogsNeitherPathNorQuery covers the OTHER site that can
// leak KISSOPS_SUPPORT_URL: http.NewRequestWithContext fails before any
// request is built when the configured value does not even parse as a URL
// (an embedded control byte, here). That failure is also a *url.Error, and
// there net/http's stripPassword never even runs — url.Parse's own error
// embeds the raw string verbatim — so this is the more dangerous of the two
// sites, not the safer one.
func TestSendOnMalformedURLLogsNeitherPathNorQuery(t *testing.T) {
	var logged bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(old) })

	configured := "http://127.0.0.1:0/intake?customer=CANARY-HOSPITAL&k=CANARY-UPLOAD-KEY\n"
	h := NewSupportBundleHandler(sendStubBuilder("fp", "1.0.0"), time.Now, configured, "", nil)
	rec := httptest.NewRecorder()
	h.Send(rec, httptest.NewRequest(http.MethodPost, "/settings/support-bundle/send", nil))

	out := logged.String()
	for _, fragment := range []string{"CANARY-HOSPITAL", "CANARY-UPLOAD-KEY", "/intake", "customer=", "k="} {
		if strings.Contains(out, fragment) {
			t.Fatalf("a malformed intake URL logged %q:\n%s", fragment, out)
		}
	}
}

func TestSendReports400AsMalformed(t *testing.T) {
	intake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer intake.Close()

	h := NewSupportBundleHandler(sendStubBuilder("fp", "1.0.0"), time.Now, intake.URL, "", intake.Client())
	rec := httptest.NewRecorder()
	h.Send(rec, httptest.NewRequest(http.MethodPost, "/settings/support-bundle/send", nil))

	body := rec.Body.String()
	if !strings.Contains(body, "malformed") {
		t.Fatalf("400 should say the bundle was rejected as malformed; body: %s", body)
	}
	if !strings.Contains(strings.ToLower(body), "download") {
		t.Fatalf("400 response must say the bundle can still be downloaded; body: %s", body)
	}
}

func TestSendReports401AsTokenNotAccepted(t *testing.T) {
	intake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer intake.Close()

	h := NewSupportBundleHandler(sendStubBuilder("fp", "1.0.0"), time.Now, intake.URL, "bad-token", intake.Client())
	rec := httptest.NewRecorder()
	h.Send(rec, httptest.NewRequest(http.MethodPost, "/settings/support-bundle/send", nil))

	body := rec.Body.String()
	if !strings.Contains(body, "support token") || !strings.Contains(body, "not accepted") {
		t.Fatalf("401 should say the support token was not accepted; body: %s", body)
	}
	if !strings.Contains(strings.ToLower(body), "download") {
		t.Fatalf("401 response must say the bundle can still be downloaded; body: %s", body)
	}
}

func TestSendReports413WithSizeAndDownloadPath(t *testing.T) {
	intake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
	}))
	defer intake.Close()

	h := NewSupportBundleHandler(sendStubBuilder("fp", "1.0.0"), time.Now, intake.URL, "", intake.Client())
	rec := httptest.NewRecorder()
	h.Send(rec, httptest.NewRequest(http.MethodPost, "/settings/support-bundle/send", nil))

	body := rec.Body.String()
	if !strings.Contains(body, "too large") {
		t.Fatalf("413 should say the bundle was too large; body: %s", body)
	}
	if !strings.Contains(body, "B") { // the rendered size, e.g. "123 B" or "1.2 kB"
		t.Fatalf("413 should show the bundle's size; body: %s", body)
	}
	if !strings.Contains(strings.ToLower(body), "download") {
		t.Fatalf("413 response must say the bundle can still be downloaded; body: %s", body)
	}
}

func TestSendReports429WithRetryAfter(t *testing.T) {
	intake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer intake.Close()

	h := NewSupportBundleHandler(sendStubBuilder("fp", "1.0.0"), time.Now, intake.URL, "", intake.Client())
	rec := httptest.NewRecorder()
	h.Send(rec, httptest.NewRequest(http.MethodPost, "/settings/support-bundle/send", nil))

	body := rec.Body.String()
	if !strings.Contains(body, "rate-limit") {
		t.Fatalf("429 should say support is rate-limiting; body: %s", body)
	}
	if !strings.Contains(body, "120") {
		t.Fatalf("429 should surface the Retry-After value; body: %s", body)
	}
}

// TestSendDropsANonDeltaSecondsRetryAfter pins the graceful degradation the
// contract's Retry-After row calls for. The intake is specified to send
// delta-seconds, but RFC 9110 also permits an HTTP-date and the intake is
// built in another repository — and the header used to be interpolated
// verbatim, producing "retry after Wed, 21 Oct 2026 07:28:00 GMT seconds."
// An operator reading nonsense mid-incident is worse off than one reading a
// sentence with no interval in it.
func TestSendDropsANonDeltaSecondsRetryAfter(t *testing.T) {
	for _, ra := range []string{"Wed, 21 Oct 2026 07:28:00 GMT", "soon", "-30", "0", "  "} {
		t.Run(ra, func(t *testing.T) {
			intake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Retry-After", ra)
				w.WriteHeader(http.StatusTooManyRequests)
			}))
			defer intake.Close()

			h := NewSupportBundleHandler(sendStubBuilder("fp", "1.0.0"), time.Now, intake.URL, "", intake.Client())
			rec := httptest.NewRecorder()
			h.Send(rec, httptest.NewRequest(http.MethodPost, "/settings/support-bundle/send", nil))

			body := rec.Body.String()
			if !strings.Contains(body, "rate-limit") {
				t.Fatalf("429 should still say support is rate-limiting; body: %s", body)
			}
			if strings.Contains(body, "seconds") {
				t.Fatalf("an interval that is not delta-seconds must be dropped, not printed; body: %s", body)
			}
			if !strings.Contains(strings.ToLower(body), "download") {
				t.Fatalf("429 response must say the bundle can still be downloaded; body: %s", body)
			}
		})
	}
}

func TestSendReports429WithoutRetryAfterHeader(t *testing.T) {
	intake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer intake.Close()

	h := NewSupportBundleHandler(sendStubBuilder("fp", "1.0.0"), time.Now, intake.URL, "", intake.Client())
	rec := httptest.NewRecorder()
	h.Send(rec, httptest.NewRequest(http.MethodPost, "/settings/support-bundle/send", nil))

	body := rec.Body.String()
	if !strings.Contains(body, "rate-limit") {
		t.Fatalf("429 should say support is rate-limiting even with no Retry-After; body: %s", body)
	}
}

func TestSendReports5xxAsUnreachable(t *testing.T) {
	intake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer intake.Close()

	h := NewSupportBundleHandler(sendStubBuilder("fp", "1.0.0"), time.Now, intake.URL, "", intake.Client())
	rec := httptest.NewRecorder()
	h.Send(rec, httptest.NewRequest(http.MethodPost, "/settings/support-bundle/send", nil))

	body := rec.Body.String()
	if !strings.Contains(strings.ToLower(body), "could not reach") {
		t.Fatalf("5xx should say support could not be reached; body: %s", body)
	}
	if !strings.Contains(strings.ToLower(body), "download") {
		t.Fatalf("5xx response must say the bundle can still be downloaded and sent by hand; body: %s", body)
	}
}

func TestSendTimesOutRatherThanHanging(t *testing.T) {
	block := make(chan struct{})
	intake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-block // never respond
	}))
	// httptest.Server.Close blocks until outstanding requests complete, so
	// the block channel must close BEFORE Close is called or the deferred
	// Close below deadlocks against the handler goroutine waiting on it.
	// Deferred in this order (LIFO) so close(block) runs first.
	defer intake.Close()
	defer close(block)

	client := intake.Client()
	client.Timeout = 100 * time.Millisecond
	h := NewSupportBundleHandler(sendStubBuilder("fp", "1.0.0"), time.Now, intake.URL, "", client)

	rec := httptest.NewRecorder()
	done := make(chan struct{})
	start := time.Now()
	go func() {
		h.Send(rec, httptest.NewRequest(http.MethodPost, "/settings/support-bundle/send", nil))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Send did not return within 5s of a 100ms client timeout — an operator would see an infinite spinner")
	}
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("Send took %s, want well under the 5s test bound", elapsed)
	}
	body := rec.Body.String()
	if !strings.Contains(strings.ToLower(body), "could not reach") {
		t.Fatalf("a timeout should say support could not be reached; body: %s", body)
	}
	if !strings.Contains(strings.ToLower(body), "download") {
		t.Fatalf("a timeout response must say the bundle can still be downloaded and sent by hand; body: %s", body)
	}
}

// TestSendKeepsTheBundleAvailableWhenTheIntakeRejectsIt is the test that
// matters most: a failed send must never lose the bundle. The operator's
// next move is to download it and send it by hand, and the page has to say
// so.
func TestSendKeepsTheBundleAvailableWhenTheIntakeRejectsIt(t *testing.T) {
	intake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer intake.Close()

	h := NewSupportBundleHandler(sendStubBuilder("fp", "1.0.0"), time.Now, intake.URL, "", intake.Client())
	rec := httptest.NewRecorder()
	h.Send(rec, httptest.NewRequest(http.MethodPost, "/settings/support-bundle/send", nil))

	body := strings.ToLower(rec.Body.String())
	if !strings.Contains(body, "download") {
		t.Fatalf("a failed send must tell the operator the bundle can still be downloaded and sent by hand; body: %s", rec.Body.String())
	}
}

// TestSendMessagesAreDistinctPerOutcome is the test that catches "something
// went wrong" for everything: every failure branch of the contract table
// must produce different wording, or an operator (and support, reading the
// screenshot they send) cannot tell what actually happened.
func TestSendMessagesAreDistinctPerOutcome(t *testing.T) {
	outcomes := map[string]func(w http.ResponseWriter){
		"400": func(w http.ResponseWriter) { w.WriteHeader(http.StatusBadRequest) },
		"401": func(w http.ResponseWriter) { w.WriteHeader(http.StatusUnauthorized) },
		"413": func(w http.ResponseWriter) { w.WriteHeader(http.StatusRequestEntityTooLarge) },
		"429": func(w http.ResponseWriter) { w.WriteHeader(http.StatusTooManyRequests) },
		"500": func(w http.ResponseWriter) { w.WriteHeader(http.StatusInternalServerError) },
	}

	seen := map[string]bool{}
	for name, respond := range outcomes {
		intake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			respond(w)
		}))
		h := NewSupportBundleHandler(sendStubBuilder("fp", "1.0.0"), time.Now, intake.URL, "", intake.Client())
		rec := httptest.NewRecorder()
		h.Send(rec, httptest.NewRequest(http.MethodPost, "/settings/support-bundle/send", nil))
		intake.Close()

		body := rec.Body.String()
		if seen[body] {
			t.Fatalf("outcome %s produced a message already seen from another outcome: %q", name, body)
		}
		seen[body] = true
	}
}
