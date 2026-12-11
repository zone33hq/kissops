// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/support"
)

// BundleBuilder assembles a support bundle. It is injected rather than called
// directly because building one needs the storage handle, and handlers work
// against domain interfaces — internal/web/handlers must not import
// internal/storage.
type BundleBuilder func(ctx context.Context) (map[string][]byte, support.Manifest, error)

// SupportBundleHandler serves the owner-only bundle download and, when an
// intake is configured, the owner-only opt-in send to it.
type SupportBundleHandler struct {
	build BundleBuilder
	now   func() time.Time

	// intakeURL is where Send POSTs a bundle. Empty means the feature is
	// off: there is no public intake in this repository — it runs as a
	// separate project on the VM — and a button that cannot work is the
	// false-signal failure this feature has already shipped twice. Send
	// answers 404 when this
	// is empty; the caller decides separately whether to render the button
	// (InstanceHandler.WithSupportSend).
	intakeURL string
	// intakeToken tags an upload so it routes to the SLA queue. Optional. It
	// is sent as a header only — never logged, never echoed in a response
	// body.
	intakeToken string
	// client is used only by Send and must carry an explicit timeout: an
	// operator clicking Send on a box behind a black-holing firewall must
	// get an answer, not a spinner.
	client *http.Client
}

// NewSupportBundleHandler returns a handler that builds bundles with build.
// intakeURL, intakeToken and client configure Send; an empty intakeURL
// disables it. client defaults to a 30s timeout when nil.
func NewSupportBundleHandler(build BundleBuilder, now func() time.Time, intakeURL, intakeToken string, client *http.Client) *SupportBundleHandler {
	if now == nil {
		now = time.Now
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &SupportBundleHandler{
		build:       build,
		now:         now,
		intakeURL:   intakeURL,
		intakeToken: intakeToken,
		client:      client,
	}
}

// Download streams a freshly collected bundle as an attachment.
func (h *SupportBundleHandler) Download(w http.ResponseWriter, r *http.Request) {
	files, m, err := h.build(r.Context())
	if err != nil {
		// Logged, not shown: a collection error can name a database path.
		slog.Error("support-bundle: download failed", "err", err)
		http.Error(w, "could not collect a support bundle", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition",
		`attachment; filename="`+support.BundleFilename(h.now())+`"`)
	w.Header().Set("Cache-Control", "no-store")

	if err := support.Write(w, m, files); err != nil {
		// The header is already out, so the client sees a truncated file. Log
		// it; there is nothing useful left to say in the response.
		slog.Error("support-bundle: write failed mid-stream", "err", err)
	}
}

// supportClaim is the shape the intake returns on 201: the claim URL the
// operator follows to attach the upload to a support request.
type supportClaim struct {
	ClaimURL string `json:"claim_url"`
}

// Send builds a fresh bundle and POSTs it to the configured intake, then
// renders the outcome inline for the Instance page's HTMX swap target. Every
// branch below is one row of the spec's contract table.
//
// A failed send must never lose the bundle: the Download button lives next
// to this result on the page regardless of outcome, and every failure
// message says explicitly that the bundle is still there — the operator's
// next move is to download it and send it by hand.
func (h *SupportBundleHandler) Send(w http.ResponseWriter, r *http.Request) {
	if h.intakeURL == "" {
		// No intake configured. The caller should not have rendered a
		// button that reaches here (InstanceHandler.WithSupportSend(false)), so
		// a request arriving anyway is treated as if the route doesn't
		// exist — the false-signal failure this feature has already
		// shipped twice must not repeat here.
		http.NotFound(w, r)
		return
	}

	files, m, err := h.build(r.Context())
	if err != nil {
		// Logged, not shown: a collection error can name a database path.
		slog.Error("support-bundle: send failed to collect", "err", err)
		h.result(w, false, "Could not collect a support bundle to send. Nothing was sent.")
		return
	}

	var buf bytes.Buffer
	if err := support.Write(&buf, m, files); err != nil {
		slog.Error("support-bundle: send failed to assemble", "err", err)
		h.result(w, false, "Could not assemble a support bundle to send. Nothing was sent.")
		return
	}

	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, h.intakeURL, bytes.NewReader(buf.Bytes()))
	if err != nil {
		logIntakeError("support-bundle: send request build failed", err)
		h.result(w, false, "Could not reach KissOPS support. Download the bundle above and send it by hand.")
		return
	}
	req.Header.Set("Content-Type", "application/gzip")
	if h.intakeToken != "" {
		req.Header.Set("X-KissOPS-Support-Token", h.intakeToken)
	}
	req.Header.Set("X-KissOPS-Fingerprint", m.Fingerprint)
	req.Header.Set("X-KissOPS-Product-Version", m.Generator.Version)

	// Deliberately not routed through netguard. netguard exists to bound
	// destinations a *request* can steer — webhook URLs, archive buckets,
	// uptime probe targets — all of which are set through the product's own
	// UI or API and can therefore be turned into an SSRF. This one comes
	// from the process environment, which only whoever runs the box can
	// change, and a customer pointing it at their own internal
	// relay is a supported deployment rather than an attack. Nothing
	// reaching this handler can redirect it, so the class netguard defends
	// against does not apply. Do not route this through netguard.
	//
	// The value is still ClassSecret in the bundle and only its host reaches
	// the log (internal/support/allowlist.go): "the operator chose it" makes
	// it trusted as a destination, not safe to copy around.
	resp, err := h.client.Do(req)
	if err != nil {
		// The error can carry a DNS name, a local address or a file path;
		// keep it out of the response. Covers timeout, DNS failure and
		// connection refused alike — the operator's next move is the same
		// for all three. It can also carry the configured intake URL itself
		// (see logIntakeError) — that is the leak this branch used to have.
		logIntakeError("support-bundle: send request failed", err)
		h.result(w, false, "Could not reach KissOPS support. Download the bundle above and send it by hand.")
		return
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusCreated:
		var claim supportClaim
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&claim); err != nil || claim.ClaimURL == "" {
			slog.Error("support-bundle: send accepted but claim decode failed", "err", err)
			h.result(w, false, "KissOPS support accepted the bundle but did not return a claim URL. "+
				"Download it above and keep a copy.")
			return
		}
		// The one audit line this codebase has for handler actions: there is
		// no formal audit-log API, so a log.Printf is what "audit line"
		// means here. Never the token, and never the configured URL: it is
		// a free-form value the operator sets, so its path and query can
		// carry a customer name or an upload key
		// ("…/intake?customer=acme-hospital-internal&k=…"). The host is what
		// an audit line needs — which intake this went to — and is the only
		// part recorded. KISSOPS_SUPPORT_URL is ClassSecret for the same
		// reason (internal/support/allowlist.go).
		log.Printf("support-bundle: sent to %s, claim url %s", intakeHost(resp), claim.ClaimURL)
		h.result(w, true, "Sent. Claim URL: "+claim.ClaimURL)

	case resp.StatusCode == http.StatusBadRequest:
		h.result(w, false, "KissOPS support rejected the bundle as malformed. "+
			"Download it above and send it by hand.")

	case resp.StatusCode == http.StatusUnauthorized:
		h.result(w, false, "The support token was not accepted. "+
			"Download the bundle above and send it by hand.")

	case resp.StatusCode == http.StatusRequestEntityTooLarge:
		h.result(w, false, fmt.Sprintf("The bundle (%s) was too large for support to accept. "+
			"Download it above and send it by hand.", humanBytesApprox(int64(buf.Len()))))

	case resp.StatusCode == http.StatusTooManyRequests:
		msg := "KissOPS support is rate-limiting uploads right now."
		if secs, ok := retryAfterSeconds(resp.Header.Get("Retry-After")); ok {
			msg = fmt.Sprintf("KissOPS support is rate-limiting uploads; retry after %d seconds.", secs)
		}
		h.result(w, false, msg+" Download the bundle above and send it by hand.")

	case resp.StatusCode >= 500:
		h.result(w, false, "Could not reach KissOPS support. Download the bundle above and send it by hand.")

	default:
		h.result(w, false, fmt.Sprintf("KissOPS support responded unexpectedly (status %d). "+
			"Download the bundle above and send it by hand.", resp.StatusCode))
	}
}

// result renders the small fragment the Instance page swaps in under the Send
// button. It writes plain markup rather than going through the template set:
// the message is one sentence, chosen entirely in Go from the contract table
// above, and every string reaching here has already been chosen to contain
// nothing about the customer.
func (h *SupportBundleHandler) result(w http.ResponseWriter, ok bool, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	tone := "text-rose-400"
	if ok {
		tone = "text-emerald-400"
	}
	fmt.Fprintf(w, `<span class="%s">%s</span>`, tone, html.EscapeString(msg))
}

// retryAfterSeconds reads a Retry-After header as delta-seconds.
//
// The intake's contract pins it to delta-seconds, but RFC 9110 also permits an HTTP-date, and this header
// arrives from a service in another repository — so anything that is not a
// positive integer is dropped rather than interpolated. Printing it blindly
// produced "retry after Wed, 21 Oct 2026 07:28:00 GMT seconds."; an operator
// reading nonsense mid-incident is worse off than one reading a sentence with
// no interval in it.
func retryAfterSeconds(v string) (int, bool) {
	secs, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || secs <= 0 {
		return 0, false
	}
	return secs, true
}

// logIntakeError logs a Send failure without ever printing the configured
// intake URL. Both http.NewRequestWithContext (on a malformed intakeURL) and
// http.Client.Do (on any transport failure — timeout, DNS, connection
// refused) report through a *url.Error, whose URL field carries the request
// URL in full: path, query and all. net/http's own stripPassword helper
// removes a password from userinfo before building that error, but nothing
// removes the path or the query — the reproduction that motivated this
// function was a plain "%v" of a Client.Do error printing
// `Post "http://…/intake?customer=acme-hospital-internal&k=s3cr3t-upload-key": …`
// straight into the server log. url.Parse's own error (the
// NewRequestWithContext case, when the configured value fails to parse at
// all) is worse: it embeds the raw string with no redaction whatsoever.
//
// So: unwrap to *url.Error and print only ue.Op and ue.Err — never ue.URL.
// The host is re-derived by parsing ue.URL ourselves and keeping only
// .Host; when ue.URL itself does not parse (the malformed-URL case, where
// it can't — that is why the request failed), the reparse fails too and
// host is simply omitted, never guessed at from the unparseable string.
// Any error that is not a *url.Error is not printed at all, only its Go
// type — nothing about a future error type's message is proven safe here.
func logIntakeError(msg string, err error) {
	var ue *url.Error
	if errors.As(err, &ue) {
		host := ""
		if u, perr := url.Parse(ue.URL); perr == nil {
			host = u.Host
		}
		slog.Error(msg, "op", ue.Op, "host", host, "err", ue.Err)
		return
	}
	slog.Error(msg, "err_type", fmt.Sprintf("%T", err))
}

// intakeHost is the only part of the intake's address that reaches the log:
// host and port, never the path, the query or the credentials a URL can
// carry. resp.Request is set by http.Client.Do and carries the URL actually
// requested (after any redirect), but it is guarded anyway — an empty host
// costs the audit line a detail, where a panic would cost the send.
func intakeHost(resp *http.Response) string {
	if resp == nil || resp.Request == nil || resp.Request.URL == nil {
		return "(unknown)"
	}
	return resp.Request.URL.Host
}

// humanBytesApprox renders a byte count for the 413 message. Duplicated
// rather than imported — internal/web's equivalent is unexported, and three
// lines is cheaper than restructuring that boundary for one call site.
func humanBytesApprox(n int64) string {
	switch {
	case n < 1000:
		return fmt.Sprintf("%d B", n)
	case n < 1_000_000:
		return fmt.Sprintf("%.1f kB", float64(n)/1000)
	default:
		return fmt.Sprintf("%.1f MB", float64(n)/1e6)
	}
}
