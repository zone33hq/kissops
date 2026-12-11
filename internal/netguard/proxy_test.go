// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package netguard

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// testProxy is a small in-process CONNECT proxy with an allowlist. Names are
// mapped to local addresses by the proxy, never by the client, which is the
// point: the client under test must not resolve anything.
type testProxy struct {
	t        *testing.T
	ln       net.Listener
	mu       sync.Mutex
	allow    map[string]string // asked host:port -> real address
	status   int               // non-zero: answer CONNECT with this
	silent   bool              // accept and never answer
	wantAuth string            // non-empty: require this Basic user:pass
	seen     []string          // request lines received
	authSeen []string
}

func newTestProxy(t *testing.T) *testProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &testProxy{t: t, ln: ln, allow: map[string]string{}}
	go p.serve()
	t.Cleanup(func() { ln.Close() })
	return p
}

func (p *testProxy) URL() *url.URL { return &url.URL{Scheme: "http", Host: p.ln.Addr().String()} }

func (p *testProxy) Seen() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.seen...)
}

func (p *testProxy) serve() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		go p.handle(c)
	}
}

func (p *testProxy) handle(c net.Conn) {
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		c.Close()
		return
	}
	p.mu.Lock()
	line := req.Method + " " + req.RequestURI
	p.seen = append(p.seen, line)
	p.authSeen = append(p.authSeen, req.Header.Get("Proxy-Authorization"))
	status, silent, want := p.status, p.silent, p.wantAuth
	real, ok := p.allow[req.Host]
	p.mu.Unlock()

	if silent {
		time.Sleep(5 * time.Second)
		c.Close()
		return
	}
	if want != "" && req.Header.Get("Proxy-Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte(want)) {
		fmt.Fprint(c, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
		c.Close()
		return
	}
	if req.Method != http.MethodConnect {
		// Absolute-form request: answer for the target.
		body := "via proxy " + req.URL.String()
		fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		c.Close()
		return
	}
	if status == 0 && !ok {
		status = http.StatusForbidden
	}
	if status != 0 {
		body := req.Host + " is not in the allowlist\nsecond line"
		fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Length: %d\r\n\r\n%s", status, http.StatusText(status), len(body), body)
		c.Close()
		return
	}
	up, err := net.Dial("tcp", real)
	if err != nil {
		fmt.Fprint(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		c.Close()
		return
	}
	fmt.Fprint(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	go func() { _, _ = io.Copy(up, br); up.Close() }()
	_, _ = io.Copy(c, up)
	c.Close()
}

// noDNS fails every lookup: with a proxy set, KissOPS must not resolve.
func noDNS(t *testing.T) func(context.Context, string) ([]net.IP, error) {
	return func(_ context.Context, host string) ([]net.IP, error) {
		t.Errorf("unexpected DNS lookup of %q", host)
		return nil, errors.New("no DNS here")
	}
}

// tlsTarget is an HTTPS server whose certificate is valid for example.com,
// and a transport trusting it.
func tlsTarget(t *testing.T) (*httptest.Server, *tls.Config) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "target") }))
	t.Cleanup(srv.Close)
	return srv, srv.Client().Transport.(*http.Transport).TLSClientConfig
}

func get(t *testing.T, tr *http.Transport, rawURL string) (*http.Response, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err == nil {
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	return resp, err
}

func TestParseNoProxy(t *testing.T) {
	np, err := ParseNoProxy(" Status.Example.COM , .internal, 10.1.2.3, 192.168.0.0/16, ::1, [fd00::1] ,")
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		"status.example.com":  true,
		"STATUS.example.com.": true,
		"example.com":         false,
		"db.internal":         true,
		"a.b.internal":        true,
		"internal":            false,
		"xinternal":           false,
		"10.1.2.3":            true,
		"10.1.2.4":            false,
		"192.168.4.5":         true,
		"[fd00::1]":           true,
		"zone33.fr":           false,
	} {
		if got := np.Match(host); got != want {
			t.Errorf("Match(%q) = %v, want %v", host, got, want)
		}
	}
	for _, bad := range []string{"*", "host:8080", "10.0.0.0/33", "bad host", "a..b"} {
		if _, err := ParseNoProxy(bad); err == nil {
			t.Errorf("ParseNoProxy(%q) accepted", bad)
		}
	}
}

func TestProxiedDecision(t *testing.T) {
	np, _ := ParseNoProxy(".lan")
	p := Policy{Proxy: &url.URL{Scheme: "http", Host: "10.0.0.1:3128"}, NoProxy: np}
	for host, want := range map[string]bool{
		"zone33.fr": true, "nas.lan": false, "localhost": false, "x.localhost": false,
		"127.0.0.1": false, "::1": false, "8.8.8.8": true,
	} {
		if got := p.Proxied(host); got != want {
			t.Errorf("Proxied(%q) = %v, want %v", host, got, want)
		}
	}
	if (Policy{}).Proxied("zone33.fr") {
		t.Error("no proxy set: nothing is proxied")
	}
}

// Acceptance 2 and 14: an allowed HTTPS target through a proxy on a loopback
// address, with private addresses refused by the policy and no DNS.
func TestHTTPSThroughProxy(t *testing.T) {
	srv, tlsCfg := tlsTarget(t)
	px := newTestProxy(t)
	px.allow["example.com:443"] = srv.Listener.Addr().String()

	stats := &ProxyStats{}
	p := Policy{AllowPrivate: false, Resolve: noDNS(t), Proxy: px.URL(), Stats: stats}
	tr := p.Transport()
	tr.TLSClientConfig = tlsCfg
	resp, err := get(t, tr, "https://example.com/")
	if err != nil {
		t.Fatalf("GET through proxy: %v", err)
	}
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		t.Fatal("no TLS state: the certificate was not verified against the target")
	}
	if got := px.Seen(); len(got) != 1 || got[0] != "CONNECT example.com:443" {
		t.Fatalf("proxy saw %v, want one CONNECT example.com:443", got)
	}
	if stats.Proxied.Load() != 1 {
		t.Fatalf("proxied = %d, want 1", stats.Proxied.Load())
	}
}

func TestPlainHTTPUsesAbsoluteForm(t *testing.T) {
	px := newTestProxy(t)
	p := Policy{Resolve: noDNS(t), Proxy: px.URL()}
	resp, err := get(t, p.Transport(), "http://zone33.fr/health")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if got := px.Seen(); len(got) != 1 || got[0] != "GET http://zone33.fr/health" {
		t.Fatalf("proxy saw %v", got)
	}
}

// Acceptance 3 and 5: the proxy's answers to CONNECT.
func TestConnectRefusals(t *testing.T) {
	cases := []struct {
		status int
		kind   ProxyErrorKind
		detail string
	}{
		{403, ProxyRefused, "outbound proxy refused example.com:443 (403): example.com:443 is not in the allowlist"},
		{503, ProxyRefused, "outbound proxy refused example.com:443 (503)"},
		{407, ProxyAuth, "outbound proxy requires credentials"},
		{502, ProxyUpstream, "outbound proxy could not reach example.com:443"},
		{504, ProxyUpstream, "outbound proxy could not reach example.com:443"},
	}
	for _, c := range cases {
		t.Run(fmt.Sprint(c.status), func(t *testing.T) {
			px := newTestProxy(t)
			px.status = c.status
			stats := &ProxyStats{}
			p := Policy{Resolve: noDNS(t), Proxy: px.URL(), Stats: stats}
			_, err := get(t, p.Transport(), "https://example.com/")
			var pe *ProxyError
			if !errors.As(err, &pe) {
				t.Fatalf("err = %v, want a *ProxyError", err)
			}
			if pe.Kind != c.kind || !strings.HasPrefix(pe.Error(), c.detail) {
				t.Fatalf("got kind %d %q, want %d %q", pe.Kind, pe.Error(), c.kind, c.detail)
			}
			if strings.Contains(pe.Error(), "second line") {
				t.Fatal("more than the first line of the body was kept")
			}
			wantRefused := int64(1)
			if c.kind == ProxyUpstream {
				wantRefused = 0
			}
			if stats.Refused.Load() != wantRefused {
				t.Fatalf("refused = %d, want %d", stats.Refused.Load(), wantRefused)
			}
		})
	}
}

// Acceptance 4: proxy down, a no-proxy destination still measured.
func TestProxyUnreachable(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := ln.Addr().String()
	ln.Close()

	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer direct.Close()

	stats := &ProxyStats{}
	np, _ := ParseNoProxy("127.0.0.1")
	p := Policy{AllowPrivate: true, Resolve: noDNS(t), Proxy: &url.URL{Scheme: "http", Host: dead}, NoProxy: np, Stats: stats}
	tr := p.Transport()
	_, err := get(t, tr, "https://example.com/")
	var pe *ProxyError
	if !errors.As(err, &pe) || pe.Kind != ProxyUnreachable {
		t.Fatalf("err = %v, want ProxyUnreachable", err)
	}
	if stats.Unreachable.Load() != 1 {
		t.Fatalf("unreachable = %d", stats.Unreachable.Load())
	}
	if _, err := get(t, tr, direct.URL); err != nil {
		t.Fatalf("direct destination failed: %v", err)
	}
}

// A CONNECT accepted and never answered is the target's: the proxy is still
// dialling it. It surfaces as a deadline, not a ProxyError.
func TestUnansweredConnectIsADeadline(t *testing.T) {
	px := newTestProxy(t)
	px.silent = true
	p := Policy{Resolve: noDNS(t), Proxy: px.URL()}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/", nil)
	_, err := (&http.Client{Transport: p.Transport()}).Do(req)
	var pe *ProxyError
	if errors.As(err, &pe) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want a plain deadline", err)
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel2()
	_, err = p.DialContext(ctx2, "tcp", "example.com:22")
	if errors.As(err, &pe) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("tunnel err = %v, want a plain deadline", err)
	}
}

// Acceptance 6: forbidden literals never reach the proxy; loopback goes direct.
func TestLiteralsBeforeProxy(t *testing.T) {
	px := newTestProxy(t)
	p := Policy{AllowPrivate: false, Resolve: noDNS(t), Proxy: px.URL()}
	for _, u := range []string{"http://169.254.169.254/latest/meta-data", "https://127.0.0.1/", "http://[::1]/"} {
		if _, err := get(t, p.Transport(), u); !errors.Is(err, ErrBlocked) {
			t.Errorf("%s: err = %v, want blocked", u, err)
		}
	}
	if _, err := p.DialContext(context.Background(), "tcp", "169.254.169.254:80"); !errors.Is(err, ErrBlocked) {
		t.Errorf("tunnel to metadata: err = %v, want blocked", err)
	}
	if got := px.Seen(); len(got) != 0 {
		t.Fatalf("proxy was asked %v", got)
	}

	// With private addresses allowed, loopback is reached directly.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	p.AllowPrivate = true
	if _, err := get(t, p.Transport(), srv.URL); err != nil {
		t.Fatalf("loopback direct: %v", err)
	}
	if got := px.Seen(); len(got) != 0 {
		t.Fatalf("loopback went to the proxy: %v", got)
	}
}

// Acceptance 8: the TCP kind's dial through the proxy.
func TestTCPTunnel(t *testing.T) {
	target, _ := net.Listen("tcp", "127.0.0.1:0")
	defer target.Close()
	go func() {
		c, err := target.Accept()
		if err == nil {
			_, _ = io.WriteString(c, "SSH-2.0-test\r\n")
			c.Close()
		}
	}()
	px := newTestProxy(t)
	px.allow["git.example.com:22"] = target.Addr().String()
	p := Policy{Resolve: noDNS(t), Proxy: px.URL()}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := p.DialContext(ctx, "tcp", "git.example.com:22")
	if err != nil {
		t.Fatalf("allowed port: %v", err)
	}
	banner, _ := bufio.NewReader(c).ReadString('\n')
	c.Close()
	if !strings.HasPrefix(banner, "SSH-2.0") {
		t.Fatalf("banner %q", banner)
	}
	_, err = p.DialContext(ctx, "tcp", "git.example.com:2222")
	var pe *ProxyError
	if !errors.As(err, &pe) || pe.Kind != ProxyRefused {
		t.Fatalf("refused port: err = %v", err)
	}
}

// Acceptance 12 (transport half): credentials go as Proxy-Authorization and
// never into an error.
func TestProxyCredentials(t *testing.T) {
	srv, tlsCfg := tlsTarget(t)
	px := newTestProxy(t)
	px.allow["example.com:443"] = srv.Listener.Addr().String()
	px.wantAuth = "kiss:s3cr3t-proxy-pass"
	u := px.URL()
	u.User = url.UserPassword("kiss", "s3cr3t-proxy-pass")
	p := Policy{Resolve: noDNS(t), Proxy: u}
	tr := p.Transport()
	tr.TLSClientConfig = tlsCfg
	if _, err := get(t, tr, "https://example.com/"); err != nil {
		t.Fatalf("with credentials: %v", err)
	}
	if _, err := p.DialContext(context.Background(), "tcp", "example.com:443"); err != nil {
		t.Fatalf("tunnel with credentials: %v", err)
	}

	u.User = url.UserPassword("kiss", "wrong-s3cr3t")
	p.Proxy = u
	_, err := get(t, p.Transport(), "https://example.com/")
	if err == nil || strings.Contains(err.Error(), "s3cr3t") {
		t.Fatalf("err = %v: want a refusal without the password", err)
	}
}

// Acceptance 1: with no proxy named, HTTPS_PROXY is still ignored.
func TestEnvironmentProxyIgnored(t *testing.T) {
	px := newTestProxy(t)
	t.Setenv("HTTPS_PROXY", px.URL().String())
	t.Setenv("HTTP_PROXY", px.URL().String())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	if _, err := get(t, Policy{AllowPrivate: true}.Transport(), srv.URL); err != nil {
		t.Fatal(err)
	}
	if got := px.Seen(); len(got) != 0 {
		t.Fatalf("environment proxy was used: %v", got)
	}
}

func TestFixedTransport(t *testing.T) {
	if (Policy{}).FixedTransport() != nil {
		t.Fatal("no proxy: FixedTransport must be nil, so clients keep http.DefaultTransport")
	}
	px := newTestProxy(t)
	tr := Policy{Proxy: px.URL()}.FixedTransport().(*http.Transport)
	resp, err := get(t, tr, "http://api.provider.example/send")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("err %v", err)
	}
	if got := px.Seen(); len(got) != 1 || got[0] != "GET http://api.provider.example/send" {
		t.Fatalf("proxy saw %v", got)
	}
}

// A TCP monitor's host:port is written into the CONNECT by hand: CR/LF in a
// bracketed host must never reach the proxy (request smuggling).
func TestTunnelRefusesInjection(t *testing.T) {
	px := newTestProxy(t)
	p := Policy{Resolve: noDNS(t), Proxy: px.URL()}
	for _, addr := range []string{
		"[a\r\n\r\nGET http://169.254.169.254/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n]:80",
		"[evil host]:22", "example.com:22x", "[example.com:22]:22",
	} {
		_, err := p.DialContext(context.Background(), "tcp", addr)
		if err == nil || strings.ContainsAny(err.Error(), "\r\n") {
			t.Errorf("%q: err = %v", addr, err)
		}
	}
	if got := px.Seen(); len(got) != 0 {
		t.Fatalf("proxy was asked %q", got)
	}
}
