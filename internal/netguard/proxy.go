// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package netguard

// The outbound proxy: an operator-named
// HTTP proxy that is the instance's only way out. When Policy.Proxy is set,
// a destination that does not match Policy.NoProxy is handed to the proxy,
// which resolves the name itself; KissOPS checks only what it can see without
// DNS (an IP literal, D4).

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// ProxyErrorKind says which way the proxy failed. Only ProxyUpstream reports
// on the target; every other kind is about our own egress (spec D10).
type ProxyErrorKind int

const (
	// ProxyUnreachable: the TCP connection to the proxy itself failed.
	ProxyUnreachable ProxyErrorKind = iota + 1
	// ProxyAuth: the proxy answered 407.
	ProxyAuth
	// ProxyRefused: the proxy answered CONNECT with anything but 200, 407,
	// 502 or 504 — an allowlist refusal (403), load (503), and the rest.
	ProxyRefused
	// ProxyUpstream: the proxy answered 502 or 504: it tried the target and
	// the target did not answer or did not resolve.
	ProxyUpstream
)

// ProxyError is a failure attributed to the outbound proxy hop. It never
// carries the proxy's credentials: Target is the destination, Line is the
// first line of the proxy's own answer.
type ProxyError struct {
	Kind   ProxyErrorKind
	Target string // host:port asked for
	Status int    // the proxy's HTTP status, 0 for ProxyUnreachable
	Line   string // first line of the proxy's body, at most 200 bytes
	Err    error  // the dial error, for ProxyUnreachable
}

func (e *ProxyError) Error() string {
	switch e.Kind {
	case ProxyUnreachable:
		return "outbound proxy unreachable"
	case ProxyAuth:
		return "outbound proxy requires credentials"
	case ProxyUpstream:
		return "outbound proxy could not reach " + e.Target
	}
	s := fmt.Sprintf("outbound proxy refused %s (%d)", e.Target, e.Status)
	if e.Line != "" {
		s += ": " + e.Line
	}
	return s
}

func (e *ProxyError) Unwrap() error { return e.Err }

// ProxyStats counts what went through the proxy. One instance belongs to one
// consumer (the uptime prober takes its own, so webhook traffic does not
// show up in its heartbeat); nil counts nothing.
type ProxyStats struct {
	Proxied     atomic.Int64 // requests and tunnels handed to the proxy
	Refused     atomic.Int64 // ProxyAuth and ProxyRefused answers
	Unreachable atomic.Int64 // failed connections to the proxy
}

func (s *ProxyStats) proxied() {
	if s != nil {
		s.Proxied.Add(1)
	}
}

func (s *ProxyStats) refused() {
	if s != nil {
		s.Refused.Add(1)
	}
}

func (s *ProxyStats) unreachable() {
	if s != nil {
		s.Unreachable.Add(1)
	}
}

// NoProxy is the parsed KISSOPS_OUTBOUND_NO_PROXY: destinations that go
// direct, through the guarded path, even when a proxy is set.
type NoProxy struct {
	hosts    map[string]bool
	suffixes []string // each with its leading dot
	ips      []net.IP
	nets     []*net.IPNet
}

// ParseNoProxy reads a comma-separated list of exact hosts, ".suffix"
// domains, IP addresses and CIDRs. Anything else is an error: a typo here
// would silently send a reachable destination to the proxy.
func ParseNoProxy(s string) (NoProxy, error) {
	var np NoProxy
	for _, raw := range strings.Split(s, ",") {
		e := normHost(raw)
		if e == "" {
			continue
		}
		if strings.Contains(e, "/") {
			_, n, err := net.ParseCIDR(e)
			if err != nil {
				return NoProxy{}, fmt.Errorf("%q is not a valid CIDR", strings.TrimSpace(raw))
			}
			np.nets = append(np.nets, n)
			continue
		}
		if ip := net.ParseIP(e); ip != nil {
			np.ips = append(np.ips, ip)
			continue
		}
		name := strings.TrimPrefix(e, ".")
		if name == "" || !validHostname(name) {
			return NoProxy{}, fmt.Errorf("%q is not a host, a .domain, an IP address or a CIDR", strings.TrimSpace(raw))
		}
		if strings.HasPrefix(e, ".") {
			np.suffixes = append(np.suffixes, e)
			continue
		}
		if np.hosts == nil {
			np.hosts = map[string]bool{}
		}
		np.hosts[e] = true
	}
	return np, nil
}

func validHostname(s string) bool {
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '.', r == '_':
		default:
			return false
		}
	}
	return !strings.HasPrefix(s, ".") && !strings.HasSuffix(s, ".") && !strings.Contains(s, "..")
}

// normHost lower-cases, trims spaces, a trailing dot and IPv6 brackets.
func normHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	return h
}

// Match reports whether host (as written in the target, no port) goes direct.
func (np NoProxy) Match(host string) bool {
	h := normHost(host)
	if ip := net.ParseIP(h); ip != nil {
		for _, x := range np.ips {
			if x.Equal(ip) {
				return true
			}
		}
		for _, n := range np.nets {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	if np.hosts[h] {
		return true
	}
	for _, s := range np.suffixes {
		if strings.HasSuffix(h, s) {
			return true
		}
	}
	return false
}

// alwaysDirect: loopback literals and localhost never go to the proxy (D3).
func alwaysDirect(host string) bool {
	h := normHost(host)
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// Proxied reports whether a destination host goes through the proxy. False
// whenever no proxy is set.
func (p Policy) Proxied(host string) bool {
	if p.Proxy == nil {
		return false
	}
	return !alwaysDirect(host) && !p.NoProxy.Match(host)
}

// proxyAddr is the proxy's host:port as http.Transport dials it.
func (p Policy) proxyAddr() string {
	if p.Proxy == nil {
		return ""
	}
	return strings.ToLower(net.JoinHostPort(p.Proxy.Hostname(), p.Proxy.Port()))
}

// checkLiteral is the D4 check: a target written as an IP literal is checked
// before it is handed to the proxy. A name cannot be checked here.
func (p Policy) checkLiteral(host string) error {
	ip := net.ParseIP(normHost(host))
	if ip == nil {
		return nil
	}
	if err := p.Check(ip); err != nil {
		be := err.(*BlockedError)
		be.Host = host
		return be
	}
	return nil
}

// proxyFor is http.Transport.Proxy for a guarded client: nil for a direct
// destination, the D4 refusal as an error, the proxy otherwise. The transport
// calls it again on every redirect hop.
func (p Policy) proxyFor(req *http.Request) (*url.URL, error) {
	host := req.URL.Hostname()
	if !p.Proxied(host) {
		return nil, nil
	}
	if err := p.checkLiteral(host); err != nil {
		return nil, err
	}
	p.Stats.proxied()
	return p.Proxy, nil
}

// onConnect is http.Transport.OnProxyConnectResponse: a non-200 answer to
// CONNECT becomes a ProxyError the prober can classify.
func (p Policy) onConnect(_ context.Context, _ *url.URL, req *http.Request, resp *http.Response) error {
	return p.classifyConnect(req.Host, resp)
}

func (p Policy) classifyConnect(target string, resp *http.Response) error {
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	pe := &ProxyError{Target: target, Status: resp.StatusCode}
	switch resp.StatusCode {
	case http.StatusProxyAuthRequired:
		pe.Kind = ProxyAuth
	case http.StatusBadGateway, http.StatusGatewayTimeout:
		pe.Kind = ProxyUpstream
		return pe
	default:
		pe.Kind = ProxyRefused
		pe.Line = firstLine(resp)
	}
	p.Stats.refused()
	slog.Warn("netguard: outbound proxy refused", "target", target, "status", resp.StatusCode)
	return pe
}

// firstLine reads the first line of a CONNECT refusal's body, capped at 200
// bytes. Only a body with a declared length is read: one without could hold
// the read until the proxy closes.
func firstLine(resp *http.Response) string {
	if resp.Body == nil || resp.ContentLength <= 0 {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
	line, _, _ := strings.Cut(string(b), "\n")
	return strings.TrimSpace(line)
}

// dialProxy opens the TCP connection to the proxy. It is not checked by the
// policy: the operator named it (spec D1), and it usually lives on a private
// address. Its failure is ProxyUnreachable.
func (p Policy) dialProxy(ctx context.Context, network string) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second}
	conn, err := d.DialContext(ctx, network, p.proxyAddr())
	if err != nil {
		p.Stats.unreachable()
		return nil, &ProxyError{Kind: ProxyUnreachable, Err: err}
	}
	return conn, nil
}

// tunnel opens a CONNECT tunnel to addr through the proxy, for callers that
// need a raw connection (the TCP probe kind). http.Transport does the same
// for HTTP targets on its own.
func (p Policy) tunnel(ctx context.Context, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	// addr is written into the CONNECT request by hand, and a TCP monitor's
	// host:port is user input that SplitHostPort barely checks (a bracketed
	// "host" may hold CR/LF and a whole second request). Only a plain
	// hostname or an IP literal, and a numeric port, ever reach the proxy.
	if !cleanHost(host) || !cleanPort(port) {
		return nil, &BlockedError{Host: strings.ToValidUTF8(strings.Map(printable, host), "?"), Reason: "not a valid host:port"}
	}
	if err := p.checkLiteral(host); err != nil {
		return nil, err
	}
	addr = net.JoinHostPort(host, port)
	p.Stats.proxied()
	conn, err := p.dialProxy(ctx, "tcp")
	if err != nil {
		return nil, err
	}
	if p.Proxy.Scheme == "https" {
		conn = tls.Client(conn, &tls.Config{ServerName: p.Proxy.Hostname()})
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	// Close the connection when ctx ends, so a proxy that never answers
	// cannot outlive the probe.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })

	req := "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n"
	if u := p.Proxy.User; u != nil {
		pw, _ := u.Password()
		req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(u.Username()+":"+pw)) + "\r\n"
	}
	req += "\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		stop()
		conn.Close()
		return nil, tunnelErr(ctx, err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		stop()
		conn.Close()
		return nil, tunnelErr(ctx, err)
	}
	if err := p.classifyConnect(addr, resp); err != nil {
		stop()
		conn.Close()
		return nil, err
	}
	if !stop() {
		// ctx ended between the answer and here: the deadline is poisoned.
		conn.Close()
		return nil, ctx.Err()
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		// The proxy sent bytes after its 200 (a server banner on the
		// tunnel): keep them.
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

// tunnelErr: a CONNECT left unanswered past the probe's deadline is the
// target's (the proxy is still dialling it, spec D10), so it surfaces as the
// context's own error, which FailureStatus charges like any timeout.
func tunnelErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return context.DeadlineExceeded
	}
	return err
}

// cleanHost: an IP literal, or a hostname of letters, digits, '-', '_' and
// dots. Nothing else may be written into a request line.
func cleanHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if net.ParseIP(h) != nil {
		return true
	}
	return validHostname(strings.ToLower(strings.TrimSuffix(h, ".")))
}

func cleanPort(p string) bool {
	if p == "" || len(p) > 5 {
		return false
	}
	for _, r := range p {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// printable replaces control characters, so a refused host can be shown.
func printable(r rune) rune {
	if r < 0x20 || r == 0x7f {
		return '?'
	}
	return r
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// FixedTransport is the transport for clients whose destination is fixed by
// the operator (SMS and voice providers, the support intake, the backup
// report, the self-report forwarder). With no proxy set it is nil, which an
// http.Client reads as http.DefaultTransport: today's behaviour, unchanged.
// With one, everything not in NoProxy goes through it. No destination check:
// these destinations are configuration, not user input.
func (p Policy) FixedTransport() http.RoundTripper {
	if p.Proxy == nil {
		return nil
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = func(req *http.Request) (*url.URL, error) {
		if !p.Proxied(req.URL.Hostname()) {
			return nil, nil
		}
		return p.Proxy, nil
	}
	t.OnProxyConnectResponse = p.onConnect
	return t
}
