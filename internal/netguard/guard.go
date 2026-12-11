// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package netguard is the destination check every user-controlled outbound
// HTTP client goes through: uptime probes, webhook notifiers, the archive S3
// client. It resolves the host, refuses forbidden addresses, and dials the
// checked IP literal so a DNS answer cannot change between check and connect.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrBlocked is the sentinel every refusal wraps; errors.Is(err, ErrBlocked).
var ErrBlocked = errors.New("blocked destination")

// BlockedError names the host, the address and why.
type BlockedError struct {
	Host   string
	IP     net.IP
	Reason string
}

func (e *BlockedError) Error() string {
	return fmt.Sprintf("blocked destination %s (%s): %s", e.Host, e.IP, e.Reason)
}

func (e *BlockedError) Is(target error) bool { return target == ErrBlocked }

// Policy decides which addresses may be dialled.
//
// Always refused: link-local (cloud metadata lives at 169.254.169.254),
// multicast, unspecified, the IPv4 limited broadcast 255.255.255.255.
// Refused unless AllowPrivate: loopback, RFC 1918, carrier-grade NAT
// 100.64/10 (Tailscale), unique-local fc00::/7, 0/8, benchmarking
// 198.18/15 and reserved 240/4. The last two are never routed on the
// internet, so a public destination never lives there, but labs and some
// cloud networks use them as extra private space: they belong with the
// private ranges, not the always-refused ones.
//
// NAT64 (64:ff9b::/96, RFC 6052) is judged by the IPv4 address it embeds: a
// NAT64 gateway on the path translates 64:ff9b::a9fe:a9fe to 169.254.169.254,
// so the embedded address gets exactly the verdict it would get on its own.
// The local-use NAT64 prefix 64:ff9b:1::/48 (RFC 8215) can only be a site's
// own translator and counts as private.
//
// A self-hosted install monitoring its own LAN sets AllowPrivate; a SaaS
// instance never does.
type Policy struct {
	AllowPrivate bool
	// Resolve overrides DNS lookup. nil uses net.DefaultResolver.
	Resolve func(ctx context.Context, host string) ([]net.IP, error)
	// Proxy is the operator-named outbound proxy (KISSOPS_OUTBOUND_PROXY),
	// nil for none. See proxy.go.
	Proxy *url.URL
	// NoProxy lists the destinations that go direct while Proxy is set.
	NoProxy NoProxy
	// Stats counts proxy traffic for one consumer; nil counts nothing.
	Stats *ProxyStats
}

var (
	cgnat        = mustCIDR("100.64.0.0/10")
	zeroNet      = mustCIDR("0.0.0.0/8")
	benchmarking = mustCIDR("198.18.0.0/15")
	reservedE    = mustCIDR("240.0.0.0/4")
	nat64        = mustCIDR("64:ff9b::/96")
	nat64Local   = mustCIDR("64:ff9b:1::/48")
	broadcast    = net.IPv4bcast
)

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

// Check reports why ip may not be dialled, or nil.
func (p Policy) Check(ip net.IP) error {
	blocked := func(reason string) error { return &BlockedError{IP: ip, Reason: reason} }
	switch {
	case ip == nil:
		return blocked("unparseable address")
	case ip.IsUnspecified():
		return blocked("unspecified address")
	case ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast():
		return blocked("link-local address")
	case ip.IsMulticast(), ip.IsInterfaceLocalMulticast():
		return blocked("multicast address")
	case ip.Equal(broadcast):
		return blocked("broadcast address")
	}
	if len(ip) == net.IPv6len && ip.To4() == nil && nat64.Contains(ip) {
		if err := p.Check(net.IP(ip[12:16])); err != nil {
			be := err.(*BlockedError)
			return blocked("NAT64 address embedding a " + strings.TrimSuffix(be.Reason, " address") + " address")
		}
		return nil
	}
	if p.AllowPrivate {
		return nil
	}
	v4 := ip.To4()
	switch {
	case ip.IsLoopback():
		return blocked("loopback address")
	case ip.IsPrivate():
		return blocked("private address")
	case v4 != nil && cgnat.Contains(v4):
		return blocked("carrier-grade NAT address")
	case v4 != nil && zeroNet.Contains(v4):
		return blocked("reserved address")
	case v4 != nil && benchmarking.Contains(v4):
		return blocked("benchmarking address")
	case v4 != nil && reservedE.Contains(v4):
		return blocked("reserved address")
	case v4 == nil && nat64Local.Contains(ip):
		return blocked("local-use NAT64 address")
	}
	return nil
}

func (p Policy) resolve(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	if p.Resolve != nil {
		return p.Resolve(ctx, host)
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.IP)
	}
	return out, nil
}

// ResolveAllowed resolves host and checks every answer against the policy,
// returning the allowed addresses as strings. It is DialContext's
// resolve-and-check half without the dial, for probe kinds (TCP, DNS) that
// need checked addresses to connect to themselves rather than through an
// http.Transport.
func (p Policy) ResolveAllowed(ctx context.Context, host string) ([]string, error) {
	ips, err := p.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		if err := p.Check(ip); err != nil {
			be := err.(*BlockedError)
			be.Host = host
			return nil, be
		}
		out = append(out, ip.String())
	}
	return out, nil
}

// DialContext resolves, checks every answer, and dials the checked literal.
// One blocked answer refuses the whole host: a name that resolves to both a
// public and a private address is the rebinding trick, not a mistake.
//
// With a proxy set, the proxy's own address is dialled unchecked (the
// operator named it), and a TCP destination that is not direct is reached
// through a CONNECT tunnel instead. http.Transport never asks for the latter:
// its Proxy function routes those requests to the proxy first.
func (p Policy) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if p.Proxy != nil {
		if strings.EqualFold(addr, p.proxyAddr()) {
			return p.dialProxy(ctx, network)
		}
		if p.Proxied(host) && strings.HasPrefix(network, "tcp") {
			return p.tunnel(ctx, addr)
		}
	}
	ips, err := p.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, &net.DNSError{Err: "no addresses", Name: host, IsNotFound: true}
	}
	for _, ip := range ips {
		if err := p.Check(ip); err != nil {
			be := err.(*BlockedError)
			be.Host = host
			return nil, be
		}
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	var lastErr error
	for _, ip := range ips {
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// Transport returns an http.Transport that dials through the policy. TLS
// verification still uses the request's hostname, because the transport
// wraps the returned conn itself. HTTP_PROXY and HTTPS_PROXY are ignored: a
// proxy picked up from the environment would dial on our behalf and bypass
// the check. Only the operator-named Policy.Proxy is used, for destinations
// outside NoProxy.
func (p Policy) Transport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	t.DialContext = p.DialContext
	if p.Proxy != nil {
		t.Proxy = p.proxyFor
		t.OnProxyConnectResponse = p.onConnect
	}
	return t
}
