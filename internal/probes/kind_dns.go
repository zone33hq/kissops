// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package probes

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

func init() { Register(dnsKind{}) }

// dnsKind is up when the record resolves to at least one answer — and, when
// expect is set, one answer contains that text. A/AAAA go through
// Env.LookupHost, which in production is the guarded ResolveAllowed: an
// answer that a rebinding attempt tried to steer somewhere private never
// reaches this kind. CNAME/MX/TXT answers are names or text, not dial
// targets, so they are not themselves IP-checked; only a caller-supplied
// resolver address is (see dnsResolver below).
type dnsKind struct{}

func (dnsKind) Name() string  { return "dns" }
func (dnsKind) Label() string { return "DNS record" }

func (dnsKind) Fields() []Field {
	return []Field{
		{Key: "record", Label: "Name to resolve", Type: "host", Required: true, Placeholder: "example.com"},
		{Key: "type", Label: "Record type", Type: "select", Options: []string{"A", "AAAA", "CNAME", "MX", "TXT"}, Default: "A"},
		{Key: "expect", Label: "Expect", Type: "text", Help: "Up when one answer contains this text."},
		{Key: "resolver", Label: "Resolver", Type: "hostport", Placeholder: "1.1.1.1:53", Help: "Leave empty for the system resolver."},
	}
}

func (k dnsKind) Validate(cfg map[string]string) error { return ValidateFields(k.Fields(), cfg) }

func (dnsKind) Target(cfg map[string]string) string {
	return recordType(cfg) + " " + cfg["record"]
}

func recordType(cfg map[string]string) string {
	if t := cfg["type"]; t != "" {
		return t
	}
	return "A"
}

// dnsResolver is the resolver CNAME/MX/TXT lookups run against. The
// "resolver" field is caller-supplied config — a monitor author could point
// it at an internal address — so when it is set, its own UDP/TCP connection
// is dialled through env.Dial (the guard) rather than trusted outright.
// Left empty, lookups use the operator-configured system resolver directly:
// that one is not caller-controlled, so there is nothing to guard.
func dnsResolver(env Env, cfg map[string]string) *net.Resolver {
	addr := cfg["resolver"]
	if addr == "" {
		return net.DefaultResolver
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return env.Dial(ctx, network, addr)
		},
	}
}

func (dnsKind) Probe(ctx context.Context, env Env, cfg map[string]string) Result {
	timeout := env.Timeout
	if timeout <= 0 {
		// Same guard as tcpKind.Probe / httpKind.Probe: a zero or negative
		// duration would expire context.WithTimeout immediately.
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	typ := recordType(cfg)
	record := cfg["record"]

	// An HTTP proxy carries no DNS (spec D9). The system resolver is the
	// operator's and is used as today; a resolver the monitor names must be
	// reachable directly, or nothing is measured.
	if r := cfg["resolver"]; r != "" {
		if host, _, err := net.SplitHostPort(r); err == nil && env.proxied(host) {
			return Result{Status: StatusUnknown, Detail: "DNS monitors cannot go through the outbound proxy; add the resolver to KISSOPS_OUTBOUND_NO_PROXY or clear the resolver field"}
		}
	}

	start := time.Now()
	answers, err := lookup(ctx, env, cfg, typ, record)
	ms := time.Since(start).Milliseconds()

	if err != nil {
		// shortErr is defined in kind_tcp.go; both kinds share it since
		// they live in the same package.
		return Result{Status: FailureStatus(err), DurationMS: ms, Detail: shortErr(err)}
	}
	if len(answers) == 0 {
		return Result{Status: "fail", DurationMS: ms, Detail: "no answers"}
	}

	if expect := cfg["expect"]; expect != "" {
		matched := false
		for _, a := range answers {
			if strings.Contains(a, expect) {
				matched = true
				break
			}
		}
		if !matched {
			return Result{Status: "fail", DurationMS: ms, Detail: fmt.Sprintf("expected %s, got %s", expect, joinAnswers(answers))}
		}
	}

	return Result{Status: "ok", DurationMS: ms, Detail: joinAnswers(answers)}
}

// lookupCNAME is a seam over (*net.Resolver).LookupCNAME so a test can
// inject a canonical-name answer without a real resolver.
var lookupCNAME = func(ctx context.Context, r *net.Resolver, host string) (string, error) {
	return r.LookupCNAME(ctx, host)
}

func lookup(ctx context.Context, env Env, cfg map[string]string, typ, record string) ([]string, error) {
	switch typ {
	case "AAAA":
		return lookupHostFiltered(ctx, env, record, false)
	case "CNAME":
		cname, err := lookupCNAME(ctx, dnsResolver(env, cfg), record)
		if err != nil {
			return nil, err
		}
		// A host with no CNAME record is not an error: LookupCNAME returns
		// the queried name's own canonical form instead of failing. Trim
		// the trailing "." both sides carry and compare case-insensitively
		// (DNS names are case-insensitive); an unchanged name means there
		// is no alias to report, so this is "no answers", not an ok result
		// whose detail is just the name that was already asked for.
		if cname == "" || strings.EqualFold(strings.TrimSuffix(cname, "."), strings.TrimSuffix(record, ".")) {
			return nil, nil
		}
		return []string{cname}, nil
	case "MX":
		mxs, err := dnsResolver(env, cfg).LookupMX(ctx, record)
		if err != nil {
			return nil, err
		}
		out := make([]string, 0, len(mxs))
		for _, mx := range mxs {
			out = append(out, mx.Host)
		}
		return out, nil
	case "TXT":
		return dnsResolver(env, cfg).LookupTXT(ctx, record)
	default: // "A"
		return lookupHostFiltered(ctx, env, record, true)
	}
}

// lookupHostFiltered resolves through Env.LookupHost and keeps only the
// answers of the requested family: env.LookupHost, unlike a type-specific
// resolver call, returns whatever family the system or the guard already
// settled on, so A and AAAA have to split the result themselves.
func lookupHostFiltered(ctx context.Context, env Env, record string, wantV4 bool) ([]string, error) {
	addrs, err := env.LookupHost(ctx, record)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		ip := net.ParseIP(a)
		if ip == nil {
			continue
		}
		if (ip.To4() != nil) == wantV4 {
			out = append(out, a)
		}
	}
	return out, nil
}

// joinAnswers is the Detail text for a set of answers: comma-separated,
// capped so a large TXT or MX record set stays one line in an alert.
func joinAnswers(answers []string) string {
	if len(answers) > 5 {
		return strings.Join(answers[:5], ", ") + ", …"
	}
	return strings.Join(answers, ", ")
}
