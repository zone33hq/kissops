// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package audit holds source-level invariants that no single package owns.
// They run in the normal test suite and again, verbosely, under `make audit`.
package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// egressSite says, for one place in the code that can open an outbound
// connection, who decides where it goes and what stands between that decision
// and the network. An air-gapped operator reads this list to know every
// destination the binaries can reach; a reviewer reads it for SSRF.
type egressSite struct {
	// dest: who controls the destination.
	//   "user"     — an org member, through the UI or API (the SSRF surface)
	//   "operator" — whoever runs the binary: server env, agent config, CLI --host
	//   "fixed"    — a hard-coded third-party API host
	//   "local"    — a local socket on the same machine
	//   "test"     — a helper only tests call
	dest string
	// guard: "netguard" when the connection goes through netguard.Policy at
	// the production wiring site, "none" otherwise. Required to be netguard
	// for dest "user".
	guard string
	// note: where the destination comes from, or where the guard is wired.
	note string
}

// egressSites is the inventory. Keys are "path:Func:kind", path relative to
// the repo root, Func the enclosing function (Type.Method for methods, "-" at
// package level). TestAuditEgressInventory fails on a site missing here and
// on an entry that no longer matches code.
var egressSites = map[string]egressSite{
	// User-controlled: every one reaches the network through netguard.
	"internal/alerting/notifiers/webhook.go:NewWebhook:net/http.Client{}":        {"user", "netguard", "webhook channel URL (Slack etc. are webhook presets); strict netguard transport by default, WithTransport(OutboundPolicy) in app/wire.go"},
	"internal/archive/s3.go:NewBucket:net/http.Client{}":                         {"user", "netguard", "archive bucket endpoint from /settings/archive or env; always built via NewBucketWithTransport(OutboundPolicy)"},
	"internal/probes/uptime.go:NewUptime:net/http.Client{}":                      {"user", "netguard", "monitor URL; strict netguard policy by default, WithPolicy(OutboundPolicy) in app/workers.go replaces it"},
	"internal/probes/kind_http.go:httpKind.Probe:net/http.DefaultClient":         {"user", "netguard", "fallback when env.HTTP is nil; NewUptime and WithPolicy always set it"},
	"internal/probes/kind_dns.go:dnsResolver:net.Resolver{}":                     {"user", "netguard", "monitor's custom resolver address, dialled through env.Dial"},
	"internal/netguard/guard.go:Policy.DialContext:net.Dialer{}":                 {"user", "netguard", "the guard itself: dials the IP it has just checked"},
	"internal/netguard/guard.go:Policy.Transport:net/http.DefaultTransport":      {"user", "netguard", "the guard itself: cloned, dial replaced"},
	"internal/netguard/guard.go:Policy.resolve:net.DefaultResolver":              {"user", "netguard", "the guard itself: resolves before checking"},
	"internal/netguard/proxy.go:Policy.dialProxy:net.Dialer{}":                   {"operator", "none", "KISSOPS_OUTBOUND_PROXY: the operator-named proxy, deliberately unchecked (outbound-proxy spec D1)"},
	"internal/netguard/proxy.go:Policy.FixedTransport:net/http.DefaultTransport": {"operator", "none", "fixed-destination clients' transport when KISSOPS_OUTBOUND_PROXY is set; destinations are configuration"},

	// Operator-controlled.
	"internal/probes/kind_dns.go:dnsResolver:net.DefaultResolver":                       {"operator", "none", "system resolver, when the monitor names no resolver"},
	"internal/notify/smtp.go:SMTP.send:net.DialTimeout":                                 {"operator", "none", "SMTP_HOST"},
	"internal/app/server.go:NewHTTPServer:net/http.Client{}":                            {"operator", "none", "SUPPORT_URL, support bundle upload"},
	"internal/web/handlers/support_bundle.go:NewSupportBundleHandler:net/http.Client{}": {"operator", "none", "SUPPORT_URL, default client when none is injected"},
	"cmd/agent/shipper/client.go:New:net/http.Client{}":                                 {"operator", "none", "agent's configured server URL"},
	"internal/apiclient/client.go:New:net/http.Client{}":                                {"operator", "none", "kissops-cli --host"},
	"internal/selfreport/forwarder.go:New:net/http.Client{}":                            {"operator", "none", "KISSOPS_SELF_DSN; forwards this server's own Error logs/panics to a KissOPS project"},
	"internal/app/backup.go:BackupOnce:net/http.Client{}":                               {"operator", "none", "KISSOPS_SELF_DSN; reports each database backup as source kissops-db"},

	// Fixed third-party APIs.
	"internal/alerting/notifiers/sms_ovh.go:NewSMSOVH:net/http.Client{}":           {"fixed", "none", "OVH SMS API; region or URL overridable by OVH_ENDPOINT"},
	"internal/alerting/notifiers/voice_46elks.go:NewVoice46elks:net/http.Client{}": {"fixed", "none", "api.46elks.com"},

	// Local.
	"cmd/agent/collect/docker.go:ensureDockerClient:net.Dialer{}":         {"local", "none", "Docker unix socket"},
	"cmd/agent/collect/docker.go:ensureDockerClient:net/http.Client{}":    {"local", "none", "Docker unix socket"},
	"cmd/agent/collect/docker.go:ensureDockerClient:net/http.Transport{}": {"local", "none", "Docker unix socket"},

	// Test helpers compiled into the package.
	"internal/probes/kind.go:TestEnv:net.Dialer{}":           {"test", "none", "TestEnv, called only from _test.go"},
	"internal/probes/kind.go:TestEnv:net.DefaultResolver":    {"test", "none", "TestEnv, called only from _test.go"},
	"internal/probes/kind.go:TestEnv:net/http.DefaultClient": {"test", "none", "TestEnv, called only from _test.go"},
}

// egressKinds maps an import path to the identifiers that open (or configure)
// an outbound connection. true marks a type, which counts only where a value
// is built (T{} or &T{}) — a *http.Client struct field is not egress. false
// marks a function or package variable, which counts wherever it is used.
var egressKinds = map[string]map[string]bool{
	"net/http":   {"Client": true, "Transport": true, "DefaultClient": false, "DefaultTransport": false, "Get": false, "Head": false, "Post": false, "PostForm": false},
	"net":        {"Dialer": true, "Resolver": true, "Dial": false, "DialTimeout": false, "DialTCP": false, "DialUDP": false, "DefaultResolver": false, "LookupHost": false, "LookupIP": false},
	"crypto/tls": {"Dialer": true, "Dial": false, "DialWithDialer": false},
	"net/smtp":   {"Dial": false, "SendMail": false},
}

// scanRoots are the directories holding shipped Go code. examples/ holds demo
// apps that are not part of the product.
var scanRoots = []string{"cmd", "internal"}

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// scanEgress returns every egress site key in shipped, non-test Go code.
func scanEgress(t *testing.T, root string) []string {
	t.Helper()
	found := map[string]bool{}
	fset := token.NewFileSet()
	for _, dir := range scanRoots {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			for _, k := range fileEgress(f) {
				found[filepath.ToSlash(rel)+":"+k] = true
			}
			return nil
		})
		if err != nil {
			t.Fatalf("scan %s: %v", dir, err)
		}
	}
	out := make([]string, 0, len(found))
	for k := range found {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// fileEgress returns "Func:pkg.Name" for each egress identifier in f.
func fileEgress(f *ast.File) []string {
	// Local import name → import path, for the packages we care about.
	local := map[string]string{}
	for _, imp := range f.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		if egressKinds[p] == nil {
			continue
		}
		name := p[strings.LastIndex(p, "/")+1:]
		if imp.Name != nil {
			name = imp.Name.Name
		}
		local[name] = p
	}
	if len(local) == 0 {
		return nil
	}
	// egressIdent reports "pkg.Name" when e names one of egressKinds.
	egressIdent := func(e ast.Expr) (name string, isType bool) {
		sel, ok := e.(*ast.SelectorExpr)
		if !ok {
			return "", false
		}
		x, ok := sel.X.(*ast.Ident)
		if !ok {
			return "", false
		}
		p, ok := local[x.Name]
		if !ok {
			return "", false
		}
		isType, ok = egressKinds[p][sel.Sel.Name]
		if !ok {
			return "", false
		}
		return p + "." + sel.Sel.Name, isType
	}
	var out []string
	visit := func(fn string, n ast.Node) {
		ast.Inspect(n, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CompositeLit:
				if name, isType := egressIdent(n.Type); isType {
					out = append(out, fn+":"+name+"{}")
				}
			case *ast.SelectorExpr:
				if name, isType := egressIdent(n); name != "" && !isType {
					out = append(out, fn+":"+name)
				}
			}
			return true
		})
	}
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			visit(funcName(d), d)
		default:
			visit("-", d)
		}
	}
	return out
}

func funcName(d *ast.FuncDecl) string {
	if d.Recv == nil || len(d.Recv.List) == 0 {
		return d.Name.Name
	}
	t := d.Recv.List[0].Type
	if s, ok := t.(*ast.StarExpr); ok {
		t = s.X
	}
	if ix, ok := t.(*ast.IndexExpr); ok {
		t = ix.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name + "." + d.Name.Name
	}
	return d.Name.Name
}

// TestAuditEgressInventory keeps egressSites equal to the code. A new
// outbound client, dialer or resolver fails the build until someone writes
// down who controls where it connects.
func TestAuditEgressInventory(t *testing.T) {
	sites := scanEgress(t, repoRoot(t))
	if len(sites) < 10 {
		t.Fatalf("only %d egress sites found — the scanner has drifted from the code", len(sites))
	}

	seen := map[string]bool{}
	var missing []string
	for _, k := range sites {
		seen[k] = true
		if _, ok := egressSites[k]; !ok {
			missing = append(missing, k)
		}
	}
	var stale []string
	for k, s := range egressSites {
		if !seen[k] {
			stale = append(stale, k)
		}
		if s.dest == "" || s.guard == "" {
			t.Errorf("%s: dest and guard are both required", k)
		}
		if s.dest == "user" && s.guard != "netguard" {
			t.Errorf("%s: a user-controlled destination must be guarded by netguard, got %q", k, s.guard)
		}
	}
	sort.Strings(stale)
	if len(missing) > 0 {
		t.Errorf("egress sites not in egressSites (internal/audit/egress_test.go):\n  %s\n\n"+
			"For each, record who controls the destination and what guards it.",
			strings.Join(missing, "\n  "))
	}
	if len(stale) > 0 {
		t.Errorf("egressSites entries that match no code any more:\n  %s", strings.Join(stale, "\n  "))
	}

	if testing.Verbose() {
		t.Log("egress inventory:")
		for _, k := range sites {
			if s, ok := egressSites[k]; ok {
				t.Logf("  %-8s %-8s %s — %s", s.dest, s.guard, k, s.note)
			}
		}
	}
}
