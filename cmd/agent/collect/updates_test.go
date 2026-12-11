// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package collect

import "testing"

func TestParseAptUpgradable(t *testing.T) {
	out := `Listing... Done
bzip2/jammy-security 1.0.8-5ubuntu0.2 amd64 [upgradable from: 1.0.8-5ubuntu0.1]
openssl/jammy-updates 3.0.2-0ubuntu1.10 amd64 [upgradable from: 3.0.2-0ubuntu1.9]
libssl3/jammy-security 3.0.2-0ubuntu1.10 amd64 [upgradable from: 3.0.2-0ubuntu1.9]
curl/jammy 7.81.0-1ubuntu1 amd64 [upgradable from: 7.81.0-1]
`
	sec, other := parseAptUpgradable(out)
	if sec != 2 {
		t.Errorf("security = %d, want 2", sec)
	}
	if other != 2 {
		t.Errorf("other = %d, want 2", other)
	}
}

func TestParseAptUpgradableEmpty(t *testing.T) {
	sec, other := parseAptUpgradable("Listing... Done\n")
	if sec != 0 || other != 0 {
		t.Errorf("empty: got sec=%d other=%d", sec, other)
	}
}

func TestParseAptUpgradableNoSlash(t *testing.T) {
	// Defensive: malformed line still counts as one "other" update so we
	// don't silently swallow it.
	out := `weirdpackage 1.0 [upgradable from: 0.9]
`
	sec, other := parseAptUpgradable(out)
	if sec != 0 || other != 1 {
		t.Errorf("malformed: got sec=%d other=%d, want 0 1", sec, other)
	}
}

func TestCountCheckUpdateLines(t *testing.T) {
	out := `
openssl.x86_64                3.0.7-24.el9_3                       baseos
curl.x86_64                   7.76.1-26.el9_3.2                    baseos
glib2.x86_64                  2.68.4-11.el9                        baseos

Obsoleting Packages
some-old-pkg.x86_64           1.0-1.el9                            baseos
    replaces: another.x86_64 0.5-1.el9
`
	if n := countCheckUpdateLines(out); n != 3 {
		t.Errorf("count = %d, want 3 (Obsoleting block should be skipped)", n)
	}
}
