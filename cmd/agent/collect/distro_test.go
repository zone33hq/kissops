// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package collect

import (
	"strings"
	"testing"
)

func TestParseOSRelease(t *testing.T) {
	cases := []struct {
		name        string
		body        string
		wantID      string
		wantVersion string
		wantFamily  string
	}{
		{
			name: "debian 12",
			body: `PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
VERSION="12 (bookworm)"
VERSION_CODENAME=bookworm
ID=debian
`,
			wantID: "debian", wantVersion: "12", wantFamily: "debian",
		},
		{
			name: "ubuntu 22.04",
			body: `PRETTY_NAME="Ubuntu 22.04.4 LTS"
NAME="Ubuntu"
VERSION_ID="22.04"
ID=ubuntu
ID_LIKE=debian
`,
			wantID: "ubuntu", wantVersion: "22.04", wantFamily: "debian",
		},
		{
			name: "rocky 9",
			body: `NAME="Rocky Linux"
VERSION="9.3 (Blue Onyx)"
ID="rocky"
ID_LIKE="rhel centos fedora"
VERSION_ID="9.3"
PRETTY_NAME="Rocky Linux 9.3 (Blue Onyx)"
`,
			wantID: "rocky", wantVersion: "9.3", wantFamily: "rhel",
		},
		{
			name: "amazon linux 2023",
			body: `NAME="Amazon Linux"
VERSION="2023"
ID="amzn"
ID_LIKE="fedora"
VERSION_ID="2023"
`,
			wantID: "amzn", wantVersion: "2023", wantFamily: "rhel",
		},
		{
			name: "unknown distro with derivative ID_LIKE",
			body: `ID=raspbian
VERSION_ID="11"
ID_LIKE=debian
`,
			wantID: "raspbian", wantVersion: "11", wantFamily: "debian",
		},
		{
			name: "completely unknown",
			body: `ID=somethingelse
VERSION_ID="1"
`,
			wantID: "somethingelse", wantVersion: "1", wantFamily: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := ParseOSRelease(strings.NewReader(tc.body))
			if d.ID != tc.wantID {
				t.Errorf("ID = %q, want %q", d.ID, tc.wantID)
			}
			if d.VersionID != tc.wantVersion {
				t.Errorf("VersionID = %q, want %q", d.VersionID, tc.wantVersion)
			}
			if f := d.Family(); f != tc.wantFamily {
				t.Errorf("Family = %q, want %q", f, tc.wantFamily)
			}
		})
	}
}
