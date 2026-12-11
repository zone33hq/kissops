// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package collect produces the three KissOPS agent payloads from the local
// system: metrics (high freq), hardware (RAID), and inventory (distro +
// updates).
package collect

import (
	"bufio"
	"io"
	"strconv"
	"strings"
)

// Distro is the parsed slice of /etc/os-release relevant to KissOPS.
type Distro struct {
	ID         string // "debian" | "ubuntu" | "rhel" | "rocky" | "almalinux" | "fedora" | "amzn" | "centos"
	VersionID  string // "12", "22.04", "9.3", "2023"
	IDLike     string // raw "ID_LIKE" value if present
	PrettyName string
}

// ParseOSRelease parses the key=value content of /etc/os-release. Quoted
// values are unquoted; lines starting with '#' are ignored.
func ParseOSRelease(r io.Reader) Distro {
	var d Distro
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		k := line[:eq]
		v := strings.TrimSpace(line[eq+1:])
		if u, err := strconv.Unquote(v); err == nil {
			v = u
		}
		switch k {
		case "ID":
			d.ID = strings.ToLower(v)
		case "VERSION_ID":
			d.VersionID = v
		case "ID_LIKE":
			d.IDLike = strings.ToLower(v)
		case "PRETTY_NAME":
			d.PrettyName = v
		}
	}
	return d
}

// Family returns "debian" or "rhel" or "" given a parsed Distro. Maps each
// supported distro into its update-tool family. Falls back to ID_LIKE when
// the immediate ID isn't recognized.
func (d Distro) Family() string {
	switch d.ID {
	case "debian", "ubuntu":
		return "debian"
	case "rhel", "centos", "rocky", "almalinux", "fedora", "amzn":
		return "rhel"
	}
	// Fallback via ID_LIKE — covers derivative distros that set
	// ID_LIKE="debian" or "rhel fedora".
	for _, like := range strings.Fields(d.IDLike) {
		switch like {
		case "debian", "ubuntu":
			return "debian"
		case "rhel", "fedora", "centos":
			return "rhel"
		}
	}
	return ""
}
