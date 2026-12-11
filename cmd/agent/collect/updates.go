// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package collect

import (
	"bufio"
	"context"
	"os/exec"
	"strings"
	"time"
)

// UpdatesResult is the parsed output of an OS-level update check.
type UpdatesResult struct {
	Security int       // -1 if check failed or unsupported
	Other    int       // -1 if check failed or unsupported
	At       time.Time // when the check ran
}

// unknownResult is the sentinel returned when no check was possible.
func unknownResult() UpdatesResult {
	return UpdatesResult{Security: -1, Other: -1, At: time.Now().UTC()}
}

// Updates dispatches to the right package manager for the host
// distro family. Disabled hosts (config flag) get an unknown result; this
// is distinct from a check that ran but found zero pending.
func Updates(ctx context.Context, family string, disabled bool) UpdatesResult {
	if disabled {
		return unknownResult()
	}
	switch family {
	case "debian":
		return collectDebianUpdates(ctx)
	case "rhel":
		return collectRHELUpdates(ctx)
	}
	return unknownResult()
}

func collectDebianUpdates(ctx context.Context) UpdatesResult {
	if _, err := exec.LookPath("apt"); err != nil {
		return unknownResult()
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "apt", "list", "--upgradable").Output()
	if err != nil {
		return unknownResult()
	}
	sec, other := parseAptUpgradable(string(out))
	return UpdatesResult{Security: sec, Other: other, At: time.Now().UTC()}
}

// parseAptUpgradable counts upgradable packages from `apt list --upgradable`
// output. Lines look like:
//
//	Listing... Done
//	bzip2/jammy-security 1.0.8-5ubuntu0.2 amd64 [upgradable from: 1.0.8-5ubuntu0.1]
//	openssl/jammy-updates 3.0.2-0ubuntu1.10 amd64 [upgradable from: 3.0.2-0ubuntu1.9]
//
// Anything with "-security" in the release-suffix counts as a security update.
func parseAptUpgradable(out string) (security, other int) {
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "Listing") {
			continue
		}
		if !strings.Contains(line, "[upgradable") {
			continue
		}
		// First field is "name/suite". Suite carries "-security" for security pockets.
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		first := fields[0]
		slash := strings.IndexByte(first, '/')
		if slash < 0 {
			other++
			continue
		}
		suite := first[slash+1:]
		if strings.Contains(suite, "-security") {
			security++
		} else {
			other++
		}
	}
	return security, other
}

func collectRHELUpdates(ctx context.Context) UpdatesResult {
	bin := ""
	for _, candidate := range []string{"dnf", "yum"} {
		if _, err := exec.LookPath(candidate); err == nil {
			bin = candidate
			break
		}
	}
	if bin == "" {
		return unknownResult()
	}
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	// `<bin> check-update` exits 100 when updates are available (documented).
	// `--security` filters to security advisories.
	secOut, secErr := exec.CommandContext(cctx, bin, "check-update", "--security", "--quiet").Output()
	allOut, allErr := exec.CommandContext(cctx, bin, "check-update", "--quiet").Output()
	if !isOKExit(secErr) || !isOKExit(allErr) {
		return unknownResult()
	}
	sec := countCheckUpdateLines(string(secOut))
	all := countCheckUpdateLines(string(allOut))
	other := all - sec
	if other < 0 {
		other = 0
	}
	return UpdatesResult{Security: sec, Other: other, At: time.Now().UTC()}
}

// isOKExit accepts nil or exit code 100 (= updates available). Anything else
// is a check failure.
func isOKExit(err error) bool {
	if err == nil {
		return true
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode() == 100
	}
	return false
}

// countCheckUpdateLines counts package lines in `dnf check-update` output.
// In --quiet mode the output is one "name.arch version repo" line per
// update; blank lines and "Obsoleting Packages" sections are skipped.
func countCheckUpdateLines(out string) int {
	n := 0
	inObsoleting := false
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			inObsoleting = false
			continue
		}
		if strings.HasPrefix(line, "Obsoleting") {
			inObsoleting = true
			continue
		}
		if inObsoleting {
			continue
		}
		// Skip header-ish lines (rare in --quiet, but defensive).
		if strings.HasPrefix(line, "Last metadata") || strings.HasPrefix(line, "Loaded plugins") {
			continue
		}
		// Real update lines have at least 3 whitespace-separated columns.
		if len(strings.Fields(line)) < 2 {
			continue
		}
		n++
	}
	return n
}
