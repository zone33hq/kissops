// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package support

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func testManifest() Manifest {
	return Manifest{
		SchemaVersion: SchemaVersion,
		GeneratedAt:   time.Date(2026, 9, 12, 14, 30, 0, 0, time.UTC),
		Fingerprint:   Fingerprint("install-abc"),
		Generator:     Generator{Version: "1.4.0", Commit: "a1b2c3d", BuildTime: "2026-09-12T10:00:00Z"},
		// "server": most rule tests model a bundle collected from the running
		// server, where beat-derived rules (worker_silent) are meaningful.
		// Tests that specifically need a CLI-sourced bundle build their own
		// Manifest rather than using this default.
		Source: "server",
	}
}

func TestBundleFilenameIsTimestamped(t *testing.T) {
	name := BundleFilename(time.Date(2026, 9, 12, 14, 30, 0, 0, time.UTC))
	if !strings.HasPrefix(name, "kissops-support-") || !strings.HasSuffix(name, ".tar.gz") {
		t.Fatalf("filename = %q", name)
	}
}

func TestWriteParseRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	files := map[string][]byte{
		"version.json": []byte(`{"version":"1.4.0"}`),
		"runtime.json": []byte(`{"goroutines":42}`),
	}
	if err := Write(&buf, testManifest(), files); err != nil {
		t.Fatalf("Write: %v", err)
	}

	got, err := Parse(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if got.Manifest.Generator.Commit != "a1b2c3d" {
		t.Fatalf("manifest did not survive the round trip: %+v", got.Manifest)
	}
	if string(got.Files["runtime.json"]) != `{"goroutines":42}` {
		t.Fatalf("file did not survive the round trip: %q", got.Files["runtime.json"])
	}
}

func TestManifestIsTheFirstEntry(t *testing.T) {
	// The intake rejects a bad bundle after 64KB instead of 5MB, which only
	// works if the manifest leads.
	var buf bytes.Buffer
	if err := Write(&buf, testManifest(), map[string][]byte{"aaa.json": []byte("{}")}); err != nil {
		t.Fatalf("Write: %v", err)
	}
	names, err := entryNames(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("entryNames: %v", err)
	}
	if len(names) == 0 || names[0] != ManifestName {
		t.Fatalf("first entry = %v, want %s first", names, ManifestName)
	}
}

// TestWriteRefusesACallerSuppliedManifest closes a gap that is now live.
// cmd/kissops's withChecks mutates the same map Write receives, so a collector
// named manifest.json would reach Write, get emitted second after Write's own
// manifest, and produce an archive Parse accepts — first entry a valid
// manifest — carrying a second one nobody reads.
func TestWriteRefusesACallerSuppliedManifest(t *testing.T) {
	var buf bytes.Buffer
	err := Write(&buf, testManifest(), map[string][]byte{
		ManifestName:   []byte(`{"schema_version":1}`),
		"runtime.json": []byte("{}"),
	})
	if !errors.Is(err, ErrReservedName) {
		t.Fatalf("Write error = %v, want ErrReservedName", err)
	}
	if names, _ := entryNames(bytes.NewReader(buf.Bytes())); len(names) > 1 {
		t.Fatalf("entries = %v, want the write refused before a second manifest could be emitted", names)
	}
}

func TestFingerprintIsStableAndNotTheInput(t *testing.T) {
	a, b := Fingerprint("install-abc"), Fingerprint("install-abc")
	if a != b {
		t.Fatal("fingerprint must be stable for one install")
	}
	if Fingerprint("install-xyz") == a {
		t.Fatal("different installs must not collide")
	}
	if strings.Contains(a, "install-abc") {
		t.Fatal("fingerprint must not contain its input")
	}
}

func TestParseRejectsAnUnknownSchemaVersion(t *testing.T) {
	m := testManifest()
	m.SchemaVersion = 99
	var buf bytes.Buffer
	if err := Write(&buf, m, nil); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if _, err := Parse(bytes.NewReader(buf.Bytes())); !errors.Is(err, ErrBadManifest) {
		t.Fatalf("Parse error = %v, want ErrBadManifest", err)
	}
}

func TestParseRefusesAGzipBomb(t *testing.T) {
	var buf bytes.Buffer
	big := map[string][]byte{"big.txt": bytes.Repeat([]byte("A"), int(MaxDecompressed)+1)}
	if err := Write(&buf, testManifest(), big); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if _, err := Parse(bytes.NewReader(buf.Bytes())); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("Parse error = %v, want ErrTooLarge", err)
	}
}

// TestParseRefusesAManyTinyEntryArchive is the regression test for a ceiling
// that did not bound decompression.
//
// Parse used to count entry *bodies* only. Tar headers and the entry count
// went uncharged, so an archive of a million zero-length entries cost
// nothing against MaxDecompressed: a 4.93 MB gzip — under the spec's own
// 5 MB compressed cap, so the intake would accept it — parsed into 1,000,000
// files, 730 MB of live heap and 1.25 GB of total allocation in 1.5 s, and
// ErrTooLarge never fired. Each entry is a map insertion and a []byte
// allocation whether or not it has a body.
//
// Ten thousand entries here rather than a million: the defect is that the
// cost is unbounded, and a test does not have to reproduce the whole of it.
func TestParseRefusesAManyTinyEntryArchive(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)

	// A valid manifest first, so this archive is rejected for its shape and
	// not for failing the manifest-first rule.
	body, err := json.MarshalIndent(testManifest(), "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: ManifestName, Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(body))}); err != nil {
		t.Fatalf("WriteHeader manifest: %v", err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	for i := 0; i < 10000; i++ {
		if err := tw.WriteHeader(&tar.Header{
			Name:     fmt.Sprintf("f%06d.json", i),
			Typeflag: tar.TypeReg,
			Mode:     0o600,
			Size:     0,
		}); err != nil {
			t.Fatalf("WriteHeader %d: %v", i, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar Close: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip Close: %v", err)
	}

	t.Logf("archive is %d bytes compressed, %d entries", buf.Len(), 10001)
	if _, err := Parse(bytes.NewReader(buf.Bytes())); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("Parse error = %v, want ErrTooLarge — a bundle has under %d files, and every entry costs a header whether or not it has a body",
			err, MaxEntries)
	}
}

// TestParseAcceptsARealisticFileCount is the negative control for the entry
// cap: the bound must be above anything collection can actually produce, or
// it turns a real bundle into an unreadable one.
func TestParseAcceptsARealisticFileCount(t *testing.T) {
	files := map[string][]byte{}
	for i := 0; i < 20; i++ {
		files[fmt.Sprintf("collector%02d.json", i)] = []byte(`{"ok":true}`)
	}
	var buf bytes.Buffer
	if err := Write(&buf, testManifest(), files); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got, err := Parse(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("Parse: %v — a 21-entry bundle is well inside anything a collector set produces", err)
	}
	if len(got.Files) != 20 {
		t.Fatalf("got %d files, want 20", len(got.Files))
	}
}

func TestRoundUpToBlockChargesPadding(t *testing.T) {
	for _, tc := range []struct{ in, want int64 }{
		{0, 0}, {1, 512}, {511, 512}, {512, 512}, {513, 1024}, {1024, 1024},
	} {
		if got := roundUpToBlock(tc.in); got != tc.want {
			t.Errorf("roundUpToBlock(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

// TestParseRejectsANonRegularFirstEntry guards the ceiling bypass found in
// review round 1: a bare `continue` on a non-tar.TypeReg entry let its
// declared Header.Size be discarded straight off the gzip reader by the next
// tr.Next() call, entirely outside the io.LimitReader/total accounting that
// enforces MaxDecompressed. Write can never produce such an entry, so this
// tar is hand-built.
//
// The declared size (10GiB) is never backed by real bytes: the writer is
// deliberately left unclosed after the header so no content or archive
// trailer follows. If Parse tried to honor Header.Size before rejecting the
// entry, it would have to fail differently (a truncated-entry error, not this
// one) or hang; instead it must reject on the type alone, before reading
// anything past the header.
func TestParseRejectsANonRegularFirstEntry(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{
		Name:     "evil",
		Typeflag: tar.TypeDir,
		Mode:     0o755,
		Size:     10 << 30, // 10GiB, declared only — no matching content follows.
	}); err != nil {
		t.Fatalf("WriteHeader: %v", err)
	}
	// Deliberately skip tw.Close() (no content, no archive trailer) and
	// gz.Write's normal padding — only the gzip stream needs to be valid.
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip Close: %v", err)
	}

	_, err := Parse(bytes.NewReader(buf.Bytes()))
	if !errors.Is(err, ErrBadManifest) {
		t.Fatalf("Parse error = %v, want ErrBadManifest", err)
	}
	// Before the fix, the buggy `continue` also reached this state (via
	// tr.Next() hitting end-of-stream while skipping the undeclared content),
	// but for an unrelated reason ("empty archive"): it never actually
	// inspected, let alone rejected, the non-regular entry itself. Pin the
	// specific reason so a regression back to `continue` is caught even
	// though both versions happen to wrap the same sentinel.
	if !strings.Contains(err.Error(), "non-regular entry") {
		t.Fatalf("Parse error = %v, want it to name the non-regular entry", err)
	}
}

// TestParseRejectsAManifestThatIsNotFirst covers the second half of the same
// review finding: the `continue` on a non-regular entry never flipped
// `first` to false, so a bogus entry ahead of a perfectly valid manifest.json
// went undetected and the manifest was accepted as if it were the lead
// entry. No test caught this before the fix. Built by hand for the same
// reason as above: Write always emits the manifest first.
func TestParseRejectsAManifestThatIsNotFirst(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)

	// An ordinary, zero-size directory entry ahead of the manifest — nothing
	// exotic, just not tar.TypeReg.
	if err := tw.WriteHeader(&tar.Header{
		Name:     "innocuous-looking-dir/",
		Typeflag: tar.TypeDir,
		Mode:     0o755,
	}); err != nil {
		t.Fatalf("WriteHeader dir: %v", err)
	}

	body, err := json.MarshalIndent(testManifest(), "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	if err := tw.WriteHeader(&tar.Header{
		Name:     ManifestName,
		Typeflag: tar.TypeReg,
		Mode:     0o600,
		Size:     int64(len(body)),
	}); err != nil {
		t.Fatalf("WriteHeader manifest: %v", err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar Close: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip Close: %v", err)
	}

	if _, err := Parse(bytes.NewReader(buf.Bytes())); !errors.Is(err, ErrBadManifest) {
		t.Fatalf("Parse error = %v, want ErrBadManifest", err)
	}
}
