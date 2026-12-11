// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package support defines the support-bundle format and the rules that
// diagnose one. It is deliberately pure: it imports nothing from this
// application, so the analyzer can be hosted anywhere — inside the product,
// behind the marketing site, or in a standalone service — without that
// decision having to be made now.
//
// Collection lives in internal/support/collect, which is allowed to be impure.
package support

import (
	"archive/tar"
	"compress/gzip"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"
)

// SchemaVersion is the bundle contract. Bump it only for a change a reader
// cannot tolerate; adding a file is not one.
const SchemaVersion = 1

// ManifestName is the first entry in every bundle.
const ManifestName = "manifest.json"

// MaxDecompressed bounds what Parse will expand. A support bundle from a real
// install is well under a megabyte; this exists because Parse runs on a public
// endpoint fed by strangers.
//
// It counts the *tar stream*, not the entry bodies. Counting bodies alone is
// what the first version did, and it did not bound decompression at all: a
// 4.93 MB gzip — inside the spec's own 5 MB compressed cap — expanded to
// 1,000,000 zero-length entries, 730 MB of live heap and 1.25 GB of total
// allocation in 1.5 s, with ErrTooLarge never firing. A tar entry costs a
// 512-byte header and its body padded to a 512-byte boundary whether or not
// it has a body, and that is what gets charged here.
const MaxDecompressed int64 = 50 << 20

// MaxEntries bounds how many files Parse will accept.
//
// A real bundle has eight or nine: the manifest, checks.json, and one file
// per collector. 64 leaves room for the file set to double twice over and
// still refuses the million-entry archive above long before its bytes add up
// to MaxDecompressed — the header budget alone would allow nearly 100,000
// empty entries, each one a map insertion and a []byte allocation.
const MaxEntries = 64

// tarBlock is the tar format's fixed block size. Every entry occupies one
// block of header plus its body rounded up to the next block.
const tarBlock int64 = 512

// fingerprintSalt is published, not secret. It is a domain separator, not a
// key: it stops a fingerprint colliding with the same hostname hashed for
// some other purpose. It provides no secrecy — see Fingerprint.
const fingerprintSalt = "kissops-support-bundle-fingerprint-v1"

var (
	// ErrBadManifest means the archive is not a bundle this build understands.
	ErrBadManifest = errors.New("support: bad or unsupported manifest")
	// ErrTooLarge means the archive expands past MaxDecompressed.
	ErrTooLarge = errors.New("support: bundle exceeds the decompressed ceiling")
	// ErrReservedName means a caller supplied a file Write owns.
	ErrReservedName = errors.New("support: " + ManifestName + " is written by Write and must not be supplied by a caller")
)

// BundleFilename names a bundle file after the second it was generated.
// Second resolution, not coarser: two bundles produced a minute apart used to
// overwrite each other under a minute-resolution name.
func BundleFilename(at time.Time) string {
	return "kissops-support-" + at.UTC().Format("20060102T150405Z") + ".tar.gz"
}

// Generator is the build that produced a bundle.
type Generator struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildTime string `json:"build_time"`
}

// Manifest is the bundle header.
type Manifest struct {
	SchemaVersion int       `json:"schema_version"`
	GeneratedAt   time.Time `json:"generated_at"`
	// Fingerprint identifies the install across submissions and identifies
	// nothing else. See Fingerprint.
	Fingerprint string    `json:"fingerprint"`
	Generator   Generator `json:"generator"`
	// Source says how the bundle was collected: "server" for the running
	// HTTP server, "cli" for the one-shot support-bundle command, empty for
	// an older bundle that predates this field. Beat-derived rules (worker
	// heartbeats are process-local counters) are only meaningful when Source
	// is "server" — a one-shot CLI process runs no workers, so an absent
	// heartbeat there says nothing about the install and must not be
	// reported as one. Adding this field does not bump SchemaVersion: it is
	// backward-compatible for Parse, and an older bundle simply reads as "".
	Source string `json:"source,omitempty"`
	// Degraded says the application never started, so this bundle carries
	// only what could be collected without it: no migration state, no schema,
	// no storage statistics. The app_build rule turns it into a visible
	// failure inside checks.json, which is the whole point — a degraded
	// bundle used to report seven passing checks, because a rule with no
	// input file had nothing to complain about.
	//
	// The *reason* the application did not start is deliberately not here.
	// It is a live error message and may quote a database URL, a file path
	// or an org name; it goes to the operator's terminal and the server log
	// and travels no further. Like Source, this field is additive and does
	// not bump SchemaVersion: an older bundle reads as false, which is the
	// right answer for one that was written at all.
	Degraded bool `json:"degraded"`
}

// Fingerprint derives a stable identifier for one install from installID,
// which is the hostname.
//
// It is HMAC-SHA256 under fingerprintSalt, truncated to 128 bits. The salt is
// a constant in this file, published, not secret — so this is not one-way in
// any sense that matters. Anyone holding a candidate hostname can compute its
// fingerprint and compare, and the space of plausible hostnames is small
// enough to enumerate. Treat it as reversible by dictionary.
//
// What it does buy is that the bundle does not *carry* the hostname: a reader
// with no candidate in hand learns nothing from the value, and repeat bundles
// from one box still correlate, which is all support needs. It is not
// anonymisation, and it must not be relied on as such for a value an operator
// would consider sensitive — if a hostname is sensitive, the right answer is
// to stop deriving the install ID from it.
func Fingerprint(installID string) string {
	mac := hmac.New(sha256.New, []byte(fingerprintSalt))
	mac.Write([]byte(installID))
	return hex.EncodeToString(mac.Sum(nil))[:32]
}

// Write emits a gzipped tar with the manifest first and the remaining files in
// sorted order, so two bundles from the same state are byte-comparable.
//
// A caller-supplied manifest.json is refused rather than written. Write emits
// its own first and the sorted loop below would then emit the caller's second
// — an archive Parse accepts, because the first entry is a valid manifest,
// carrying a second manifest nobody reads. The way that gets in is not
// malice: cmd/kissops's withChecks mutates the same map Write receives, so a
// collector named manifest.json would land here silently.
func Write(w io.Writer, m Manifest, files map[string][]byte) error {
	if _, ok := files[ManifestName]; ok {
		return ErrReservedName
	}
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)

	body, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("support: marshal manifest: %w", err)
	}
	if err := writeEntry(tw, ManifestName, body, m.GeneratedAt); err != nil {
		return err
	}

	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := writeEntry(tw, name, files[name], m.GeneratedAt); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return fmt.Errorf("support: close tar: %w", err)
	}
	return gz.Close()
}

func writeEntry(tw *tar.Writer, name string, body []byte, at time.Time) error {
	h := &tar.Header{
		Name:     name,
		Mode:     0o600,
		Size:     int64(len(body)),
		ModTime:  at,
		Typeflag: tar.TypeReg,
	}
	if err := tw.WriteHeader(h); err != nil {
		return fmt.Errorf("support: write header %s: %w", name, err)
	}
	_, err := tw.Write(body)
	if err != nil {
		return fmt.Errorf("support: write %s: %w", name, err)
	}
	return nil
}

// Parsed is a bundle read back.
type Parsed struct {
	Manifest Manifest
	Files    map[string][]byte
}

// Parse reads a bundle, enforcing the manifest-first rule and the
// decompression ceiling. Every error it returns is safe to show a stranger:
// none of them quote bundle content.
func Parse(r io.Reader) (*Parsed, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("%w: not gzip", ErrBadManifest)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	out := &Parsed{Files: map[string][]byte{}}
	var total int64
	entries := 0
	first := true

	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: unreadable tar", ErrBadManifest)
		}
		if h.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("%w: non-regular entry", ErrBadManifest)
		}
		if first && h.Name != ManifestName {
			return nil, fmt.Errorf("%w: %s is not the first entry", ErrBadManifest, ManifestName)
		}
		// Charge the entry before reading it: one header block plus its body
		// padded to the next block boundary, exactly what the archive costs
		// to walk. An entry with no body still costs a header, which is the
		// whole of the many-tiny-files attack.
		entries++
		if entries > MaxEntries {
			return nil, ErrTooLarge
		}
		// h.Size comes from the archive and is not to be trusted arithmetic
		// with: rounding a near-MaxInt64 value up to a block boundary
		// overflows into a negative total and the ceiling stops holding.
		if h.Size < 0 || h.Size > MaxDecompressed {
			return nil, ErrTooLarge
		}
		total += tarBlock + roundUpToBlock(h.Size)
		if total > MaxDecompressed {
			return nil, ErrTooLarge
		}
		// tar.Reader already stops at the declared size; LimitReader is the
		// belt to that braces, and keeps the read bounded by the budget the
		// header was just charged against.
		body, err := io.ReadAll(io.LimitReader(tr, h.Size))
		if err != nil {
			return nil, fmt.Errorf("%w: truncated entry", ErrBadManifest)
		}
		if first {
			if err := json.Unmarshal(body, &out.Manifest); err != nil {
				return nil, fmt.Errorf("%w: manifest is not JSON", ErrBadManifest)
			}
			if out.Manifest.SchemaVersion != SchemaVersion {
				return nil, fmt.Errorf("%w: schema version %d, this build reads %d",
					ErrBadManifest, out.Manifest.SchemaVersion, SchemaVersion)
			}
			first = false
			continue
		}
		out.Files[h.Name] = body
	}
	if first {
		return nil, fmt.Errorf("%w: empty archive", ErrBadManifest)
	}
	return out, nil
}

// roundUpToBlock rounds n up to the next tar block boundary, which is what an
// entry body actually occupies in the stream. Callers must have bounded n
// first; this does not defend against overflow on its own.
func roundUpToBlock(n int64) int64 {
	if n <= 0 {
		return 0
	}
	return (n + tarBlock - 1) / tarBlock * tarBlock
}

// entryNames lists tar entries in order. Test helper, kept here so the format
// and its inspector cannot drift apart.
func entryNames(r io.Reader) ([]string, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return names, nil
		}
		if err != nil {
			return nil, err
		}
		names = append(names, h.Name)
	}
}
