// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package archive

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"sort"

	"github.com/zone33hq/kissops/internal/domain"
)

// VerifyResult is one object re-hashed against its manifest row.
type VerifyResult struct {
	Key      string
	OK       bool
	Expected string
	Actual   string
	Missing  bool
	Err      string
}

// VerifyObject downloads o and compares its SHA-256 with the manifest.
func VerifyObject(ctx context.Context, store domain.ObjectStore, o domain.ArchiveObject) VerifyResult {
	r := VerifyResult{Key: o.ObjectKey, Expected: o.SHA256}
	rc, _, err := store.Get(ctx, o.ObjectKey)
	if err != nil {
		if isNotFound(err) {
			r.Missing = true
			r.Err = "object not found"
			return r
		}
		r.Err = err.Error()
		return r
	}
	defer rc.Close()
	h := sha256.New()
	if _, err := io.Copy(h, rc); err != nil {
		r.Err = err.Error()
		return r
	}
	r.Actual = hex.EncodeToString(h.Sum(nil))
	r.OK = r.Actual == r.Expected
	return r
}

// ChainBreak is a manifest row whose prev_sha256 does not match the sha256
// of the row before it in the same chain.
type ChainBreak struct {
	At       domain.HourPartition
	Expected string
	Actual   string
}

// VerifyChain walks every chain in objs in hour order and reports breaks. It
// reads nothing from the bucket; VerifyObject does that.
func VerifyChain(objs []domain.ArchiveObject) []ChainBreak {
	byChain := map[string][]domain.ArchiveObject{}
	for _, o := range objs {
		k := chainKey(o)
		byChain[k] = append(byChain[k], o)
	}
	var breaks []ChainBreak
	for _, chain := range byChain {
		sort.Slice(chain, func(i, j int) bool { return chain[i].Start().Before(chain[j].Start()) })
		prev := ""
		for i, o := range chain {
			if i > 0 && o.PrevSHA256 != prev {
				breaks = append(breaks, ChainBreak{At: o.HourPartition, Expected: prev, Actual: o.PrevSHA256})
			}
			prev = o.SHA256
		}
	}
	sort.Slice(breaks, func(i, j int) bool { return breaks[i].At.Start().Before(breaks[j].At.Start()) })
	return breaks
}
