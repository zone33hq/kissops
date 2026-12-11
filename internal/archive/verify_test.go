// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package archive

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestVerifyObject(t *testing.T) {
	ctx := context.Background()
	s := newMemStore()
	body := []byte("bytes on disk")
	sum := sha256.Sum256(body)
	s.objects["k1"] = body

	good := obj(13, hex.EncodeToString(sum[:]), "")
	good.ObjectKey = "k1"
	if r := VerifyObject(ctx, s, good); !r.OK || r.Missing {
		t.Fatalf("good: %+v", r)
	}

	bad := good
	bad.SHA256 = "deadbeef"
	if r := VerifyObject(ctx, s, bad); r.OK || r.Actual != hex.EncodeToString(sum[:]) || r.Expected != "deadbeef" {
		t.Fatalf("bad: %+v", r)
	}

	gone := good
	gone.ObjectKey = "k-missing"
	if r := VerifyObject(ctx, s, gone); r.OK || !r.Missing {
		t.Fatalf("missing: %+v", r)
	}
}

func TestVerifyChain(t *testing.T) {
	objs := []domain.ArchiveObject{obj(10, "a", ""), obj(11, "b", "a"), obj(12, "c", "b")}
	if breaks := VerifyChain(objs); len(breaks) != 0 {
		t.Fatalf("intact chain reported breaks: %+v", breaks)
	}
	objs[2].PrevSHA256 = "zz"
	breaks := VerifyChain(objs)
	if len(breaks) != 1 || breaks[0].At.Hour != 12 || breaks[0].Expected != "b" || breaks[0].Actual != "zz" {
		t.Fatalf("break: %+v", breaks)
	}
	// Unsorted input is sorted by hour before walking.
	shuffled := []domain.ArchiveObject{obj(12, "c", "b"), obj(10, "a", ""), obj(11, "b", "a")}
	if breaks := VerifyChain(shuffled); len(breaks) != 0 {
		t.Fatalf("shuffled: %+v", breaks)
	}
}
