// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package archive

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"testing"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// TestBucket_Scaleway runs against a real bucket when KISSOPS_TEST_S3_* is
// set and is skipped otherwise. Local run:
//
//	KISSOPS_TEST_S3_ENDPOINT=https://s3.fr-par.scw.cloud \
//	KISSOPS_TEST_S3_REGION=fr-par KISSOPS_TEST_S3_BUCKET=kissops-test \
//	KISSOPS_TEST_S3_ACCESS_KEY=... KISSOPS_TEST_S3_SECRET_KEY=... \
//	go test ./internal/archive/ -run TestBucket_Scaleway -v
//
// It writes under _test/<random>/ and never deletes, so use a bucket with a
// lifecycle rule on _test/ or clean it by hand.
func TestBucket_Scaleway(t *testing.T) {
	endpoint := os.Getenv("KISSOPS_TEST_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("KISSOPS_TEST_S3_ENDPOINT unset")
	}
	b, err := NewBucket(domain.ArchiveDest{
		Endpoint:  endpoint,
		Region:    os.Getenv("KISSOPS_TEST_S3_REGION"),
		Bucket:    os.Getenv("KISSOPS_TEST_S3_BUCKET"),
		AccessKey: os.Getenv("KISSOPS_TEST_S3_ACCESS_KEY"),
		SecretKey: os.Getenv("KISSOPS_TEST_S3_SECRET_KEY"),
		PathStyle: os.Getenv("KISSOPS_TEST_S3_PATH_STYLE") == "true",
		// A bucket whose default encryption is a KMS key answers Forbidden to a
		// PUT without an SSE header unless the key may use that KMS key; AES256
		// sidesteps it. Set KISSOPS_TEST_S3_SSE=AES256 for such buckets.
		SSE: os.Getenv("KISSOPS_TEST_S3_SSE"),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		t.Fatal(err)
	}
	prefix := "_test/" + hex.EncodeToString(rnd[:]) + "/"
	body := []byte("kissops integration " + time.Now().UTC().Format(time.RFC3339Nano))
	sum := sha256.Sum256(body)
	key := prefix + "org_id=t/project_id=t/category=audit/dt=2026-01-01/hh=00/logs.jsonl.gz"

	if err := b.Put(ctx, key, bytes.NewReader(body), int64(len(body)), hex.EncodeToString(sum[:]), "application/gzip"); err != nil {
		t.Fatalf("put: %v", err)
	}
	rc, n, err := b.Get(ctx, key)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	got, _ := io.ReadAll(rc)
	rc.Close()
	if n != int64(len(body)) || !bytes.Equal(got, body) {
		t.Fatalf("get mismatch: n=%d", n)
	}
	keys, err := b.List(ctx, prefix)
	if err != nil || len(keys) != 1 || keys[0] != key {
		t.Fatalf("list: %v %v", keys, err)
	}
	part, err := b.GetRange(ctx, key, 0, 7)
	if err != nil || string(part) != "kissops" {
		t.Fatalf("range: %q %v", part, err)
	}

	// Protection checks: report, do not assert, because the test bucket's
	// policy is whatever the operator gave it. The settings page asserts.
	// TryDelete runs against a disposable probe object, never the test data
	// above, so a bucket that (mis)allows deletes doesn't destroy it.
	probe := ProbeKey(prefix)
	probeBody := []byte("kissops probe")
	probeSum := sha256.Sum256(probeBody)
	if err := b.Put(ctx, probe, bytes.NewReader(probeBody), int64(len(probeBody)), hex.EncodeToString(probeSum[:]), "application/octet-stream"); err != nil {
		t.Fatalf("put probe: %v", err)
	}
	deleted, status, err := b.TryDelete(ctx, probe)
	t.Logf("TryDelete: deleted=%v status=%d err=%v", deleted, status, err)
	lock, err := b.ObjectLock(ctx)
	t.Logf("ObjectLock: %+v err=%v", lock, err)
	ver, err := b.Versioning(ctx)
	t.Logf("Versioning: %v err=%v", ver, err)
	cov, err := b.LifecycleCovers(ctx, prefix)
	t.Logf("LifecycleCovers(%s): %v err=%v", prefix, cov, err)
}
