// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package archive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/netguard"
)

// fakeS3 is enough of S3 to exercise the client: path-style objects under
// one bucket, ListObjectsV2, DELETE refused, and the three bucket-config
// reads. It checks every request carries a SigV4 Authorization header and a
// payload hash that matches the body.
type fakeS3 struct {
	mu          sync.Mutex
	objects     map[string][]byte
	allowDelete bool
	lockXML     string
	versioning  string
	lifecycle   string
	lastAuth    string
	lastQuery   string
}

func newFakeS3() *fakeS3 {
	return &fakeS3{
		objects:    map[string][]byte{},
		lockXML:    `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>400</Days></DefaultRetention></Rule></ObjectLockConfiguration>`,
		versioning: `<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`,
		lifecycle:  `<LifecycleConfiguration><Rule><ID>access</ID><Filter><Prefix>acme/org_id=o1/project_id=p1/category=access/</Prefix></Filter><Status>Enabled</Status><Expiration><Days>400</Days></Expiration></Rule></LifecycleConfiguration>`,
	}
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastAuth = r.Header.Get("Authorization")
	f.lastQuery = r.URL.RawQuery
	if !strings.HasPrefix(f.lastAuth, "AWS4-HMAC-SHA256 Credential=AK/") {
		http.Error(w, `<Error><Code>AccessDenied</Code><Message>no auth</Message></Error>`, 403)
		return
	}
	body, _ := io.ReadAll(r.Body)
	sum := sha256.Sum256(body)
	if got := r.Header.Get("X-Amz-Content-Sha256"); got != hex.EncodeToString(sum[:]) {
		http.Error(w, `<Error><Code>XAmzContentSHA256Mismatch</Code><Message>hash</Message></Error>`, 400)
		return
	}
	// path-style: /bucket/key
	path := strings.TrimPrefix(r.URL.Path, "/tb")
	key := strings.TrimPrefix(path, "/")
	q := r.URL.Query()
	switch {
	case r.Method == "GET" && q.Has("object-lock"):
		_, _ = w.Write([]byte(f.lockXML))
	case r.Method == "GET" && q.Has("versioning"):
		_, _ = w.Write([]byte(f.versioning))
	case r.Method == "GET" && q.Has("lifecycle"):
		if f.lifecycle == "" {
			http.Error(w, `<Error><Code>NoSuchLifecycleConfiguration</Code><Message>none</Message></Error>`, 404)
			return
		}
		_, _ = w.Write([]byte(f.lifecycle))
	case r.Method == "GET" && q.Get("list-type") == "2":
		prefix := q.Get("prefix")
		var keys []string
		for k := range f.objects {
			if strings.HasPrefix(k, prefix) {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		var sb strings.Builder
		sb.WriteString(`<ListBucketResult><IsTruncated>false</IsTruncated>`)
		for _, k := range keys {
			fmt.Fprintf(&sb, `<Contents><Key>%s</Key><Size>%d</Size></Contents>`, k, len(f.objects[k]))
		}
		sb.WriteString(`</ListBucketResult>`)
		_, _ = w.Write([]byte(sb.String()))
	case r.Method == "PUT":
		f.objects[key] = body
		w.WriteHeader(200)
	case r.Method == "GET":
		b, ok := f.objects[key]
		if !ok {
			http.Error(w, `<Error><Code>NoSuchKey</Code><Message>missing</Message></Error>`, 404)
			return
		}
		if rg := r.Header.Get("Range"); rg != "" {
			var start, end int
			_, _ = fmt.Sscanf(rg, "bytes=%d-%d", &start, &end)
			if end >= len(b) {
				end = len(b) - 1
			}
			w.Header().Set("Content-Length", fmt.Sprint(end-start+1))
			w.WriteHeader(206)
			_, _ = w.Write(b[start : end+1])
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(b)))
		_, _ = w.Write(b)
	case r.Method == "DELETE":
		if !f.allowDelete {
			http.Error(w, `<Error><Code>AccessDenied</Code><Message>Access Denied.</Message></Error>`, 403)
			return
		}
		delete(f.objects, key)
		w.WriteHeader(204)
	default:
		http.Error(w, "unexpected", 500)
	}
}

func testBucket(t *testing.T, f *fakeS3) *Bucket {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	b, err := NewBucket(domain.ArchiveDest{
		Endpoint: srv.URL, Region: "fr-par", Bucket: "tb", PathStyle: true,
		AccessKey: "AK", SecretKey: "SK",
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBucket_PutGetList(t *testing.T) {
	f := newFakeS3()
	b := testBucket(t, f)
	ctx := context.Background()
	body := []byte("hello archive")
	sum := sha256.Sum256(body)
	key := "acme/org_id=o1/project_id=p1/category=audit/dt=2026-09-10/hh=13/logs.jsonl.gz"
	if err := b.Put(ctx, key, bytes.NewReader(body), int64(len(body)), hex.EncodeToString(sum[:]), "application/gzip"); err != nil {
		t.Fatalf("put: %v", err)
	}
	rc, n, err := b.Get(ctx, key)
	if err != nil || n != int64(len(body)) {
		t.Fatalf("get: n=%d err=%v", n, err)
	}
	got, _ := io.ReadAll(rc)
	rc.Close()
	if !bytes.Equal(got, body) {
		t.Fatalf("get body %q", got)
	}
	keys, err := b.List(ctx, "acme/org_id=o1/")
	if err != nil || len(keys) != 1 || keys[0] != key {
		t.Fatalf("list: %v %v", keys, err)
	}
	part, err := b.GetRange(ctx, key, 6, 7)
	if err != nil || string(part) != "archive" {
		t.Fatalf("range: %q %v", part, err)
	}
}

// TestBucket_ListQueryEncoding checks the raw query on the wire matches
// SigV4 canonical encoding exactly: sorted keys, %20 for space, %2F for
// slash. url.Values.Encode would render the space as "+" instead, which
// would be signed one way and sent another.
func TestBucket_ListQueryEncoding(t *testing.T) {
	f := newFakeS3()
	b := testBucket(t, f)
	if _, err := b.List(context.Background(), "a b/"); err != nil {
		t.Fatalf("list: %v", err)
	}
	want := "list-type=2&max-keys=1000&prefix=a%20b%2F"
	if f.lastQuery != want {
		t.Fatalf("raw query:\n got: %s\nwant: %s", f.lastQuery, want)
	}
}

func TestBucket_GetMissingIsS3Error(t *testing.T) {
	b := testBucket(t, newFakeS3())
	_, _, err := b.Get(context.Background(), "nope")
	var s3err *S3Error
	if !asS3Error(err, &s3err) || s3err.Status != 404 || s3err.Code != "NoSuchKey" {
		t.Fatalf("want S3Error 404 NoSuchKey, got %v", err)
	}
}

func TestBucket_ProtectionChecks(t *testing.T) {
	f := newFakeS3()
	b := testBucket(t, f)
	ctx := context.Background()
	f.objects["probe"] = []byte("x")

	deleted, status, err := b.TryDelete(ctx, "probe")
	if err != nil || deleted || status != 403 {
		t.Fatalf("TryDelete: deleted=%v status=%d err=%v", deleted, status, err)
	}
	f.allowDelete = true
	deleted, status, err = b.TryDelete(ctx, "probe")
	if err != nil || !deleted || status != 204 {
		t.Fatalf("TryDelete allowed: deleted=%v status=%d err=%v", deleted, status, err)
	}

	lock, err := b.ObjectLock(ctx)
	if err != nil || !lock.Enabled || lock.Mode != "COMPLIANCE" || lock.Days != 400 {
		t.Fatalf("ObjectLock: %+v %v", lock, err)
	}
	on, err := b.Versioning(ctx)
	if err != nil || !on {
		t.Fatalf("Versioning: %v %v", on, err)
	}
	covers, err := b.LifecycleCovers(ctx, "acme/org_id=o1/project_id=p1/category=access/")
	if err != nil || !covers {
		t.Fatalf("Lifecycle covers: %v %v", covers, err)
	}
	covers, err = b.LifecycleCovers(ctx, "acme/org_id=o1/project_id=p1/category=app/")
	if err != nil || covers {
		t.Fatalf("Lifecycle app: %v %v", covers, err)
	}
	f.lifecycle = ""
	covers, err = b.LifecycleCovers(ctx, "acme/")
	if err != nil || covers {
		t.Fatalf("Lifecycle none: %v %v", covers, err)
	}
}

func TestBucket_VirtualHostURL(t *testing.T) {
	b, err := NewBucket(domain.ArchiveDest{Endpoint: "https://s3.fr-par.scw.cloud", Region: "fr-par", Bucket: "acme-audit", AccessKey: "AK", SecretKey: "SK"})
	if err != nil {
		t.Fatal(err)
	}
	u := b.objectURL("org_id=o1/logs.jsonl.gz", nil)
	if u.Host != "acme-audit.s3.fr-par.scw.cloud" || u.EscapedPath() != "/org_id%3Do1/logs.jsonl.gz" {
		t.Fatalf("virtual-host url: %s", u.String())
	}
	b.pathStyle = true
	u = b.objectURL("org_id=o1/logs.jsonl.gz", nil)
	if u.Host != "s3.fr-par.scw.cloud" || u.EscapedPath() != "/acme-audit/org_id%3Do1/logs.jsonl.gz" {
		t.Fatalf("path-style url: %s", u.String())
	}
}

var _ domain.ObjectStore = (*Bucket)(nil)

func TestProtectionReport_AgainstFake(t *testing.T) {
	f := newFakeS3()
	b := testBucket(t, f)
	rep := RunProtectionChecks(context.Background(), b, "acme", "acme/org_id=o1/project_id=p1/category=access/")
	if !rep.DeleteRefused || !rep.ObjectLock.Enabled || rep.ObjectLock.Mode != "COMPLIANCE" || !rep.Versioning || !rep.LifecycleCoversAccess {
		t.Fatalf("report: %+v", rep)
	}
	if rep.Err != "" {
		t.Fatalf("err: %s", rep.Err)
	}
	// The probe has to land under the destination prefix: a key scoped to it
	// is refused at the bucket root, and then nothing else gets checked.
	if !strings.HasPrefix(rep.ProbeKey, "acme/") {
		t.Fatalf("probe key outside the archive prefix: %s", rep.ProbeKey)
	}
	f.allowDelete = true
	rep = RunProtectionChecks(context.Background(), b, "acme", "acme/")
	if rep.DeleteRefused {
		t.Fatal("delete succeeded, must be reported")
	}
}

func TestBucket_RefusesBlockedDestination(t *testing.T) {
	f := newFakeS3()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	b, err := NewBucketWithTransport(domain.ArchiveDest{
		Endpoint: srv.URL, Region: "fr-par", Bucket: "tb", PathStyle: true,
		AccessKey: "AK", SecretKey: "SK",
	}, netguard.Policy{AllowPrivate: false}.Transport())
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("hello archive")
	sum := sha256.Sum256(body)
	err = b.Put(context.Background(), "k", bytes.NewReader(body), int64(len(body)), hex.EncodeToString(sum[:]), "application/gzip")
	if !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("err = %v, want ErrBlocked", err)
	}
}
