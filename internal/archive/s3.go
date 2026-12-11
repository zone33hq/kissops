// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package archive

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
)

// Bucket is an S3-compatible object store client for one bucket, signed with
// SigV4 from the standard library. It has Put, Get, GetRange and List. It has
// no Delete: the credentials it holds must not be able to delete, and the
// code must not be able to either. TryDelete exists only for the protection
// check and is expected to fail.
type Bucket struct {
	endpoint  *url.URL
	region    string
	bucket    string
	pathStyle bool
	sse       string
	creds     Credentials
	client    *http.Client
	now       func() time.Time
}

// NewBucket validates the destination and builds a client. It does no I/O.
func NewBucket(d domain.ArchiveDest) (*Bucket, error) {
	if d.Endpoint == "" || d.Bucket == "" || d.AccessKey == "" || d.SecretKey == "" {
		return nil, errors.New("archive destination needs endpoint, bucket, access key and secret key")
	}
	u, err := url.Parse(d.Endpoint)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("archive endpoint %q is not a URL with scheme and host", d.Endpoint)
	}
	region := d.Region
	if region == "" {
		region = "us-east-1"
	}
	return &Bucket{
		endpoint:  u,
		region:    region,
		bucket:    d.Bucket,
		pathStyle: d.PathStyle,
		sse:       d.SSE,
		creds:     Credentials{AccessKey: d.AccessKey, SecretKey: d.SecretKey},
		client:    &http.Client{Timeout: 5 * time.Minute},
		now:       time.Now,
	}, nil
}

// NewBucketWithTransport is NewBucket with the HTTP transport supplied, so a
// per-org endpoint entered in the UI goes through the netguard policy.
// Signing is applied per request and does not care about the transport.
func NewBucketWithTransport(d domain.ArchiveDest, rt http.RoundTripper) (*Bucket, error) {
	b, err := NewBucket(d)
	if err != nil {
		return nil, err
	}
	b.client.Transport = rt
	return b, nil
}

// S3Error is a non-2xx response with the XML error body decoded.
type S3Error struct {
	Status  int
	Code    string
	Message string
}

func (e *S3Error) Error() string {
	return fmt.Sprintf("s3: %d %s: %s", e.Status, e.Code, e.Message)
}

func asS3Error(err error, target **S3Error) bool { return errors.As(err, target) }

// objectURL builds the request URL. RawPath is set with the SigV4 encoding
// so EscapedPath, which the signer uses, returns exactly the bytes S3 will
// see and sign against. RawQuery is set the same way, with canonicalQuery
// rather than url.Values.Encode: Encode renders a space as "+" while SigV4
// canonicalizes it as "%20", and the two must produce identical bytes or a
// query value containing one would be signed one way and sent another.
func (b *Bucket) objectURL(key string, query url.Values) *url.URL {
	u := *b.endpoint
	var path string
	if b.pathStyle {
		path = "/" + b.bucket
		if key != "" {
			path += "/" + key
		}
	} else {
		u.Host = b.bucket + "." + b.endpoint.Host
		path = "/" + key
	}
	u.Path = path
	u.RawPath = uriEncode(path, false)
	if query != nil {
		u.RawQuery = canonicalQuery(query)
	}
	return &u
}

func (b *Bucket) do(ctx context.Context, method, key string, query url.Values, body io.ReadSeeker, size int64, payloadHash string, headers map[string]string) (*http.Response, error) {
	u := b.objectURL(key, query)
	var rdr io.Reader
	if body != nil {
		if _, err := body.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		rdr = body
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rdr)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.ContentLength = size
	}
	if payloadHash == "" {
		payloadHash = emptySHA256
	}
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	signV4(req, b.creds, b.region, "s3", payloadHash, b.now())
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		defer resp.Body.Close()
		return nil, decodeS3Error(resp)
	}
	return resp, nil
}

func decodeS3Error(resp *http.Response) error {
	var e struct {
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	_ = xml.Unmarshal(raw, &e)
	if e.Code == "" {
		e.Code = http.StatusText(resp.StatusCode)
		e.Message = strings.TrimSpace(string(raw))
	}
	return &S3Error{Status: resp.StatusCode, Code: e.Code, Message: e.Message}
}

// Put uploads one object. sha256Hex is the hash of the body, which the
// caller computed while writing the file; S3 verifies it server-side.
func (b *Bucket) Put(ctx context.Context, key string, body io.ReadSeeker, size int64, sha256Hex, contentType string) error {
	h := map[string]string{}
	if contentType != "" {
		h["Content-Type"] = contentType
	}
	if b.sse != "" {
		h["X-Amz-Server-Side-Encryption"] = b.sse
	}
	resp, err := b.do(ctx, http.MethodPut, key, nil, body, size, sha256Hex, h)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// Get streams one object. The caller closes the reader.
func (b *Bucket) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	resp, err := b.do(ctx, http.MethodGet, key, nil, nil, 0, "", nil)
	if err != nil {
		return nil, 0, err
	}
	return resp.Body, resp.ContentLength, nil
}

// GetRange reads n bytes at offset off.
func (b *Bucket) GetRange(ctx context.Context, key string, off, n int64) ([]byte, error) {
	h := map[string]string{"Range": fmt.Sprintf("bytes=%d-%d", off, off+n-1)}
	resp, err := b.do(ctx, http.MethodGet, key, nil, nil, 0, "", h)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

// List returns every key under prefix, following continuation tokens.
func (b *Bucket) List(ctx context.Context, prefix string) ([]string, error) {
	var out []string
	token := ""
	for {
		q := url.Values{"list-type": {"2"}, "prefix": {prefix}, "max-keys": {"1000"}}
		if token != "" {
			q.Set("continuation-token", token)
		}
		resp, err := b.do(ctx, http.MethodGet, "", q, nil, 0, "", nil)
		if err != nil {
			return nil, err
		}
		var lr struct {
			IsTruncated           bool   `xml:"IsTruncated"`
			NextContinuationToken string `xml:"NextContinuationToken"`
			Contents              []struct {
				Key string `xml:"Key"`
			} `xml:"Contents"`
		}
		err = xml.NewDecoder(resp.Body).Decode(&lr)
		resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("list: %w", err)
		}
		for _, c := range lr.Contents {
			out = append(out, c.Key)
		}
		if !lr.IsTruncated || lr.NextContinuationToken == "" {
			return out, nil
		}
		token = lr.NextContinuationToken
	}
}

// TryDelete attempts a DELETE and reports whether it succeeded. It is the
// protection check: on a correctly configured bucket it returns
// (false, 403, nil). It is the only code path that issues a DELETE and it is
// never called by the worker or the search.
func (b *Bucket) TryDelete(ctx context.Context, key string) (deleted bool, status int, err error) {
	resp, err := b.do(ctx, http.MethodDelete, key, nil, nil, 0, "", nil)
	if err != nil {
		var s3err *S3Error
		if errors.As(err, &s3err) {
			return false, s3err.Status, nil
		}
		return false, 0, err
	}
	resp.Body.Close()
	return true, resp.StatusCode, nil
}

// ObjectLockInfo is the bucket's default Object Lock configuration.
type ObjectLockInfo struct {
	Enabled bool
	Mode    string // GOVERNANCE | COMPLIANCE | ""
	Days    int
	Years   int
}

// ObjectLock reads GET /?object-lock. A bucket without lock returns
// ObjectLockConfigurationNotFoundError, reported as Enabled=false.
func (b *Bucket) ObjectLock(ctx context.Context) (ObjectLockInfo, error) {
	resp, err := b.do(ctx, http.MethodGet, "", url.Values{"object-lock": {""}}, nil, 0, "", nil)
	if err != nil {
		var s3err *S3Error
		if errors.As(err, &s3err) && (s3err.Status == 404 || s3err.Code == "ObjectLockConfigurationNotFoundError") {
			return ObjectLockInfo{}, nil
		}
		return ObjectLockInfo{}, err
	}
	defer resp.Body.Close()
	var cfg struct {
		Enabled string `xml:"ObjectLockEnabled"`
		Rule    struct {
			Default struct {
				Mode  string `xml:"Mode"`
				Days  int    `xml:"Days"`
				Years int    `xml:"Years"`
			} `xml:"DefaultRetention"`
		} `xml:"Rule"`
	}
	if err := xml.NewDecoder(resp.Body).Decode(&cfg); err != nil {
		return ObjectLockInfo{}, fmt.Errorf("object-lock: %w", err)
	}
	return ObjectLockInfo{Enabled: cfg.Enabled == "Enabled", Mode: cfg.Rule.Default.Mode, Days: cfg.Rule.Default.Days, Years: cfg.Rule.Default.Years}, nil
}

// Versioning reads GET /?versioning.
func (b *Bucket) Versioning(ctx context.Context) (bool, error) {
	resp, err := b.do(ctx, http.MethodGet, "", url.Values{"versioning": {""}}, nil, 0, "", nil)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	var cfg struct {
		Status string `xml:"Status"`
	}
	if err := xml.NewDecoder(resp.Body).Decode(&cfg); err != nil {
		return false, fmt.Errorf("versioning: %w", err)
	}
	return cfg.Status == "Enabled", nil
}

// LifecycleCovers reports whether an enabled lifecycle rule with an
// expiration applies to prefix. No configuration at all is (false, nil).
func (b *Bucket) LifecycleCovers(ctx context.Context, prefix string) (bool, error) {
	resp, err := b.do(ctx, http.MethodGet, "", url.Values{"lifecycle": {""}}, nil, 0, "", nil)
	if err != nil {
		var s3err *S3Error
		if errors.As(err, &s3err) && (s3err.Status == 404 || s3err.Code == "NoSuchLifecycleConfiguration") {
			return false, nil
		}
		return false, err
	}
	defer resp.Body.Close()
	var cfg struct {
		Rules []struct {
			Status string `xml:"Status"`
			Prefix string `xml:"Prefix"`
			Filter struct {
				Prefix string `xml:"Prefix"`
			} `xml:"Filter"`
			Expiration struct {
				Days int `xml:"Days"`
			} `xml:"Expiration"`
		} `xml:"Rule"`
	}
	if err := xml.NewDecoder(resp.Body).Decode(&cfg); err != nil {
		return false, fmt.Errorf("lifecycle: %w", err)
	}
	for _, r := range cfg.Rules {
		if r.Status != "Enabled" || r.Expiration.Days == 0 {
			continue
		}
		p := r.Filter.Prefix
		if p == "" {
			p = r.Prefix
		}
		if strings.HasPrefix(prefix, p) {
			return true, nil
		}
	}
	return false, nil
}

// ProbeKey is where Test connection and Verify protections write. Unique
// per call so a refused delete leaves a visible trace and never collides.
func ProbeKey(prefix string) string {
	return joinPrefixKey(prefix, ".kissops-probe-"+strconv.FormatInt(time.Now().UTC().UnixNano(), 10))
}

func joinPrefixKey(prefix, key string) string {
	if prefix = strings.Trim(prefix, "/"); prefix != "" {
		return prefix + "/" + key
	}
	return key
}

// ProtectionReport is the result of Verify protections. It is stored as
// JSON on the destination row and rendered as a checklist.
type ProtectionReport struct {
	CheckedAt             time.Time      `json:"checked_at"`
	ProbeKey              string         `json:"probe_key"`
	DeleteRefused         bool           `json:"delete_refused"`
	DeleteStatus          int            `json:"delete_status"`
	ObjectLock            ObjectLockInfo `json:"object_lock"`
	Versioning            bool           `json:"versioning"`
	LifecycleCoversAccess bool           `json:"lifecycle_covers_access"`
	Err                   string         `json:"err,omitempty"`
}

// RunProtectionChecks writes a probe, tries to delete it, and reads the
// bucket's lock, versioning and lifecycle configuration. prefix is the
// destination's key prefix — the probe goes under it, because the whole point
// of these checks is a least-privilege key scoped to the archive prefix, and
// such a key is refused at the bucket root, which used to abort the run on its
// first PUT and leave Object Lock and versioning unread. accessPrefix is the
// key prefix of the access-log objects, for the lifecycle warning.
func RunProtectionChecks(ctx context.Context, b *Bucket, prefix, accessPrefix string) ProtectionReport {
	rep := ProtectionReport{CheckedAt: time.Now().UTC()}
	rep.ProbeKey = ProbeKey(prefix)
	body := []byte("kissops protection probe " + rep.CheckedAt.Format(time.RFC3339))
	sum := hexSHA256(body)
	if err := b.Put(ctx, rep.ProbeKey, strings.NewReader(string(body)), int64(len(body)), sum, "text/plain"); err != nil {
		rep.Err = "probe put: " + err.Error()
		return rep
	}
	deleted, status, err := b.TryDelete(ctx, rep.ProbeKey)
	if err != nil {
		rep.Err = "probe delete: " + err.Error()
		return rep
	}
	rep.DeleteRefused = !deleted
	rep.DeleteStatus = status
	if lock, err := b.ObjectLock(ctx); err == nil {
		rep.ObjectLock = lock
	} else {
		rep.Err = "object-lock: " + err.Error()
	}
	if on, err := b.Versioning(ctx); err == nil {
		rep.Versioning = on
	} else if rep.Err == "" {
		rep.Err = "versioning: " + err.Error()
	}
	if cov, err := b.LifecycleCovers(ctx, accessPrefix); err == nil {
		rep.LifecycleCoversAccess = cov
	}
	return rep
}
