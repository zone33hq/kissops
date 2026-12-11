// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package archive

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Credentials is an S3 access key pair.
type Credentials struct {
	AccessKey string
	SecretKey string
}

// emptySHA256 is the payload hash of an empty body.
const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

const (
	amzDateLayout = "20060102T150405Z"
	amzDayLayout  = "20060102"
)

// signV4 signs req in place per AWS Signature Version 4 and returns the
// canonical request, which tests compare against the published vectors.
// Signed headers are host, x-amz-date, every x-amz-* header already on the
// request, and content-type when present. The caller sets
// x-amz-content-sha256 before calling; S3 requires it, the test vectors
// omit it, and signing whatever is present serves both.
func signV4(req *http.Request, creds Credentials, region, service, payloadHash string, now time.Time) string {
	now = now.UTC()
	req.Header.Set("X-Amz-Date", now.Format(amzDateLayout))

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	headers := map[string]string{"host": host}
	for k, v := range req.Header {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-amz-") || lk == "content-type" || lk == "content-md5" {
			headers[lk] = strings.TrimSpace(strings.Join(v, ","))
		}
	}
	names := make([]string, 0, len(headers))
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var canonHeaders strings.Builder
	for _, k := range names {
		canonHeaders.WriteString(k + ":" + headers[k] + "\n")
	}
	signedHeaders := strings.Join(names, ";")

	canonURI := req.URL.EscapedPath()
	if canonURI == "" {
		canonURI = "/"
	}
	canonReq := strings.Join([]string{
		req.Method,
		canonURI,
		canonicalQuery(req.URL.Query()),
		canonHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := now.Format(amzDayLayout) + "/" + region + "/" + service + "/aws4_request"
	toSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		now.Format(amzDateLayout),
		scope,
		hexSHA256([]byte(canonReq)),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+creds.SecretKey), []byte(now.Format(amzDayLayout)))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	sig := hex.EncodeToString(hmacSHA256(kSigning, []byte(toSign)))

	req.Header.Set("Authorization",
		"AWS4-HMAC-SHA256 Credential="+creds.AccessKey+"/"+scope+
			", SignedHeaders="+signedHeaders+", Signature="+sig)
	return canonReq
}

// canonicalQuery sorts by key then value and encodes both with the SigV4
// rules. Keys with no value render as "key=".
func canonicalQuery(q map[string][]string) string {
	type kv struct{ k, v string }
	var pairs []kv
	for k, vs := range q {
		if len(vs) == 0 {
			pairs = append(pairs, kv{uriEncode(k, true), ""})
			continue
		}
		for _, v := range vs {
			pairs = append(pairs, kv{uriEncode(k, true), uriEncode(v, true)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p.k + "=" + p.v
	}
	return strings.Join(parts, "&")
}

// uriEncode is the SigV4 encoding: everything except unreserved characters
// is percent-encoded, uppercase hex. '/' is kept in paths and encoded in
// query strings.
func uriEncode(s string, encodeSlash bool) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		case c == '/' && !encodeSlash:
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&15])
		}
	}
	return b.String()
}

func hexSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}
