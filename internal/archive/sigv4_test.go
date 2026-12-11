// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package archive

import (
	"net/http"
	"testing"
	"time"
)

func TestSignV4_GetVanillaVector(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://example.amazonaws.com/", nil)
	creds := Credentials{AccessKey: "AKIDEXAMPLE", SecretKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}
	now := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)

	canon := signV4(req, creds, "us-east-1", "service", emptySHA256, now)

	wantCanon := "GET\n/\n\nhost:example.amazonaws.com\nx-amz-date:20150830T123600Z\n\nhost;x-amz-date\n" + emptySHA256
	if canon != wantCanon {
		t.Fatalf("canonical request:\n got: %q\nwant: %q", canon, wantCanon)
	}
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("authorization:\n got: %s\nwant: %s", got, want)
	}
	if req.Header.Get("X-Amz-Date") != "20150830T123600Z" {
		t.Fatalf("x-amz-date %q", req.Header.Get("X-Amz-Date"))
	}
}

func TestUriEncode(t *testing.T) {
	cases := map[string]string{
		"org_id=o1/dt=2026-09-10/logs.jsonl.gz": "org_id%3Do1/dt%3D2026-09-10/logs.jsonl.gz",
		"a b":                                   "a%20b",
		"ünï":                                   "%C3%BCn%C3%AF",
		"safe-_.~":                              "safe-_.~",
	}
	for in, want := range cases {
		if got := uriEncode(in, false); got != want {
			t.Errorf("uriEncode(%q) = %q want %q", in, got, want)
		}
	}
	if got := uriEncode("a/b", true); got != "a%2Fb" {
		t.Errorf("encodeSlash: %q", got)
	}
}
