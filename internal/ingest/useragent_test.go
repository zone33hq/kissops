// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import "testing"

// TestParseUserAgent pins L2: real @sentry/browser traffic sends no
// contexts.browser/contexts.os (Sentry derives those server-side), so the
// ingest request's own User-Agent is the only source for the tags added in
// part 2 Task 3. Table covers the browsers/OSes the demo and docs mention,
// plus curl (a backend SDK's default transport), which must yield nothing.
func TestParseUserAgent(t *testing.T) {
	cases := []struct {
		name     string
		ua       string
		wantBrow string
		wantOS   string
	}{
		{
			name:     "Chrome on macOS 14",
			ua:       "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
			wantBrow: "Chrome 128.0.0",
			wantOS:   "macOS 10.15.7",
		},
		{
			name:     "Firefox on Windows",
			ua:       "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:115.0) Gecko/20100101 Firefox/115.0",
			wantBrow: "Firefox 115.0",
			wantOS:   "Windows",
		},
		{
			name:     "Safari on iOS 17",
			ua:       "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
			wantBrow: "Safari 17.0",
			wantOS:   "iOS 17.0",
		},
		{
			name:     "Edge on Windows",
			ua:       "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.2210.61",
			wantBrow: "Edge 120.0.2210",
			wantOS:   "Windows",
		},
		{
			name:     "Chrome on Android",
			ua:       "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.6099.144 Mobile Safari/537.36",
			wantBrow: "Chrome 120.0.6099",
			wantOS:   "Android 14",
		},
		{
			name:     "curl backend SDK transport",
			ua:       "curl/8.4.0",
			wantBrow: "",
			wantOS:   "",
		},
		{
			name:     "Opera on Windows",
			ua:       "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36 OPR/105.0.0.0",
			wantBrow: "Opera 105.0.0",
			wantOS:   "Windows",
		},
		{
			name:     "Safari on iPadOS",
			ua:       "Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
			wantBrow: "Safari 17.0",
			wantOS:   "iOS 17.0",
		},
		{
			name:     "Chrome on ChromeOS",
			ua:       "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
			wantBrow: "Chrome 119.0.0",
			wantOS:   "ChromeOS",
		},
		{
			name:     "Firefox on Linux desktop",
			ua:       "Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0",
			wantBrow: "Firefox 115.0",
			wantOS:   "Linux",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotBrow, gotOS := parseUserAgent(tc.ua)
			if gotBrow != tc.wantBrow || gotOS != tc.wantOS {
				t.Fatalf("parseUserAgent(%q) = (%q, %q), want (%q, %q)",
					tc.ua, gotBrow, gotOS, tc.wantBrow, tc.wantOS)
			}
		})
	}
}
