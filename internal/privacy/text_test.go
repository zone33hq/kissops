// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package privacy

import (
	"strings"
	"testing"
)

// Secret-looking fixtures are built by concatenation so secret scanners do
// not flag this file.
func TestShieldString(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiJ0ZXN0b25seSJ9" + "." + "c2lnbmF0dXJlLXRlc3Q"
	cases := []struct {
		name, in, want string
	}{
		// Private key blocks and JWTs.
		{"rsa private key", "loaded -----BEGIN RSA PRIVATE KEY-----\nMIIE" + "testonly\n-----END RSA PRIVATE KEY----- ok", "loaded [Filtered] ok"},
		{"openssh private key", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl" + "testonly\n-----END OPENSSH PRIVATE KEY-----", "[Filtered]"},
		{"pgp private key block", "key -----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOY" + "testonly\n-----END PGP PRIVATE KEY BLOCK----- ok", "key [Filtered] ok"},
		{"pem block cut before its end", "loaded -----BEGIN PRIVATE KEY-----\nMIIE" + "test", "loaded [Filtered]"},
		{"jwt", "token " + jwt + " expired", "token [Filtered] expired"},

		// Bearer and Basic.
		{"bearer header line", "Authorization: Bearer abcDEF" + "123456789xyz", "Authorization: Bearer [Filtered]"},
		{"bearer lowercase hex", "authorization: bearer deadbeef" + "cafebabe", "authorization: bearer [Filtered]"},
		{"basic header line", "Authorization: Basic dXNlcjpw" + "YXNz", "Authorization: Basic [Filtered]"},
		{"bearer in a json string", `{"h":"Bearer abcdefgh` + `123","n":1}`, `{"h":"Bearer [Filtered]","n":1}`},
		{"bearer in escaped json", `{\"authorization\":\"Bearer abcdefgh` + `123\"}`, `{\"authorization\":\"Bearer [Filtered]\"}`},
		{"scheme word twice", "Basic Basic dXNlcjpw" + "YXNz", "Basic Basic [Filtered]"},
		{"basic authentication prose", "basic authentication required", "basic authentication required"},
		{"basic authentication title case", "Basic Authentication Required", "Basic Authentication Required"},
		{"short word after bearer", "Bearer token expired", "Bearer token expired"},
		{"logfmt field after basic", "auth=basic status=200 user=bob", "auth=basic status=200 user=bob"},
		{"www-authenticate challenge", `WWW-Authenticate: Bearer realm="api"`, `WWW-Authenticate: Bearer realm="api"`},
		{"bearer followed by a colon", "verify Bearer abcDEF" + "123456789xyz: token expired", "verify Bearer [Filtered]: token expired"},
		{"bearer followed by a pipe", "auth header Bearer abcDEF" + "123456789xyz| next", "auth header Bearer [Filtered]| next"},
		// Accepted false positive: "authentication" is 14 token68 characters,
		// so it reads as a Bearer credential like any other long token. Not
		// fixed: telling it apart from a real token would need a free-text
		// word-list heuristic, which Shield does not do.
		{"KEPT-shape false positive: bearer prose", "Bearer authentication failed", "Bearer [Filtered] failed"},

		// URL userinfo and webhooks.
		{"url userinfo", "GET https://u:pw-secret" + "-1@internal.example/x", "GET https://[Filtered]@internal.example/x"},
		{"dsn userinfo", "KISSOPS_DSN=https://tok" + "123@ops.example/1", "KISSOPS_DSN=https://[Filtered]@ops.example/1"},
		{"userinfo with an @ in the password", "DATABASE_URL=postgres://app:p@ssw0rd" + "@db.internal:5432/app", "DATABASE_URL=postgres://[Filtered]@db.internal:5432/app"},
		{"email in a url path", "GET https://shop.example/u/bob@x.com", "GET https://shop.example/u/bob@x.com"},
		{"email in a query string", "https://shop.example?invite=bob@x.com", "https://shop.example?invite=bob@x.com"},
		{"host and port", `{"upstream":"http://auth:8080/v1/verify","status":502}`, `{"upstream":"http://auth:8080/v1/verify","status":502}`},
		{"slack webhook", "post https://hooks.slack.com/services/" + "T000/B000/XXXX failed", "post https://hooks.slack.com/services/[Filtered] failed"},
		{"discord webhook", "post https://discord.com/api/webhooks/" + "123456789012345678/TESTONLY-abc_def failed", "post https://discord.com/api/webhooks/[Filtered] failed"},
		{"discordapp webhook keeps its host", "https://discordapp.com/api/webhooks/" + "123456789012345678/TESTONLY", "https://discordapp.com/api/webhooks/[Filtered]"},
		{"slack workflow webhook", "https://hooks.slack.com/workflows/" + "T000/A000/123/TESTONLYabc", "https://hooks.slack.com/workflows/[Filtered]"},
		{"slack trigger webhook", "https://hooks.slack.com/triggers/" + "T000/123/TESTONLYabc", "https://hooks.slack.com/triggers/[Filtered]"},
		{"discord versioned api webhook", "https://discord.com/api/v10/webhooks/" + "123456789012345678/TESTONLYabcdef", "https://discord.com/api/v10/webhooks/[Filtered]"},

		// Known key prefixes. kops_/kagt_ fixtures are exactly 32 chars
		// (randID(24) base64url, see apikeys_api.go); ghp_/github_pat_
		// fixtures are past their 30-char floor. Shorter runs are the
		// snake_case rows below, which must stay unfiltered.
		{"kissops api key", "key kops_" + "TESTONLY000000000000000000000000 rejected", "key [Filtered] rejected"},
		{"kissops agent key", "kagt_" + "TESTONLY000000000000000000000000", "[Filtered]"},
		{"stripe live key", "sk_" + "live_TESTONLY0000000000000000", "[Filtered]"},
		{"stripe test key", "rk_" + "test_TESTONLY0000000000000000", "[Filtered]"},
		{"stripe webhook secret", "whsec_" + "TESTONLY0000000000", "[Filtered]"},
		{"github token", "push with ghp_" + "TESTONLY00000000000000000000000000", "push with [Filtered]"},
		{"github user-to-server token", "ghu_" + "TESTONLY000000000000000000000000000", "[Filtered]"},
		{"github fine-grained token", "github_pat_" + "TESTONLY00000000000000000000_abc", "[Filtered]"},
		{"gitlab token", "glpat-" + "TESTONLY0000000000", "[Filtered]"},
		{"slack bot token", "xoxb-" + "0000-TESTONLY-abc", "[Filtered]"},
		{"anthropic key", "sk-ant-" + "api03-TESTONLY0000", "[Filtered]"},
		{"openai project key", "sk-proj-" + "TESTONLY0000000000", "[Filtered]"},
		{"openai service account key", "sk-svcacct-" + "TESTONLY0000000000", "[Filtered]"},
		{"npm token", "npm_" + "TESTONLY0000000000000000000000000000", "[Filtered]"},
		{"npm env var name", "process.env.npm_package_version", "process.env.npm_package_version"},
		{"aws access key id", "id=AKIA" + "TESTONLY00000000", "id=[Filtered]"},
		{"google api key", "AIza" + "TESTONLY000000000000000000000000000", "[Filtered]"},
		{"sendgrid key", "SG." + "TESTONLY00000000000000" + "." + "TESTONLY000000000000000000000000000000000", "[Filtered]"},
		// Snake_case names that merely start with a key prefix are not keys:
		// the Stripe/kops/kagt suffix alphabet or length rules it out.
		{"KEPT: kops env var name", "kops_cluster_name=prod-eu", "kops_cluster_name=prod-eu"},
		{"KEPT: stripe-shaped env var name", "sk_test_mode_enabled=true", "sk_test_mode_enabled=true"},

		// Query parameters.
		{"sensitive query parameter", "GET /reset?token=reset-tok" + "-98765&lang=fr", "GET /reset?token=[Filtered]&lang=fr"},
		{"query parameter in a nested url", "GET /?next=/login?token=abc" + "123 200", "GET /?next=/login?token=[Filtered] 200"},
		{"query value stops at a quote", `{"url":"https://x/?api_key=abc` + `123","code":42}`, `{"url":"https://x/?api_key=[Filtered]","code":42}`},
		{"azure sas signature", "GET /c/b?sv=2020-08-04&sig=abcDEF" + "123%3D&se=2026", "GET /c/b?sv=2020-08-04&sig=[Filtered]&se=2026"},
		{"clean query string", "GET /api/v1/orders?page=2&sort=desc&author=bob", "GET /api/v1/orders?page=2&sort=desc&author=bob"},
		{"fragment token", "GET https://x/cb#access_token=TESTONLYtok" + "123&state=1", "GET https://x/cb#access_token=[Filtered]&state=1"},

		// Card numbers.
		{"visa contiguous", "card 4242" + "424242424242", "card [Filtered]"},
		{"visa spaced", "card 4111 1111 " + "1111 1111 declined", "card [Filtered] declined"},
		{"mastercard dashed", "5555-5555-" + "5555-4444", "[Filtered]"},
		{"amex 4-6-5", "amex 3782 822463 " + "10005 ok", "amex [Filtered] ok"},
		{"maestro", "card 6759" + "000000000018", "card [Filtered]"},
		{"card before expiry", "4111" + "111111111111 12 2027", "[Filtered] 12 2027"},
		{"spaced card before cvv", "4242 4242 " + "4242 4242 123", "[Filtered] 123"},
		{"card after a date", "2026-09-13 4111" + "111111111111", "2026-09-13 [Filtered]"},
		{"card behind a rejected group", "1234 4111 1111 " + "1111 1111", "1234 [Filtered]"},
		// The card rule runs before the query rule, so a spaced card number
		// inside a query value is Luhn-checked and replaced whole instead of
		// being cut at the first space the way a query value normally is.
		{"card number as a query value", "POST /pay?card_number=4111 1111 " + "1111 1111&cvv=123", "POST /pay?card_number=[Filtered]&cvv=[Filtered]"},
		{"luhn failure", "ref 4111111111111112", "ref 4111111111111112"},
		{"13-digit visa prefix", "order 4222222222222 processed", "order 4222222222222 processed"},
		{"unix ms timestamp", "took 1757491200123", "took 1757491200123"},
		{"digits inside a word", "id4111111111111111x", "id4111111111111111x"},

		// Telemetry that must stay as it is.
		{"empty", "", ""},
		{"non-sensitive pairs", "author=bob tokens_used=512", "author=bob tokens_used=512"},
		{"email and ips", "user bob@example.com from 203.0.113.9 via 10.0.0.1", "user bob@example.com from 203.0.113.9 via 10.0.0.1"},
		{"zap json line", `{"level":"info","caller":"auth/jwt.go:42","msg":"verified","sub":"bob"}`, `{"level":"info","caller":"auth/jwt.go:42","msg":"verified","sub":"bob"}`},
		{"logrus json line", `{"level":"warning","msg":"cache miss","key":"session:9f1c","token_valid":true,"time":"2026-09-13T10:42:07Z"}`, `{"level":"warning","msg":"cache miss","key":"session:9f1c","token_valid":true,"time":"2026-09-13T10:42:07Z"}`},
		{"already filtered", "?token=[Filtered] Bearer [Filtered] https://[Filtered]@h [Filtered]", "?token=[Filtered] Bearer [Filtered] https://[Filtered]@h [Filtered]"},

		// Documented non-goals: free text is not parsed for pairs. Kept on
		// purpose; see SECURITY.md before changing these rows.
		{"KEPT: password in a plain log line", "login failed password=hunter" + "2", "login failed password=hunter2"},
		{"KEPT: password literal in code", `password = "hunter` + `2"`, `password = "hunter2"`},
		{"KEPT: token scheme in free text", "Authorization: Token abc123" + "def456", "Authorization: Token abc123def456"},
		{"KEPT: json fragment in a message", `body {"password":"hunter` + `2"}`, `body {"password":"hunter2"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ShieldString(tc.in)
			if got != tc.want {
				t.Fatalf("ShieldString(%q)\n got %q\nwant %q", tc.in, got, tc.want)
			}
			if again := ShieldString(got); again != got {
				t.Fatalf("not idempotent: %q -> %q", got, again)
			}
		})
	}
}

func TestShieldQuery(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"token=abc&lang=fr", "token=[Filtered]&lang=fr"},
		{"lang=fr&password=hunter" + "2", "lang=fr&password=[Filtered]"},
		{"?session_id=s-42", "?session_id=[Filtered]"},
		{"page=2&sort=desc", "page=2&sort=desc"},
		{"card=4111" + "111111111111&qty=1", "card=[Filtered]&qty=1"},
	}
	for _, tc := range cases {
		got := ShieldQuery(tc.in)
		if got != tc.want {
			t.Errorf("ShieldQuery(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if again := ShieldQuery(got); again != got {
			t.Errorf("not idempotent: %q -> %q", got, again)
		}
	}
}

func FuzzShieldString(f *testing.F) {
	for _, s := range []string{
		"", "password=hunter2", "Authorization: Bearer abcDEF123456789xyz", "Basic Basic dXNlcjpwYXNz",
		"https://u:p@h/x?token=1&a=b", "?next=/x?token=a&b=c", "card 4111 1111 1111 1111",
		"1234 4111 1111 1111 1111", "-----BEGIN PRIVATE KEY-----\nabc", `{"api_key":"x"}`,
		"auth=basic status=200", "?token=[Filtered]x", "kops_0123456789abcdef",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		once := ShieldString(s)
		if twice := ShieldString(once); twice != once {
			t.Fatalf("not idempotent:\n in %q\nonce %q\ntwice %q", s, once, twice)
		}
	})
}

func BenchmarkShieldStringLogLine(b *testing.B) {
	line := `127.0.0.1 - - [13/Sep/2026:10:42:07 +0000] "GET /api/v1/orders?page=2&sort=desc HTTP/1.1" 200 5123 "https://shop.example/cart" "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)" rt=0.012 uid=8812 order=4521 took=12ms`
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		ShieldString(line)
	}
}

// BenchmarkShieldStringHintLogLine covers a line that trips most rule gates:
// a URL, a query string, Bearer, key-like names and long digit runs.
func BenchmarkShieldStringHintLogLine(b *testing.B) {
	line := `ts=2026-09-13T10:42:07.123Z level=info caller=api/handler.go:88 msg="GET https://api.example/v1/orders?page=2&token=abc123 200" auth="Bearer abcdefgh123" user=bob session_id=s-42 trace=1757491200123456 took=12ms`
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		ShieldString(line)
	}
}

func BenchmarkShieldString1MiB(b *testing.B) {
	line := `ts=2026-09-13T10:42:07Z level=info msg="GET /api/v1/orders?page=2&token=abc123" auth="Bearer abcdefgh123" user=bob card=4111 1111 1111 1111 took=12ms https://u:p@h/x` + "\n"
	in := strings.Repeat(line, 1<<20/len(line)+1)[:1<<20]
	b.SetBytes(int64(len(in)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		ShieldString(in)
	}
}
