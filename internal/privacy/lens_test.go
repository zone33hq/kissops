// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package privacy

import (
	"regexp"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
)

var testSecret = []byte("0123456789abcdef0123456789abcdef")

var anyToken = regexp.MustCompile(`‹[a-z_]+:[0-9a-f]{10}›`)

func TestLensTokenFormatAndStability(t *testing.T) {
	l := NewLens(testSecret)
	a := l.Token(KindEmail, "Alice@Example.com")
	if !tokenRe.MatchString(a) || !strings.HasPrefix(a, "‹email:") {
		t.Fatalf("token %q has the wrong shape", a)
	}
	if b := l.Token(KindEmail, " alice@example.com "); b != a {
		t.Errorf("normalized email gave %q, want %q", b, a)
	}
	if c := l.Token(KindUsername, "alice@example.com"); c == a {
		t.Errorf("kind is not part of the token input")
	}
	if d := NewLens([]byte("another-org-secret-another-org-s")).Token(KindEmail, "alice@example.com"); d == a {
		t.Errorf("two org secrets gave the same token")
	}
	if e := l.Token(KindIP, "2001:DB8:0:0::1"); e != l.Token(KindIP, "2001:db8::1") {
		t.Errorf("IPv6 spelling changed the token")
	}
	if l.Token(KindEmail, a) != a {
		t.Errorf("a token was tokenized again")
	}
	var raw *Lens
	if raw.Token(KindEmail, "alice@example.com") != "alice@example.com" {
		t.Errorf("a nil Lens must return its input")
	}
}

func TestLensString(t *testing.T) {
	l := NewLens(testSecret)
	cases := []struct {
		name, in string
		tokens   int // how many tokens the output must hold
		keep     []string
	}{
		{"email in a message", "login failed for alice@example.com", 1, []string{"login failed for ‹email:"}},
		{"email in a url path", "GET /u/bob@shop.example/orders", 1, []string{"GET /u/‹email:", "/orders"}},
		{"two emails", "from a@x.io to b@y.fr", 2, nil},
		{"public ipv4", "client 198.51.100.23 rejected", 1, []string{"client ‹ip:", " rejected"}},
		{"ipv4 with port", "dial 198.51.100.23:443", 1, []string{":443"}},
		{"public ipv6", "from [2001:db8::1]:8080", 1, []string{"[‹ip:", "]:8080"}},
		{"e164 phone", `{"phone":"+33612345678"}`, 1, []string{`{"phone":"‹phone:`}},
		{"compact iban", "refund to DE89370400440532013000 ok", 1, []string{"refund to ‹iban:", " ok"}},
		{"grouped iban", "IBAN GB82 WEST 1234 5698 7654 32 EUR", 1, []string{"IBAN ‹iban:", " EUR"}},
		{"iban then an uppercase word", "FR76 3000 6000 0112 3456 7890 189 PAID", 1, []string{" PAID"}},

		// Fix round 1, I1: two IBANs / IBAN-shaped runs glued with no
		// separator, and an IBAN followed directly by an alphanumeric
		// reference, must all be found; the earlier scan skipped past
		// whatever a shrink-and-retry gave up on.
		{"two glued ibans", "BE68 5390 0754 7034 ES91 2100 0418 4502 0005 1332", 2, nil},
		// Fix round 2, R4: missing from round 1 - 14 repeats of the same
		// IBAN-shaped group, stable after one pass regardless of how many
		// (possibly bogus) IBAN tokens that shakes out to.
		{"repeated iban-shaped group stays stable", "GB82 GB82 GB82 GB82 GB82 GB82 GB82 GB82 GB82 GB82 GB82 GB82 GB82 GB82 ", 2, nil},
		{"iban glued to a digit-only reference", "PL61109010140000071219812874 TRANSFER2026", 1, []string{" TRANSFER2026"}},
		{"compact iban glued to a reference", "ES9121000418450200051332 SEPA20260914XYZ", 1, []string{" SEPA20260914XYZ"}},
		{"grouped iban glued to a reference", "ES91 2100 0418 4502 0005 1332 REFUND1234567", 1, []string{" REFUND1234567"}},

		// Fix round 1, I1: IPv6 with an embedded dotted IPv4 tail.
		{"ipv6 with embedded ipv4 tail", "2001:db8::1.2.3.4", 1, nil},
		{"ipv6 with embedded ipv4 tail, another prefix", "2a01:e0a::203.0.113.9", 1, nil},
		{"ipv6 global address with a private-looking embedded tail", "2001:db8::10.0.0.1", 1, nil},

		// Fix round 1, I2: phoneEnd's "+" boundary only rejects a run
		// glued to a second number; a bare trailing '+' is kept as its own
		// character, not read as the start of an ambiguous second number.
		{"phone then a bare trailing plus", "+33612345678+", 1, []string{"›+"}},
		{"phone then plus and more text", "call +33612345678+ext", 1, []string{"call ‹phone:", "›+ext"}},
		{"phone glued to plus then a letter", "a=+33612345678+b", 1, []string{"a=‹phone:", "›+b"}},
		{"two tel: phones separated only by a plus", "tel:+33612345678+tel:+33687654321", 2, []string{"tel:‹phone:", "›+tel:‹phone:"}},

		// Fix round 1, I5: a dotted quad whose last three parts are all
		// zero is how a browser or kernel writes a version, not a host.
		{"KEPT chrome version, ipv4-shaped", "Chrome/120.0.0.0 Safari/537.36", 0, nil},
		{"KEPT version field, ipv4-shaped", "Version=13.0.0.0", 0, nil},
		{"version with a non-zero trailing octet is still tokenized", "Version=4.2.2.0", 1, []string{"Version=‹ip:"}},

		// Fix round 2, R1: the local-part class stays ASCII-only (a fix
		// round 1 attempt to allow "'" and Unicode letters here broke token
		// stability and idempotency). See TestLensEmailQuotesAndPartialMatches
		// for the exact-equality rows that pin what these two now do.

		// Fix round 1, I4: documented non-detection, added to SECURITY.md.
		{"KEPT percent-encoded email", "alice%40example.com", 0, nil},
		{"KEPT percent-encoded phone", "%2B33612345678", 0, nil},
		{"KEPT international phone with spaces", "+33 6 12 34 56 78", 0, nil},
		{"KEPT international phone with parens and a dash", "+1 (202) 555-0143", 0, nil},
		{"KEPT ipv6 glued right after a key's colon", "ip:2001:db8::1", 0, nil},

		// KEPT: infra signal and identifiers.
		{"KEPT private ipv4", "upstream 10.0.3.7 and 192.168.1.20 and 172.16.0.1", 0, nil},
		{"KEPT loopback and link-local", "127.0.0.1 ::1 169.254.10.1 fe80::1", 0, nil},
		{"KEPT uuid", "order 3f9a1c20-b4d2-4c8e-9f11-2a7b6c5d4e3f", 0, nil},
		{"KEPT numeric id and hostname", "user 88123 on api-7.eu.internal", 0, nil},
		{"KEPT stack path", "/srv/app/billing/charge.py in charge", 0, nil},
		{"KEPT rust and c++ paths", "std::vector<int> io::Error Cache::add dead::beef", 0, nil},
		{"KEPT clock time", "at 10:00:00 and 2026-09-14T10:00:00.123Z", 0, nil},
		{"KEPT failed mod-97", "ref DE89370400440532013001", 0, nil},
		{"KEPT invalid ipv4", "999.1.2.3", 0, nil},
		{"KEPT longer dotted run", "1.2.3.4.5", 0, nil},
		{"KEPT prefixed version", "release v1.2.3.4", 0, nil},
		{"KEPT email fragment", "0@0.AA0@0.AA", 0, nil},
		{"KEPT two phone numbers glued with no separator", "+10000000+10000000", 0, nil},

		// KEPT: documented non-goals.
		{"KEPT person name", "Jean Dupont called support", 0, nil},
		{"KEPT postal address", "12 rue de la Paix, 75002 Paris", 0, nil},
		{"KEPT national phone format", "call 06 12 34 56 78 or 01.23.45.67.89", 0, nil},
		{"KEPT phone without plus", "call 0033612345678", 0, nil},
		{"KEPT phone too long", "+3361234567890123456", 0, nil},
	}
	for _, c := range cases {
		got := l.String(c.in)
		if n := len(anyToken.FindAllString(got, -1)); n != c.tokens {
			t.Errorf("%s: %q -> %q: %d tokens, want %d", c.name, c.in, got, n, c.tokens)
		}
		if c.tokens == 0 && got != c.in {
			t.Errorf("%s: %q changed to %q", c.name, c.in, got)
		}
		for _, k := range c.keep {
			if !strings.Contains(got, k) {
				t.Errorf("%s: %q -> %q, missing %q", c.name, c.in, got, k)
			}
		}
		if again := l.String(got); again != got {
			t.Errorf("%s: not idempotent: %q -> %q", c.name, got, again)
		}
	}
}

// Accepted over-matches: shapes Lens cannot tell apart from personal data
// without guessing. They are pinned so a change is a decision.
func TestLensAcceptedOverMatches(t *testing.T) {
	l := NewLens(testSecret)
	for _, in := range []string{
		"git@github.com:acme/app.git", // an SSH remote is email-shaped
		"/img/logo@2x.png",            // so is a retina asset name
		"kernel 6.1.0.25-amd64",       // and a dotted version with four small numbers
		"user@1000.service",           // so is a systemd unit instance
		"postgres://app@db.internal",  // and URL userinfo
	} {
		if got := l.String(in); got == in {
			t.Errorf("%q was kept; the over-match is documented as tokenized", in)
		}
	}
}

// Fix round 2, R1: the email local part stays ASCII-only (a fix round 1
// attempt to widen it broke token stability and idempotency). These assert
// the exact output, built from Token, rather than a token count: the point
// is the token's value and exactly where the match boundary falls.
func TestLensEmailQuotesAndPartialMatches(t *testing.T) {
	l := NewLens(testSecret)
	tokAlice := l.Token(KindEmail, "alice@example.com")

	// A quote character is not a valid local-part or boundary character, so
	// it is not swallowed and the address underneath still gets the normal,
	// stable token.
	if got, want := l.String("'alice@example.com'"), "'"+tokAlice+"'"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got, want := l.String("{'email': 'alice@example.com'}"), "{'email': '"+tokAlice+"'}"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}

	// A quote between two addresses with no space is a clean boundary for
	// both (unlike fix round 1's widened class, where the quote was part of
	// a valid local part and glued the two together): both are tokenized in
	// one pass, and the result is stable on a second pass.
	tokBob := l.Token(KindEmail, "bob@example.org")
	glued := l.String("alice@example.com'bob@example.org")
	if want := tokAlice + "'" + tokBob; glued != want {
		t.Errorf("got %q, want %q", glued, want)
	}
	if again := l.String(glued); again != glued {
		t.Errorf("not idempotent: %q -> %q", glued, again)
	}

	// Documented non-goal (SECURITY.md): an apostrophe or a non-ASCII
	// letter right before the '@' is not part of the ASCII local-part
	// class, so it breaks the match there; the regex then finds the
	// shortest valid local part after it, leaving a name-shaped prefix raw
	// and tokenizing only the remainder.
	tokHara := l.Token(KindEmail, "hara@example.com")
	if got, want := l.String("alice.o'hara@example.com"), "alice.o'"+tokHara; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	tokRg := l.Token(KindEmail, "rg@example.de")
	if got, want := l.String("jörg@example.de"), "jö"+tokRg; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// Fix round 2, R3: String is idempotent on realistic input; a pathological
// glued shape may tokenize further on a second pass (see doc.go and
// SECURITY.md). These only pin that the first pass does not panic and
// tokenizes something — not full idempotency, which these inputs are
// documented as not guaranteeing.
func TestLensPathologicalGluedShapesDoNotPanic(t *testing.T) {
	l := NewLens(testSecret)
	for _, in := range []string{
		"a@b.co.x@c.io",
		"2001:db8::198.51.100.23:443",
	} {
		got := l.String(in)
		if len(anyToken.FindAllString(got, -1)) == 0 {
			t.Errorf("%q: first pass tokenized nothing: %q", in, got)
		}
	}
}

func TestLensSameValueSameTokenInText(t *testing.T) {
	l := NewLens(testSecret)
	a := anyToken.FindString(l.String("user alice@example.com failed"))
	b := anyToken.FindString(l.String(`{"email":"ALICE@example.com"}`))
	if a == "" || a != b {
		t.Fatalf("tokens differ: %q vs %q", a, b)
	}
	if a != l.Token(KindEmail, "alice@example.com") {
		t.Fatalf("free-text token %q differs from the structured token", a)
	}
}

func TestLensUser(t *testing.T) {
	l := NewLens(testSecret)
	u := &domain.UserContext{ID: "42", Email: "alice@example.com", Username: "alice", IPAddress: "10.0.0.8"}
	got := l.User(u)
	for name, v := range map[string]string{"id": got.ID, "email": got.Email, "username": got.Username, "ip": got.IPAddress} {
		if !tokenRe.MatchString(v) {
			t.Errorf("user %s = %q, want a token", name, v)
		}
	}
	if u.Email != "alice@example.com" {
		t.Errorf("User mutated its input")
	}
	if l.User(nil) != nil {
		t.Errorf("User(nil) != nil")
	}
	var raw *Lens
	if raw.User(u) != u {
		t.Errorf("a nil Lens must return the same user")
	}
}

func TestLensJSON(t *testing.T) {
	l := NewLens(testSecret)
	out, err := l.JSON([]byte(`{"n":12345678901234567890,"msg":"to bob@x.io <b>","nested":[{"ip":"198.51.100.9"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if strings.Contains(s, "bob@x.io") || strings.Contains(s, "198.51.100.9") {
		t.Errorf("personal data survived: %s", s)
	}
	if !strings.Contains(s, "12345678901234567890") || !strings.Contains(s, "<b>") {
		t.Errorf("numbers or HTML were rewritten: %s", s)
	}
	if _, err := l.JSON([]byte(`{`)); err == nil {
		t.Errorf("invalid JSON must be an error")
	}
}

// Fix round 1, I3: a JSON object key is scanned for personal data the same
// as a value, since a field name can itself be an email or an IP.
func TestLensJSONKeysAreTokenized(t *testing.T) {
	l := NewLens(testSecret)
	out, err := l.JSON([]byte(`{"top_ips":{"198.51.100.23":400},"by_user":{"alice@example.com":3}}`))
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if !strings.Contains(s, `"top_ips"`) || !strings.Contains(s, `"by_user"`) {
		t.Errorf("an outer, non-PII key was tokenized: %s", s)
	}
	if strings.Contains(s, "198.51.100.23") || strings.Contains(s, "alice@example.com") {
		t.Errorf("personal data survived as an object key: %s", s)
	}
	if n := len(anyToken.FindAllString(s, -1)); n != 2 {
		t.Errorf("got %d tokens, want 2: %s", n, s)
	}
}

// Value shares the same key-tokenizing rule as JSON, one level down.
func TestLensValueMapKeys(t *testing.T) {
	l := NewLens(testSecret)
	got, ok := l.Value(map[string]any{"alice@example.com": 3}).(map[string]any)
	if !ok || len(got) != 1 {
		t.Fatalf("got %#v, want a single-entry map[string]any", got)
	}
	for k, v := range got {
		if !tokenRe.MatchString(k) {
			t.Errorf("key %q was not tokenized", k)
		}
		if v != 3 {
			t.Errorf("value %v was touched; only strings should be", v)
		}
	}
}

// Fix round 2, R2: two literal keys that normalize to the same token
// collapse to one entry, deterministically: keys are visited in sorted
// byte order, so the raw key that sorts last wins and the other key's
// value is dropped. "alice@example.com" (lowercase) sorts after
// "Alice@Example.com" byte-wise ('a' 0x61 > 'A' 0x41), so its value (2)
// survives.
func TestLensValueKeyCollisionKeepsOneEntry(t *testing.T) {
	l := NewLens(testSecret)
	got, ok := l.Value(map[string]any{"Alice@Example.com": 1, "alice@example.com": 2}).(map[string]any)
	if !ok || len(got) != 1 {
		t.Fatalf("got %#v, want exactly one entry after the collision", got)
	}
	for _, v := range got {
		if v != 2 {
			t.Errorf("got value %v, want 2 (the sorts-last key's value)", v)
		}
	}
}

// Fix round 2, R2: the collision outcome is stable across repeated calls,
// not a coin flip of Go's randomized map iteration order.
func TestLensJSONKeyCollisionIsDeterministic(t *testing.T) {
	l := NewLens(testSecret)
	doc := []byte(`{"Alice@Example.com":{"role":"admin"},"alice@example.com":{"role":"viewer"}}`)
	want, err := l.JSON(doc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(want), "viewer") || strings.Contains(string(want), "admin") {
		t.Fatalf("got %s, want only the sorts-last key's value (viewer) to survive", want)
	}
	for i := 0; i < 200; i++ {
		got, err := l.JSON(doc)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Fatalf("run %d: got %s, want %s (collision outcome must be deterministic)", i, got, want)
		}
	}
}

// Value doc, minor: a container type Value does not special-case (here,
// map[string][]string, the shape of http.Header) fails open. The caller
// must convert it to a handled type first.
func TestLensValueFailsOpenOnUnhandledContainer(t *testing.T) {
	l := NewLens(testSecret)
	in := map[string][]string{"x": {"alice@example.com"}}
	got, ok := l.Value(in).(map[string][]string)
	if !ok || got["x"][0] != "alice@example.com" {
		t.Errorf("an unhandled container type was not passed through unchanged: %#v", got)
	}
}

// Fix round 1, minor: JSON must be exactly one value; anything after it,
// other than whitespace, is rejected rather than silently dropped.
func TestLensJSONTrailingContent(t *testing.T) {
	l := NewLens(testSecret)
	if _, err := l.JSON([]byte(`{"a":1}   `)); err != nil {
		t.Errorf("trailing whitespace must not be an error: %v", err)
	}
	if _, err := l.JSON([]byte(`{"a":1} garbage`)); err == nil {
		t.Errorf("trailing garbage after a JSON value must be an error")
	}
	if _, err := l.JSON([]byte(`{"a":1} {"b":2}`)); err == nil {
		t.Errorf("a second JSON value must be an error")
	}
}

func FuzzLensString(f *testing.F) {
	for _, s := range []string{
		"", "alice@example.com", "198.51.100.23", "2001:db8::1", "+33612345678",
		"GB82 WEST 1234 5698 7654 32", "‹email:0123456789›", "a@b.co@c.io", "1.2.3.4.5.6.7.8",
		"0@0.AA0@0.AA", "@0@0.aa%0@0.AA", "+10000000+10000000",
		// Fix round 1, I1: two IBANs glued together, and an IPv6 address
		// with an embedded dotted IPv4 tail.
		"BE68 5390 0754 7034 ES91 2100 0418 4502 0005 1332",
		"2001:db8::1.2.3.4", "2001:db8::10.0.0.1",
		// Fix round 1, I2: a phone number followed by a bare '+'.
		"+33612345678+", "tel:+33612345678+tel:+33687654321",
		// Fix round 2, R1: apostrophes and non-ASCII bytes around an email.
		"'alice@example.com'", "{'email': 'alice@example.com'}",
		"alice@example.com'bob@example.org", "alice.o'hara@example.com", "jörg@example.de",
		// Fix round 2, R4: missing from round 1's I1 seeds.
		"GB82 GB82 GB82 GB82 GB82 GB82 GB82 GB82 GB82 GB82 GB82 GB82 GB82 GB82 ",
		"2a01:e0a::203.0.113.9",
		"PL61109010140000071219812874 TRANSFER2026",
		"ES9121000418450200051332 SEPA20260914XYZ",
		"ES91 2100 0418 4502 0005 1332 REFUND1234567",
	} {
		f.Add(s)
	}
	l := NewLens(testSecret)
	f.Fuzz(func(t *testing.T, s string) {
		once := l.String(s)
		if twice := l.String(once); twice != once {
			t.Fatalf("not idempotent:\n in %q\nonce %q\ntwice %q", s, once, twice)
		}
	})
}
