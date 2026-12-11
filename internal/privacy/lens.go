// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package privacy

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"regexp"
	"slices"
	"strings"

	"github.com/zone33hq/kissops/internal/domain"
)

// Token kinds. A kind is part of the HMAC input, so the same string under two
// kinds gives two different tokens.
const (
	KindEmail    = "email"
	KindIP       = "ip"
	KindPhone    = "phone"
	KindIBAN     = "iban"
	KindUsername = "username"
	KindUserID   = "user_id"
)

var (
	// tokenRe matches a whole Lens token. Token output never re-matches a
	// detector: no '@', no '+', no uppercase, one colon, no dots.
	tokenRe = regexp.MustCompile(`^‹[a-z_]+:[0-9a-f]{10}›$`)

	// emailRe is an address with a dotted domain and an alphabetic TLD.
	// ASCII-only local part and domain labels are deliberate (fix round 2,
	// R1): an earlier attempt to allow "'" and Unicode letters here broke
	// token stability and idempotency (see SECURITY.md's non-goal on
	// apostrophes and non-ASCII local parts).
	emailRe = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,24}`)

	// ibanRe is a country code, two check digits, then 4-character groups,
	// compact or separated by single spaces.
	ibanRe = regexp.MustCompile(`[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?`)

	// phoneRe is E.164 only: '+', a non-zero digit, then 7 to 14 digits.
	phoneRe = regexp.MustCompile(`\+[1-9][0-9]{7,14}`)

	// ipv4Re and ipv6Re find candidates; net.ParseIP decides. ipv6Re allows
	// an optional dotted IPv4 tail, for a mixed-notation address such as
	// "2001:db8::10.0.0.1".
	ipv4Re = regexp.MustCompile(`[0-9]{1,3}(?:\.[0-9]{1,3}){3}`)
	ipv6Re = regexp.MustCompile(`[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:(?:\.[0-9]{1,3}){3})?`)
)

// Lens pseudonymizes personal data in what KissOPS sends to an agent. A nil
// *Lens is the raw mode: every method returns its input unchanged.
type Lens struct {
	secret []byte
}

// NewLens returns a Lens keyed by the org's secret.
func NewLens(secret []byte) *Lens {
	return &Lens{secret: append([]byte(nil), secret...)}
}

// Token returns the pseudonym for value: "‹kind:" + the first 10 hex
// characters of HMAC-SHA256(secret, kind+":"+normalized value) + "›". An
// empty value and a value that is already a token are returned unchanged.
func (l *Lens) Token(kind, value string) string {
	if l == nil || value == "" || tokenRe.MatchString(value) {
		return value
	}
	mac := hmac.New(sha256.New, l.secret)
	mac.Write([]byte(kind + ":" + normalize(kind, value)))
	return "‹" + kind + ":" + hex.EncodeToString(mac.Sum(nil))[:10] + "›"
}

func normalize(kind, v string) string {
	v = strings.TrimSpace(v)
	switch kind {
	case KindEmail:
		return strings.ToLower(v)
	case KindIP:
		if ip := net.ParseIP(v); ip != nil {
			return ip.String()
		}
	case KindIBAN:
		return strings.ReplaceAll(strings.ToUpper(v), " ", "")
	}
	return v
}

// String replaces personal data found in free text with tokens: email
// addresses, IBANs that pass the mod-97 check, E.164 phone numbers, and
// public IPv4 and IPv6 addresses. Private, loopback and link-local
// addresses are kept. Nothing else is detected.
func (l *Lens) String(s string) string {
	if l == nil || s == "" {
		return s
	}
	if strings.Contains(s, "@") {
		s = l.replace(s, emailRe, KindEmail, emailEnd)
	}
	if hasUpperDigit(s) {
		s = l.replace(s, ibanRe, KindIBAN, ibanEnd)
	}
	if strings.Contains(s, "+") {
		s = l.replace(s, phoneRe, KindPhone, phoneEnd)
	}
	if strings.Count(s, ":") >= 2 {
		s = l.replace(s, ipv6Re, KindIP, ipv6End)
	}
	if strings.Count(s, ".") >= 3 {
		s = l.replace(s, ipv4Re, KindIP, ipv4End)
	}
	return s
}

// replace tokenizes every match of re that check accepts. check returns the
// end of the accepted value, which may be shorter than the match, or -1.
// Scanning resumes from the accepted end (not the full regex match's end),
// so text a shrunk or rejected candidate gave up is rescanned: two IBANs
// with no separator between them, for instance, are otherwise found as one
// over-long regex match, and a suffix ibanEnd drops to shrink to a valid
// prefix would never be looked at again.
func (l *Lens) replace(s string, re *regexp.Regexp, kind string, check func(s string, start, end int) int) string {
	var b strings.Builder
	last := 0
	for pos := 0; pos < len(s); {
		rel := re.FindStringIndex(s[pos:])
		if rel == nil {
			break
		}
		loc := []int{pos + rel[0], pos + rel[1]}
		end := check(s, loc[0], loc[1])
		if end < 0 {
			pos = loc[1]
			continue
		}
		b.WriteString(s[last:loc[0]])
		b.WriteString(l.Token(kind, s[loc[0]:end]))
		last = end
		pos = end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

func emailEnd(s string, start, end int) int {
	// A match that starts inside a longer local part, or stops inside a
	// longer domain, is a fragment of a string that is not an address.
	if start > 0 && (isWord(s[start-1]) || strings.IndexByte(".%+-", s[start-1]) >= 0) {
		return -1
	}
	if end < len(s) && (isWord(s[end]) || strings.IndexByte("%+-", s[end]) >= 0) {
		return -1
	}
	return end
}

func ibanEnd(s string, start, end int) int {
	if start > 0 && isWord(s[start-1]) {
		return -1
	}
	for end > start {
		// A boundary word char right here means this candidate end is
		// mid-word (a second IBAN or a reference glued on with no space):
		// shrink and retry rather than give up, since a shorter prefix may
		// end cleanly.
		if !(end < len(s) && isWord(s[end])) && ibanValid(strings.ReplaceAll(s[start:end], " ", "")) {
			return end
		}
		// A trailing uppercase word may have been read as a last group:
		// drop the last space-separated group and try again.
		i := strings.LastIndexByte(s[start:end], ' ')
		if i < 0 {
			return -1
		}
		end = start + i
	}
	return -1
}

func phoneEnd(s string, start, end int) int {
	if start > 0 && (isWord(s[start-1]) || s[start-1] == '+') {
		return -1
	}
	// A digit right after, or another '+' immediately followed by a digit,
	// means this run is glued to a second number with no separator: which
	// digits belong to which is ambiguous, so neither is tokenized. A bare
	// trailing '+' with nothing number-shaped after it (an unrelated sigil,
	// or the end of the string) does not create that ambiguity and is kept
	// as its own character. Rejecting only this narrower shape still keeps
	// idempotency: without it, tokenizing the first of two glued numbers
	// changes what precedes the second on a rescan (a digit becomes '›').
	if end < len(s) && (isDigit(s[end]) || s[end] == '+' && end+1 < len(s) && isDigit(s[end+1])) {
		return -1
	}
	return end
}

func ipv4End(s string, start, end int) int {
	if start > 0 && (isWord(s[start-1]) || s[start-1] == '.') {
		return -1
	}
	if end < len(s) && (isWord(s[end]) || s[end] == '.' && end+1 < len(s) && isDigit(s[end+1])) {
		return -1
	}
	ip := net.ParseIP(s[start:end])
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return -1
	}
	// x.0.0.0 is how browsers and kernels write a version, never a host:
	// no real address has its last three octets all zero.
	if v4 := ip.To4(); v4 != nil && v4[1] == 0 && v4[2] == 0 && v4[3] == 0 {
		return -1
	}
	return end
}

func ipv6End(s string, start, end int) int {
	if start > 0 && (isWord(s[start-1]) || s[start-1] == ':' || s[start-1] == '.') {
		return -1
	}
	if end < len(s) && (isWord(s[end]) || s[end] == ':' || s[end] == '.' && end+1 < len(s) && isDigit(s[end+1])) {
		return -1
	}
	ip := net.ParseIP(s[start:end])
	// 2000::/3 is the whole of today's global unicast space. Checking it
	// keeps "Foo::Bar"-shaped names and short hex runs out.
	if ip == nil || ip.To4() != nil || ip[0]&0xe0 != 0x20 {
		return -1
	}
	return end
}

// ibanValid checks the length bounds and the ISO 13616 mod-97 checksum.
func ibanValid(s string) bool {
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	m := 0
	for _, c := range []byte(s[4:] + s[:4]) {
		switch {
		case c >= '0' && c <= '9':
			m = (m*10 + int(c-'0')) % 97
		case c >= 'A' && c <= 'Z':
			m = (m*100 + int(c-'A') + 10) % 97
		default:
			return false
		}
	}
	return m == 1
}

func hasUpperDigit(s string) bool {
	up, dig := false, false
	for i := 0; i < len(s) && !(up && dig); i++ {
		c := s[i]
		up = up || c >= 'A' && c <= 'Z'
		dig = dig || c >= '0' && c <= '9'
	}
	return up && dig
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlnum(c byte) bool { return isDigit(c) || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func isWord(c byte) bool  { return isAlnum(c) || c == '_' }

// Value returns v with every string passed through String. map[string]any
// and map[string]string keys are tokenized the same as values: a field name
// can itself be personal data, such as an id used as a JSON object key, and
// the precise detectors never match ordinary field names. Keys are visited
// in sorted byte order, so a run is deterministic: if two raw keys
// normalize to the same token, the key that sorts last wins, and the other
// key's value is dropped from what the agent sees. Maps and slices are
// copied, never mutated. Every other container type (including a named map
// or slice type, and map[string][]string such as http.Header) passes
// through unchanged: Value fails open rather than guessing at its shape, so
// a caller must convert it to one of the types handled here first.
func (l *Lens) Value(v any) any {
	if l == nil {
		return v
	}
	switch x := v.(type) {
	case string:
		return l.String(x)
	case map[string]any:
		out := make(map[string]any, len(x))
		for _, k := range slices.Sorted(maps.Keys(x)) {
			out[l.String(k)] = l.Value(x[k])
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(x))
		for _, k := range slices.Sorted(maps.Keys(x)) {
			out[l.String(k)] = l.String(x[k])
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = l.Value(e)
		}
		return out
	case []string:
		out := make([]string, len(x))
		for i, e := range x {
			out[i] = l.String(e)
		}
		return out
	}
	return v
}

// User returns a copy of u with its four identity fields tokenized, whatever
// they hold: a user id or a username is personal data even when it matches no
// free-text shape.
func (l *Lens) User(u *domain.UserContext) *domain.UserContext {
	if l == nil || u == nil {
		return u
	}
	return &domain.UserContext{
		ID:        l.Token(KindUserID, u.ID),
		Email:     l.Token(KindEmail, u.Email),
		Username:  l.Token(KindUsername, u.Username),
		IPAddress: l.Token(KindIP, u.IPAddress),
	}
}

// JSON passes every string value of a JSON document through String, object
// keys included (see Value); numbers are kept verbatim, HTML is not
// escaped. A document that is not a single, complete JSON value — invalid
// JSON, or valid JSON followed by trailing non-whitespace content — is an
// error.
func (l *Lens) JSON(doc []byte) ([]byte, error) {
	if l == nil {
		return doc, nil
	}
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		if err == nil {
			return nil, errors.New("privacy: trailing content after JSON value")
		}
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(l.Value(v)); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
