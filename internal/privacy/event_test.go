// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package privacy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
)

// eventJSON serialises the whole event; comparing snapshots by value matters
// because ShieldErrorEvent mutates through pointers and slices, which a
// struct copy would share.
func eventJSON(t *testing.T, e *domain.ErrorEvent) string {
	t.Helper()
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestShieldErrorEvent(t *testing.T) {
	stripeKey := "sk_" + "live_TESTONLY0000000000000000"
	jwt := "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiJ0ZXN0b25seSJ9" + "." + "c2lnbmF0dXJlLXRlc3Q"
	e := &domain.ErrorEvent{
		Message:  "charge failed with " + stripeKey,
		ExcType:  "CardError",
		ExcValue: "declined 4111 1111 1111 1111",
		StackTrace: []domain.StackFrame{{
			Function:    "charge",
			Module:      "billing.charge",
			Filename:    "https://shop.example/checkout?session=frame-sess-2424",
			AbsPath:     "https://shop.example/checkout?session=frame-sess-2424",
			ContextLine: `stripe.api_key = "` + stripeKey + `"`,
			PreContext:  []string{`token = request.args.get("token")`, "auth = '" + jwt + "'"},
			PostContext: []string{`password = "hunter2"`},
			Vars:        map[string]any{"password": "vars-pass-1111", "amount": float64(42)},
		}},
		Tags:  map[string]string{"session": "sess-val-3131", "release": "1.2.3"},
		Extra: map[string]any{"api_key": "extra-key-77777", "cart": "3 items"},
		Request: &domain.RequestContext{
			URL:         "https://shop.example/reset?token=reset-tok-98765",
			Method:      "POST",
			QueryString: "token=query-tok-4545&lang=fr",
			Headers:     map[string]string{"Authorization": "Bearer abcDEF123456789xyz", "Content-Type": "application/json"},
			Cookies:     "sessionid=cookie-val-5555",
			Data:        map[string]any{"card_number": "4242424242424242", "qty": float64(1)},
		},
		User: &domain.UserContext{ID: "u1", Email: "bob@example.com", Username: "bob", IPAddress: "203.0.113.9"},
		Breadcrumbs: []domain.Breadcrumb{{
			Message: "GET https://u:pw-secret-1@internal.example/x",
			Data:    map[string]any{"authorization": "Basic dXNlcjpwYXNz", "status": float64(200)},
		}},
		Release: "1.2.3",
	}
	ShieldErrorEvent(e)

	dump := eventJSON(t, e)
	for _, secret := range []string{
		"TESTONLY", "4111 1111 1111 1111", "vars-pass-1111", "sess-val-3131", "extra-key-77777",
		"reset-tok-98765", "query-tok-4545", "abcDEF123456789xyz", "cookie-val-5555", "4242424242424242",
		"pw-secret-1", "dXNlcjpwYXNz", "frame-sess-2424", jwt,
	} {
		if strings.Contains(dump, secret) {
			t.Errorf("secret %q survived Shield", secret)
		}
	}

	f := e.StackTrace[0]
	if f.Vars["amount"] != float64(42) || e.Request.Data.(map[string]any)["qty"] != float64(1) {
		t.Error("non-sensitive values must survive")
	}
	if e.Request.Headers["Content-Type"] != "application/json" || e.Tags["release"] != "1.2.3" {
		t.Error("non-sensitive headers and tags must survive")
	}
	if e.Request.QueryString != "token=[Filtered]&lang=fr" {
		t.Errorf("query string = %q", e.Request.QueryString)
	}
	if e.Request.Cookies != Filtered {
		t.Errorf("cookies = %q, want %q", e.Request.Cookies, Filtered)
	}
	if *e.User != (domain.UserContext{ID: "u1", Email: "bob@example.com", Username: "bob", IPAddress: "203.0.113.9"}) {
		t.Error("user identity is Lens's job and must be left untouched")
	}
	if f.Function != "charge" || f.Module != "billing.charge" || e.ExcType != "CardError" {
		t.Error("function, module and exception type must survive")
	}
	if want := "https://shop.example/checkout?session=" + Filtered; f.Filename != want || f.AbsPath != want {
		t.Errorf("frame paths: filename %q abs_path %q, want %q", f.Filename, f.AbsPath, want)
	}
	// Code context gets the patterns only: a name is not a credential, and a
	// literal in code is a documented non-goal.
	if f.PreContext[0] != `token = request.args.get("token")` || f.PostContext[0] != `password = "hunter2"` {
		t.Errorf("code context: %q / %q", f.PreContext[0], f.PostContext[0])
	}

	ShieldErrorEvent(e)
	if again := eventJSON(t, e); again != dump {
		t.Errorf("ShieldErrorEvent is not idempotent:\nonce  %s\ntwice %s", dump, again)
	}
	ShieldErrorEvent(nil) // must not panic
	ShieldErrorEvent(&domain.ErrorEvent{})
}

func TestShieldErrorEventStringBody(t *testing.T) {
	e := &domain.ErrorEvent{Request: &domain.RequestContext{Data: "user=bob&password=form-pass-6262&next=%2F"}}
	ShieldErrorEvent(e)
	if got, want := e.Request.Data, "user=bob&password=[Filtered]&next=%2F"; got != want {
		t.Errorf("form body = %q, want %q", got, want)
	}
}

// TestShieldErrorEventJSONStringBody covers a string request body that is a
// whole JSON object: it must go through ShieldRaw (checked structurally by
// key) instead of ShieldQuery (checked as form-encoded key=value pairs), so
// "password" is recognised even though the body has no '&' or '='.
func TestShieldErrorEventJSONStringBody(t *testing.T) {
	e := &domain.ErrorEvent{Request: &domain.RequestContext{
		Data: `{"email":"bob@example.com","password":"hunter2-json-body"}`,
	}}
	ShieldErrorEvent(e)
	if got, want := e.Request.Data, `{"email":"bob@example.com","password":"[Filtered]"}`; got != want {
		t.Errorf("json body = %q, want %q", got, want)
	}
}

// TestShieldErrorEventJSONArrayStringBody covers a string request body that
// is a whole JSON array rather than an object: also read structurally.
func TestShieldErrorEventJSONArrayStringBody(t *testing.T) {
	e := &domain.ErrorEvent{Request: &domain.RequestContext{
		Data: `[{"token":"arr-tok-9191"},"ok"]`,
	}}
	ShieldErrorEvent(e)
	if got, want := e.Request.Data, `[{"token":"[Filtered]"},"ok"]`; got != want {
		t.Errorf("json array body = %q, want %q", got, want)
	}
}
