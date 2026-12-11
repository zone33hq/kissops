// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package privacy

import "testing"

func TestIsSensitiveKey(t *testing.T) {
	cases := map[string]bool{
		// sensitive: single segments
		"password": true, "Password": true, "user_password": true, "passwd": true,
		"pwd": true, "secret": true, "client_secret": true, "token": true,
		"access_token": true, "accessToken": true, "OAuthToken": true,
		"apikey": true, "APIKey": true, "api_key": true, "apiKey": true, "X-Api-Key": true,
		"auth": true, "Authorization": true, "proxy-authorization": true,
		"X-Sentry-Auth": true, "credentials": true, "session": true, "sessionid": true,
		"sessionId": true, "csrf": true, "x-csrf-token": true, "xsrf": true,
		"Cookie": true, "set-cookie": true, "cvv": true, "cvc": true, "jwt": true,
		"X-Amz-Signature": true, "private_key": true, "privateKey": true,
		"card_number": true, "cardNumber": true, "credit_card": true,
		"cardnumber": true, "creditcard": true,
		"user.password": true, "sentry_key": true,
		"accesskey": true, "AccessKey": true, "access_key": true, "accountkey": true,
		"AccountKey": true, "account_key": true, "sharedaccesskey": true, "SharedAccessKey": true,
		"sig": true,
		// not sensitive
		"author": false, "authored_by": false, "tokens_used": false, "keyboard": false,
		"key": false, "public_key_id": false, "card": false, "number": false,
		"passenger": false, "session_count": true, // Sentry parity: "session" is a credential segment
		"signal": false, "access_level": false, "account_id": false,
		"email": false, "user_id": false, "ip_address": false, "Content-Type": false, "": false,
	}
	for name, want := range cases {
		if got := IsSensitiveKey(name); got != want {
			t.Errorf("IsSensitiveKey(%q) = %v, want %v", name, got, want)
		}
	}
}
