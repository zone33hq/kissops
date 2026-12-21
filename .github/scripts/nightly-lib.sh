# Shared by the nightly scripts: what a new user does in the first minutes,
# over HTTP, with curl and jq only. Sourced, not run. BASE is the instance's
# URL; -k because the compose install serves Caddy's local certificate.

ADMIN_EMAIL=admin@example.com

curl_k() { curl -fsS -k --max-time 20 "$@"; }

# wait_ok URL: until it answers 2xx, for three minutes.
wait_ok() {
	i=0
	until curl_k -o /dev/null "$1" 2>/dev/null; do
		i=$((i + 1))
		[ "$i" -lt 90 ] || fail "$1 never answered"
		sleep 2
	done
}

# login PASSWORD: the JSON login; prints the session cookie it returns.
login() {
	curl_k -X POST "$BASE/api/v1/auth/login" -H 'Content-Type: application/json' \
		-d "{\"email\":\"$ADMIN_EMAIL\",\"password\":\"$1\"}" | jq -er .signed_cookie
}

# api COOKIE PATH: an authenticated GET.
api() { curl_k -H "Cookie: sess=$1" "$BASE$2"; }

# create_project COOKIE SLUG: prints the project's DSN token.
create_project() {
	curl_k -X POST "$BASE/api/v1/projects" -H "Cookie: sess=$1" -H 'Content-Type: application/json' \
		-d "{\"name\":\"$2\",\"slug\":\"$2\"}" | jq -er .token.token
}

# send_error TOKEN MESSAGE: the README's "Send a first error" curl.
send_error() {
	curl_k -o /dev/null -X POST "$BASE/api/1/store/" \
		-H "X-Sentry-Auth: Sentry sentry_key=$1, sentry_version=7" \
		-H "Content-Type: application/json" \
		-d "{\"level\":\"error\",\"exception\":{\"values\":[{\"type\":\"RuntimeError\",\"value\":\"$2\"}]}}"
}

# wait_group COOKIE MESSAGE: the error group appears "within a few seconds".
wait_group() {
	i=0
	until api "$1" "/api/v1/groups?status=any&q=$2" | grep -q "$2"; do
		i=$((i + 1))
		[ "$i" -lt 30 ] || fail "the error \"$2\" never showed up in /api/v1/groups"
		sleep 2
	done
}
