#!/bin/sh
# The README's production install, run as a new user runs it on a clean
# machine: copy .env.example, fill in what it asks for, `docker compose up -d`
# (which builds the image from the checkout), then sign in and send a first
# error the way the README shows.
#
#   sh .github/scripts/nightly-install.sh docker-compose.yml
#   sh .github/scripts/nightly-install.sh docker-compose.pg.yml
#
# DOMAIN=localhost: Caddy then serves https://localhost from its own local CA
# instead of asking Let's Encrypt, so the request still goes through Caddy and
# TLS without a public name. Ports 80 and 443 must be free. The stack is left
# running for the caller's log step and teardown.
set -eu
compose=${1:?usage: $0 docker-compose.yml|docker-compose.pg.yml}
. "$(dirname "$0")/nightly-lib.sh"
BASE=https://localhost

fail() {
	echo "::error::$*"
	docker compose -f "$compose" ps -a || true
	docker compose -f "$compose" logs --no-color --tail 200 || true
	exit 1
}

# set_env KEY VALUE: the line in .env, commented out or not, now says KEY=VALUE.
set_env() {
	if grep -q "^#\{0,1\}$1=" .env; then
		sed -i "s|^#\{0,1\}$1=.*|$1=$2|" .env
	else
		echo "$1=$2" >> .env
	fi
}

password=$(openssl rand -hex 16)
cp .env.example .env
set_env DOMAIN localhost
set_env BASE_URL "$BASE"
set_env INIT_ADMIN_EMAIL "$ADMIN_EMAIL"
set_env INIT_ADMIN_PASSWORD "$password"
set_env COOKIE_SECRET "$(openssl rand -hex 32)"
set_env ACME_EMAIL "$ADMIN_EMAIL"
if [ "$compose" = docker-compose.pg.yml ]; then
	# "set PG_PASSWORD and PG_APP_PASSWORD too"
	set_env PG_PASSWORD "$(openssl rand -hex 16)"
	set_env PG_APP_PASSWORD "$(openssl rand -hex 16)"
fi
mkdir -p backups && sudo chown 65532:65532 backups

docker compose -f "$compose" up -d || fail "docker compose up failed"

wait_ok "$BASE/healthz"
cookie=$(login "$password") || fail "the admin from .env cannot sign in"
api "$cookie" /api/v1/auth/me > /dev/null || fail "/api/v1/auth/me refused the new session"
token=$(create_project "$cookie" nightly) || fail "creating a project failed"
marker="nightly-install-$(date -u +%Y%m%dT%H%M%SZ)"
send_error "$token" "$marker" || fail "the README's store request was refused"
wait_group "$cookie" "$marker"
echo "install with $compose: healthy, signed in, first error grouped"
