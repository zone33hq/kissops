#!/bin/sh
# An upgrade as a user does it: the latest release runs with the README's
# `docker run`, holds an account, a project and an error; the container is
# replaced by an image built from this checkout on the same volume, with the
# same environment. The data, the password and the session issued before the
# upgrade must all still work after it.
#
#   sh .github/scripts/nightly-upgrade.sh ghcr.io/<owner>/kissops:latest
#
# or with OLD_IMAGE in the environment. Port 8080 must be free.
set -eu
old=${1:-${OLD_IMAGE:?pass the published image to upgrade from}}
. "$(dirname "$0")/nightly-lib.sh"
BASE=http://localhost:8080
name=nightly-upgrade
volume=nightly-upgrade-data

fail() {
	echo "::error::$*"
	docker logs --tail 200 "$name" || true
	exit 1
}

password=$(openssl rand -hex 16)
secret=$(openssl rand -hex 32)
start() {
	docker rm -f "$name" > /dev/null 2>&1 || true
	docker run -d --name "$name" -p 8080:8080 -v "$volume:/data" \
		-e COOKIE_SECRET="$secret" \
		-e INIT_ADMIN_EMAIL="$ADMIN_EMAIL" \
		-e INIT_ADMIN_PASSWORD="$password" \
		-e BASE_URL="$BASE" \
		-e SQLITE_PATH=/data/kissops.db \
		"$1" > /dev/null
	wait_ok "$BASE/healthz"
}

docker pull -q "$old"
echo "from: $old ($(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "$old"))"
docker volume rm "$volume" > /dev/null 2>&1 || true
start "$old"
cookie=$(login "$password") || fail "the released image: the admin cannot sign in"
token=$(create_project "$cookie" upgrade) || fail "the released image: creating a project failed"
marker="nightly-upgrade-$(date -u +%Y%m%dT%H%M%SZ)"
send_error "$token" "$marker" || fail "the released image refused the error"
wait_group "$cookie" "$marker"

docker build -q -t kissops:nightly . > /dev/null
echo "to: an image built from $(git rev-parse --short HEAD)"
docker stop -t 30 "$name" > /dev/null
start kissops:nightly

api "$cookie" /api/v1/auth/me > /dev/null || fail "the session issued before the upgrade is refused after it"
cookie2=$(login "$password") || fail "the admin cannot sign in after the upgrade"
api "$cookie2" /api/v1/projects | grep -q '"upgrade"' || fail "the project created before the upgrade is gone"
api "$cookie2" "/api/v1/groups?status=any&q=$marker" | grep -q "$marker" ||
	fail "the error sent before the upgrade is gone"
send_error "$token" "$marker" || fail "the project's DSN is refused after the upgrade"
docker rm -f "$name" > /dev/null
echo "upgrade: data, password, session and DSN survived"
