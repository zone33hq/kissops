#!/bin/sh
# KissOPS Postgres backup: the pg_dump companion of a Postgres install.
# The server image has no pg_dump, so this runs in a postgres:16-alpine
# container next to it, every 24h:
#
#   pg_dump -Fc  ->  /backups/kissops-<UTC>.dump   (checked with pg_restore --list)
#   keep the newest KISSOPS_BACKUP_KEEP (default 7)
#   report it to KISSOPS_SELF_DSN, source "kissops-db", like any customer backup
#
# Restore: pg_restore --clean --if-exists -d kissops /backups/kissops-<UTC>.dump
#
# Env: PGHOST PGUSER PGPASSWORD PGDATABASE (libpq), KISSOPS_BACKUP_KEEP,
# KISSOPS_SELF_DSN (optional), BACKUP_EVERY_SECONDS (default 86400).
set -u

DIR=/backups
KEEP=${KISSOPS_BACKUP_KEEP:-7}
EVERY=${BACKUP_EVERY_SECONDS:-86400}
mkdir -p "$DIR"

# PID 1 in a container ignores SIGTERM unless it traps it: without this,
# `docker stop` waits its 10s and kills. The sleep runs in the background so
# the trap fires at once instead of after a day.
trap 'exit 0' TERM INT

# report FILE SIZE MS: POST <base>/v1/backup/report, base and token from the DSN
# (scheme://token@host[:port][/prefix]/<id>).
report() {
	dsn=${KISSOPS_SELF_DSN:-}
	[ -n "$dsn" ] || return 0
	scheme=${dsn%%://*}
	rest=${dsn#*://}
	token=${rest%%@*}
	hostpath=${rest#*@}
	base="$scheme://${hostpath%/*}"
	body=$(printf '{"source":"kissops-db","size_bytes":%s,"file":"%s","duration_ms":%s}' "$2" "$1" "$3")
	if ! wget -q -O /dev/null --header "Authorization: Bearer $token" \
		--header "Content-Type: application/json" --post-data "$body" "$base/v1/backup/report"; then
		echo "pg-backup: report to $base failed" >&2
	fi
}

while :; do
	start=$(date +%s)
	name="kissops-$(date -u +%Y%m%dT%H%M%SZ).dump"
	tmp="$DIR/.$name.tmp"
	if pg_dump -Fc -f "$tmp" && pg_restore --list "$tmp" >/dev/null; then
		# The rename is what makes a dump visible: a crash before it leaves
		# only a dot-file, never a truncated dump that looks restorable.
		mv "$tmp" "$DIR/$name"
		size=$(wc -c <"$DIR/$name" | tr -d ' ')
		ms=$((($(date +%s) - start) * 1000))
		ls "$DIR"/kissops-*.dump 2>/dev/null | sort -r | tail -n +$((KEEP + 1)) | while read -r old; do rm -f "$old"; done
		echo "pg-backup: $name $size bytes"
		report "$name" "$size" "$ms"
	else
		# Nothing is reported: a backup that never arrives is what the
		# kissops-db schedule pages about once its grace runs out.
		rm -f "$tmp"
		echo "pg-backup: pg_dump failed" >&2
	fi
	sleep "$EVERY" &
	wait $!
done
