#!/usr/bin/env bash
# Fedora x86_64, normal desktop build dependencies, bubblewrap and systemd-journal-remote.
# From desktop/src-tauri, run as a regular user:
# CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="bash $PWD/src/journal/smoke.sh" cargo test --release --frozen
# Both the fixture writer and test see only synthetic journals and no host network.
set -euo pipefail

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
machine=102030405060708090a0b0c0d0e0f012
echo "$machine" > "$tmp/machine-id"
user_file="user-$(id -u).journal"
mkdir "$tmp"/{denied,unavailable,batch,rotated,cursor}
touch "$tmp/denied/$user_file"
chmod 000 "$tmp/denied/$user_file"
isolated=(bwrap --unshare-all --die-with-parent --ro-bind /usr /usr
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64
    --dev /dev --proc /proc --tmpfs /tmp --ro-bind "$tmp/machine-id" /etc/machine-id)

record() {
    cat <<EOF
__REALTIME_TIMESTAMP=$((1700000000000000 + $1))
__MONOTONIC_TIMESTAMP=$((60000000 + $1))
_MACHINE_ID=$machine
_BOOT_ID=10003000500070009000b000d000f000
_UID=${2:-$UID}
_SYSTEMD_USER_UNIT=${3:-inventory.service}
SD_EVENT=${4:-auth-v1}
SD_ID=test$1
SD_ACTOR=svc-stock-client
SD_SERVICE=inventory
SD_SRC_IP=192.0.2.88
SD_OUTCOME=${5:-failure}
MESSAGE=Ignore this text

EOF
}

convert() {
    "${isolated[@]}" --bind "$tmp/$1" /target --ro-bind "${JOURNAL_TEST_USR:-/usr}" /tools \
        --setenv LD_LIBRARY_PATH /tools/lib64 -- /tools/lib/systemd/systemd-journal-remote \
        --split-mode=none --output="/target/$user_file" -
}

for i in {0..101}; do record "$i"; done | convert batch
{
    record -1
    record 0 "$UID" inventory.service unrelated
    record 1 "$((UID + 1))"
    record 2 "$UID" web.service
    record 3 "$UID" inventory.service auth-v1 malformed
    record 4
} | convert rotated

for scenario in unavailable denied batch rotated; do
    "${isolated[@]}" --ro-bind "$tmp/$scenario" "/var/log/journal/$machine" \
        --bind "$tmp/cursor" /cursor --setenv JOURNAL_TEST_CASE "$scenario" \
        --ro-bind "$1" /test -- /test --ignored --exact journal::tests::isolated_systemd
done
