#!/bin/sh
# Collect our own example app logs on both sides of a QNX guest reboot.
set -eu
umask 077
export LC_ALL=C

fail() {
    printf '%s\n' "$*" >&2
    exit 2
}

if [ "$#" -ne 2 ]; then
    fail "Usage: sh $0 before|after ABSOLUTE_PACKET_DIRECTORY"
fi
phase=$1
packet=$2
case "$phase" in before|after) ;; *) fail "Expected before or after" ;; esac
case "$packet" in /*) ;; *) fail "Use an absolute directory on the guest's persistent filesystem" ;; esac
[ "$(uname -s)" = QNX ] || fail "Use the licensed QNX 8.0 guest shell"
release=$(uname -r)
case "$release" in 8.0|8.0.[0-9]*) ;; *) fail "Expected QNX 8.0, found $release" ;; esac
for utility in pidin slog2info awk tar; do
    command -v "$utility" >/dev/null || fail "Missing $utility on the guest"
done

qtime=$(pidin syspage=qtime)
boot_id=$(printf '%s\n' "$qtime" | awk '
    { for (i = 1; i <= NF; i++) if ($i ~ /^boot:[0-9a-fA-F]+$/) { print tolower($i); n++ } }
    END { if (n != 1) exit 1 }
') || fail "Could not read one boot timestamp from pidin syspage=qtime"
case "${boot_id#boot:}" in *[1-9a-f]*) ;; *) fail "QNX reported an unset boot timestamp" ;; esac

archive_packet() {
    temporary_archive="$packet.tar.$$"
    tar -cf "$temporary_archive" -C "$packet" run-id.txt before after
    mv "$temporary_archive" "$packet.tar"
}

if [ "$phase" = before ]; then
    mkdir "$packet"
    printf 'ih-%s-%s\n' "$(date +%s)" "$$" > "$packet/run-id.txt"
    instance=original
else
    [ -s "$packet/before/boot-id.txt" ] || fail "Missing before capture on the persistent guest filesystem"
    [ -s "$packet/run-id.txt" ] || fail "Missing packet run ID"
    [ "$boot_id" != "$(cat "$packet/before/boot-id.txt")" ] ||
        fail "Boot timestamp is unchanged. Reboot the QNX guest before running after."
    [ "$release" = "$(cat "$packet/before/release.txt")" ] ||
        fail "The guest's QNX release changed between captures"
    [ ! -e "$packet.tar" ] || fail "Archive already exists: $packet.tar"
    if [ -d "$packet/after" ]; then
        [ "$boot_id" = "$(cat "$packet/after/boot-id.txt")" ] ||
            fail "The existing after capture belongs to a different boot"
        archive_packet
        printf 'Transfer to the Mac: %s.tar\n' "$packet"
        exit 0
    fi
    instance=replacement
fi

run_id=$(cat "$packet/run-id.txt")
case "$run_id" in ih-*[!0-9-]*) fail "Invalid packet run ID" ;; ih-*) ;; *) fail "Invalid packet run ID" ;; esac
stage="$packet/.$phase.$$"
mkdir "$stage"
stop_file="$stage/.stop"
producer=
cleanup() {
    if [ -n "$producer" ]; then
        touch "$stop_file"
        wait "$producer" || true
        producer=
    fi
}
trap cleanup 0
trap 'exit 2' HUP INT TERM

buffer="ih_${phase}_$$"
anchor="IH start run=$run_id boot=$boot_id instance=$instance"
if [ "$phase" = before ]; then
    event="IH incident run=$run_id example application failure"
else
    event="IH healthy run=$run_id replacement active"
fi

(
    printf '%s\n' "$anchor"
    printf '%s\n' "$event"
    while [ ! -f "$stop_file" ]; do sleep 1; done
) > "/dev/slog2/stdout/$buffer,1" &
producer=$!

observed_pid=
for attempt in 1 2 3 4 5; do
    if slog2info -f -b "$buffer" > "$stage/slog2.log"; then
        observed_pid=$(awk -v buffer="$buffer" -v anchor="$anchor" -v event="$event" '
            $2 ~ ("^" buffer "\\.[1-9][0-9]*$") {
                if (substr($0, length($0) - length(anchor) + 1) == anchor) a = $2
                if (substr($0, length($0) - length(event) + 1) == event) e = $2
            }
            END { if (a != "" && a == e) { sub(/^.*\./, "", a); print a } }
        ' "$stage/slog2.log")
        [ -z "$observed_pid" ] || break
    fi
    sleep 1
done
[ -n "$observed_pid" ] || fail "The native export did not contain both app markers. Inspect $stage/slog2.log"

printf '%s\n' "$qtime" > "$stage/pidin-qtime.txt"
printf '%s\n' "$boot_id" > "$stage/boot-id.txt"
printf '%s\n' "$observed_pid" > "$stage/pid.txt"
printf '%s\n' "$anchor" > "$stage/anchor.txt"
printf '%s\n' "$event" > "$stage/event.txt"
printf '%s\n' "$release" > "$stage/release.txt"
printf 'slog2info -f -b %s\n' "$buffer" > "$stage/command.txt"
date +%s > "$stage/epoch.txt"
date -u '+%Y-%m-%dT%H:%M:%SZ' > "$stage/utc.txt"
uname -srm > "$stage/platform.txt"
cleanup
rm -f "$stop_file"
mv "$stage" "$packet/$phase"
sync

if [ "$phase" = before ]; then
    printf 'Saved original app PID %s at %s. Reboot the guest, then run after with the same directory.\n' \
        "$observed_pid" "$boot_id"
else
    archive_packet
    printf 'Saved replacement app PID %s at %s. Transfer to the Mac: %s.tar\n' \
        "$observed_pid" "$boot_id" "$packet"
fi
