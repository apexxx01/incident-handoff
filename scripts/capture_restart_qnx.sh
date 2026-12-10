#!/bin/sh
# Run and record a disposable application failure and replacement on one QNX boot.
set -eu
umask 077
export LC_ALL=C

fail() {
    printf '%s\n' "$*" >&2
    exit 2
}

[ "$#" -eq 1 ] || [ "$#" -eq 2 ] || fail "Usage: sh $0 ABSOLUTE_FRESH_PACKET_DIRECTORY [ABSOLUTE_PROBE_BINARY]"
packet=$1
probe=${2-}
case "$packet" in /*[!/]) ;; *) fail "Use an absolute packet directory without a trailing slash" ;; esac
if [ "$#" -eq 2 ]; then
    case "$probe" in /*) ;; *) fail "Use an absolute path to the probe binary" ;; esac
    [ -f "$probe" ] && [ -x "$probe" ] || fail "Probe binary is missing or not executable: $probe"
fi
[ "$(uname -s)" = QNX ] || fail "Use the licensed QNX 8.0 guest shell"
release=$(uname -r)
case "$release" in 8.0|8.0.[0-9]*) ;; *) fail "Expected QNX 8.0, found $release" ;; esac
platform=$(uname -srm)
for utility in pidin slog2info awk tar; do
    command -v "$utility" >/dev/null || fail "Missing $utility on the guest"
done
[ ! -e "$packet.tar" ] || fail "Archive already exists at $packet.tar"
mkdir "$packet" || fail "Use a fresh packet directory with an existing parent"
mkdir "$packet/before" "$packet/after"

capture_boot() {
    qtime=$(pidin syspage=qtime)
    boot_id=$(printf '%s\n' "$qtime" | awk '
        { for (i = 1; i <= NF; i++) if ($i ~ /^boot:[0-9a-fA-F]+$/) { print tolower($i); n++ } }
        END { if (n != 1) exit 1 }
    ') || fail "Could not read one boot timestamp from pidin syspage=qtime"
    case "${boot_id#boot:}" in *[1-9a-f]*) ;; *) fail "QNX reported an unset boot timestamp" ;; esac
}

run_id="ih-$(date +%s)-$$"
if [ -n "$probe" ]; then
    mode=restart-sigabrt-v1
    termination_file=termination.txt
    missing_config="$packet/test-service.conf"
    event="IH incident run=$run_id service configuration open failed: ENOENT"
else
    mode=restart-v1
    termination_file=exit-status.txt
    event="IH incident run=$run_id controlled service event"
fi
printf '%s\n' "$run_id" > "$packet/run-id.txt"
printf '%s\n' "$mode" > "$packet/mode.txt"
stop_file="$packet/.stop"
temporary_archive="$packet/.packet.tar"
replacement_pid=
cleanup() {
    if [ -n "$replacement_pid" ]; then
        : > "$stop_file" || true
        wait "$replacement_pid" || true
    fi
    rm -f "$stop_file" "$temporary_archive"
}
trap cleanup 0
trap 'exit 2' HUP INT TERM

sample_app() {
    # Open stdout in the background child so slogger2 owns the child's PID.
    exec > "/dev/slog2/stdout/$1,1"
    printf '%s\n' "$2"
    printf '%s\n' "$event"
    if [ "$3" = original ]; then
        exit 42
    fi
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        [ ! -f "$stop_file" ] || exit 0
        sleep 1
    done
    exit 1
}

markers_match() {
    awk -v expected_set="$1" -v anchor="$2" -v event="$event" '
        $2 == expected_set && $3 ~ /^stdout\*?$/ && $4 == "0" {
            sub(/^[ \t]*[^ \t]+[ \t]+[^ \t]+[ \t]+[^ \t]+[ \t]+[^ \t]+[ \t]+/, "")
            if ($0 == anchor) { anchors++; anchor_line = NR }
            if ($0 == event) { events++; event_line = NR }
        }
        END { exit !(anchors == 1 && events == 1 && anchor_line < event_line) }
    ' "$3"
}

write_phase() {
    folder=$1
    phase_pid=$2
    phase_anchor=$3
    shift 3
    printf '%s\n' "$qtime" > "$folder/pidin-qtime.txt"
    printf '%s\n' "$boot_id" > "$folder/boot-id.txt"
    printf '%s\n' "$phase_pid" > "$folder/pid.txt"
    printf '%s\n' "$phase_anchor" > "$folder/anchor.txt"
    printf '%s\n' "$event" > "$folder/event.txt"
    printf '%s\n' "$release" > "$folder/release.txt"
    printf '%s\n' "$platform" > "$folder/platform.txt"
    printf 'slog2info -f %s %s\n' "$1" "$2" > "$folder/command.txt"
    date +%s > "$folder/epoch.txt"
    date -u '+%Y-%m-%dT%H:%M:%SZ' > "$folder/utc.txt"
}

capture_boot
original_boot=$boot_id
before_buffer="ih_before_$$"
before_anchor="IH start run=$run_id boot=$boot_id instance=original"
if [ -n "$probe" ]; then
    "$probe" crash "/dev/slog2/stdout/$before_buffer,1" "$before_anchor" "$run_id" "$missing_config" \
        > "$packet/$termination_file" || fail "Probe did not verify a native SIGABRT"
    original_pid=$(awk '
        /^waitpid pid=[1-9][0-9]* kind=signal signal=SIGABRT$/ { print substr($2, 5); valid++ }
        END { exit !(NR == 1 && valid == 1) }
    ' "$packet/$termination_file") || fail "Could not verify the original probe's waitpid receipt"
    termination=SIGABRT
    cat "$packet/$termination_file"
else
    (sample_app "$before_buffer" "$before_anchor" original) &
    original_pid=$!
    exit_status=0
    wait "$original_pid" || exit_status=$?
    [ "$exit_status" -eq 42 ] || fail "Expected original app exit 42, observed $exit_status"
    printf '%s\n' "$exit_status" > "$packet/$termination_file"
    termination='status 42'
fi

# The original is gone. Read only its retained native buffer before starting a replacement.
retained_file="/dev/shmem/slogger2/$before_buffer.$original_pid"
before_log="$packet/before/slog2.log"
if ! slog2info -f -l "$retained_file" > "$before_log" ||
    ! markers_match "$before_buffer.$original_pid" "$before_anchor" "$before_log"; then
    fail "Original PID $original_pid terminated with $termination but its retained slog2 buffer could not be verified. Inspect $before_log"
fi
write_phase "$packet/before" "$original_pid" "$before_anchor" -l "$retained_file"
printf 'Original PID %s terminated with %s. Saved its retained slog2 export at %s.\n' \
    "$original_pid" "$termination" "$original_boot"

capture_boot
[ "$boot_id" = "$original_boot" ] || fail "The QNX boot timestamp changed during capture"
after_buffer="ih_after_$$"
after_anchor="IH start run=$run_id boot=$boot_id instance=replacement"
if [ -n "$probe" ]; then
    "$probe" replacement "/dev/slog2/stdout/$after_buffer,1" "$after_anchor" "$run_id" "$missing_config" "$stop_file" &
else
    (sample_app "$after_buffer" "$after_anchor" replacement) &
fi
replacement_pid=$!
[ "$replacement_pid" != "$original_pid" ] || fail "The replacement reused the original PID"

after_log="$packet/after/slog2.log"
captured=no
for _ in 1 2 3 4 5; do
    if slog2info -f -b "$after_buffer" > "$after_log" &&
        markers_match "$after_buffer.$replacement_pid" "$after_anchor" "$after_log"; then
        captured=yes
        break
    fi
    sleep 1
done
[ "$captured" = yes ] || fail "The replacement's slog2 buffer could not be verified. Inspect $after_log"
write_phase "$packet/after" "$replacement_pid" "$after_anchor" -b "$after_buffer"

: > "$stop_file"
wait "$replacement_pid" || fail "The replacement did not complete its capture window"
completed_pid=$replacement_pid
replacement_pid=
tar -cf "$temporary_archive" -C "$packet" run-id.txt mode.txt "$termination_file" before after
mv "$temporary_archive" "$packet.tar"
sync
printf 'Saved replacement PID %s at %s. Transfer to the Mac at %s.tar\n' \
    "$completed_pid" "$boot_id" "$packet"
