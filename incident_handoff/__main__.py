import argparse
import hashlib
import json
import re
import sys
import tempfile
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

from .evidence import (
    MAX_CAPTURE_BYTES, MAX_METADATA_BYTES, InputError, Request, bounded_read, correlate, find_anchor,
    parse_capture, read_capture, read_metadata, required_text,
)
from .packet import capture_input
from .report import STATUS, demo_index, write_report


def write_json(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2)
        stream.write("\n")


def pack_capture(args):
    log = args.log.resolve()
    digest, records = parse_capture(log)
    find_anchor(records, args.anchor)
    data = {
        "version": 1,
        "target": args.target,
        "session": args.session,
        "instance": args.instance,
        "anchor": args.anchor,
        "release": args.release,
        "origin": args.origin,
        "kind": args.kind,
        "log": log.name,
        "sha256": digest,
    }
    manifest = log.with_suffix(log.suffix + ".capture.json")
    write_json(manifest, data)
    try:
        read_capture(manifest)
    except (InputError, OSError):
        manifest.unlink()
        raise
    return manifest


def synthetic_demo(args):
    output = new_output(args.output, "incident-handoff-demo-")
    inputs = output / "inputs"
    inputs.mkdir()
    incident = "IH incident: first app instance failed"
    anchor = "IH start: original instance"
    request_path = inputs / "request.json"
    write_json(request_path, {
        "version": 1, "target": "sample-target", "session": "boot-1",
        "instance": "original", "code": 0, "event": incident,
    })
    request = Request.read(request_path)
    manifests = []
    for stem, session, instance, marker, pid in (
        ("original", "boot-1", "original", anchor, 4104),
        ("replacement", "boot-1", "replacement", "IH start: replacement instance", 5286),
        ("another-boot", "boot-2", "original", anchor, 4104),
    ):
        log = inputs / f"{stem}.log"
        event = "IH replacement healthy" if instance == "replacement" else incident
        log.write_text(
            f"1796844000.000 support.{pid} evidence* 0 {marker}\n"
            f"1796844000.050 support.{pid} evidence 0 {event}\n",
            encoding="utf-8",
        )
        manifests.append(pack_capture(argparse.Namespace(
            log=log, target="sample-target", session=session, instance=instance,
            anchor=marker, release="8.0", kind="sample",
            origin="Authored using the documented slog2info epoch format",
        )))

    original, replacement, another_boot = manifests
    cases = []
    for name, label, sources in (
        ("01-replacement", "1. Replacement app only", [replacement]),
        ("02-reused-pid", "2. Same process ID after a reboot", [replacement, another_boot]),
        ("03-right-capture", "3. Retained capture from the original app", [replacement, original]),
    ):
        result = correlate(request, sources)
        write_report(result, output / name, overview=True)
        cases.append((name, label, result["status"]))
    return demo_index(output, cases)


def read_note(path):
    try:
        return bounded_read(path, MAX_METADATA_BYTES).decode("utf-8").strip()
    except UnicodeError as error:
        raise InputError(f"{path.name}: expected UTF-8 capture metadata") from error


def read_collector_phase(source, phase, run_id, instance, mode):
    folder = source / phase
    boot = read_note(folder / "boot-id.txt")
    qtime = read_note(folder / "pidin-qtime.txt")
    boot_fields = re.findall(r"(?<!\S)boot:([0-9a-fA-F]+)(?!\S)", qtime)
    if len(boot_fields) != 1 or not int(boot_fields[0], 16) or boot != f"boot:{boot_fields[0].lower()}":
        raise InputError(f"{phase}: boot ID does not match the QNX qtime entry")
    boot_epoch = int(boot_fields[0], 16)

    release = read_note(folder / "release.txt")
    platform = read_note(folder / "platform.txt")
    if not re.fullmatch(r"8\.0(?:\.[0-9]+)?", release) or not platform.startswith(f"QNX {release} "):
        raise InputError(f"{phase}: inconsistent QNX 8.0 version metadata")

    epoch = read_note(folder / "epoch.txt")
    utc = read_note(folder / "utc.txt")
    try:
        clock = datetime.strptime(utc, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        if not epoch.isascii() or not epoch.isdecimal() or abs(clock.timestamp() - int(epoch)) > 1:
            raise ValueError("UTC and epoch timestamps differ")
    except (OverflowError, ValueError) as error:
        raise InputError(f"{phase}: invalid capture clock: {error}") from error

    expected_anchor = f"IH start run={run_id} boot={boot} instance={instance}"
    if mode == "restart-sigabrt-v1":
        expected_event = f"IH incident run={run_id} service configuration open failed: ENOENT"
    elif mode == "restart-v1":
        expected_event = f"IH incident run={run_id} controlled service event"
    elif phase == "before":
        expected_event = f"IH incident run={run_id} example application failure"
    else:
        expected_event = f"IH healthy run={run_id} replacement active"
    if read_note(folder / "anchor.txt") != expected_anchor or read_note(folder / "event.txt") != expected_event:
        raise InputError(f"{phase}: collector markers do not match the boot and app instance")

    path = folder / "slog2.log"
    digest, records = parse_capture(path)
    anchor = find_anchor(records, expected_anchor)
    pid = read_note(folder / "pid.txt")
    if pid != str(anchor.pid):
        raise InputError(f"{phase}: recorded PID does not match the native instance anchor")

    base = anchor.buffer_set.rsplit(".", 1)[0]
    command = read_note(folder / "command.txt")
    expected_command = (
        f"slog2info -f -l /dev/shmem/slogger2/{anchor.buffer_set}"
        if mode != "reboot" and phase == "before"
        else f"slog2info -f -b {base}"
    )
    if not re.fullmatch(rf"ih_{phase}_[0-9]+", base) or command != expected_command:
        raise InputError(f"{phase}: native buffer set does not match the collector command")

    matches = [
        row for row in records
        if row.line > anchor.line and row.buffer_set == anchor.buffer_set
        and row.buffer == anchor.buffer and row.message == expected_event
    ]
    if len(matches) != 1:
        raise InputError(f"{phase}: expected one collector event; found {len(matches)}")
    if not boot_epoch <= Decimal(anchor.time) <= Decimal(matches[0].time) < int(epoch) + 1:
        raise InputError(f"{phase}: native record timestamps are inconsistent with boot and export time")
    return {
        "path": path, "digest": digest, "boot": boot, "anchor": expected_anchor,
        "event": expected_event, "release": release, "platform": platform, "utc": utc,
        "epoch": int(epoch), "pid": anchor.pid, "code": matches[0].code, "command": command,
        "selected": (anchor, matches[0]), "boot_epoch": boot_epoch,
    }


def termination_evidence(pid):
    return {
        "source": "termination.txt", "method": "waitpid", "pid": pid,
        "kind": "signal", "signal": "SIGABRT", "controlled": True,
    }


def load_pair(source):
    run_id = read_note(source / "run-id.txt")
    if not re.fullmatch(r"ih-[0-9]+-[0-9]+", run_id):
        raise InputError("invalid collector run ID")
    mode_path = source / "mode.txt"
    exit_path = source / "exit-status.txt"
    termination_path = source / "termination.txt"
    mode = read_note(mode_path) if mode_path.exists() else "reboot"
    if mode == "restart-v1":
        if termination_path.exists() or not exit_path.exists() or read_note(exit_path) != "42":
            raise InputError("legacy restart mode requires a supervised exit status of 42")
    elif mode == "restart-sigabrt-v1":
        if exit_path.exists() or not termination_path.exists():
            raise InputError("signal restart mode requires a native waitpid termination receipt")
    elif mode != "reboot" or mode_path.exists() or exit_path.exists() or termination_path.exists():
        raise InputError("invalid collector mode or unexpected termination metadata")

    before = read_collector_phase(source, "before", run_id, "original", mode)
    after = read_collector_phase(source, "after", run_id, "replacement", mode)
    if before["epoch"] > after["epoch"] or before["platform"] != after["platform"]:
        raise InputError("expected ordered capture timestamps and a consistent QNX platform")
    restart = mode != "reboot"
    if restart:
        if before["boot_epoch"] != after["boot_epoch"] or before["pid"] == after["pid"] or before["code"] != after["code"]:
            raise InputError("restart requires the same boot and event code but distinct native PIDs")
    elif before["epoch"] >= after["boot_epoch"]:
        raise InputError("reboot capture requires a new boot after the first export")
    if mode == "restart-sigabrt-v1":
        expected = f'waitpid pid={before["pid"]} kind=signal signal=SIGABRT'
        if read_note(termination_path) != expected:
            raise InputError("waitpid receipt must report SIGABRT for the original native PID")
        if Decimal(before["selected"][1].time) > Decimal(after["selected"][0].time):
            raise InputError("replacement anchor predates the original incident")
        before["termination"] = termination_evidence(before["pid"])
    return before, after, restart


def normalized_rows(records):
    return [
        {
            "time": row.time, "buffer_set": row.buffer_set, "buffer": row.buffer,
            "oldest": row.oldest, "code": row.code, "message": row.message,
        }
        for row in records
    ]


def export_replay(source, output, target):
    before, after, restart = load_pair(source)
    packet = {
        "version": 1,
        "target": target,
        "capture_mode": ("restart-sigabrt" if "termination" in before else "restart" if restart else "reboot"),
        "original": {
            key: before[key] for key in ("boot", "release", "platform", "utc", "command", "digest", "anchor", "event", "code")
        } | {
            "rows": normalized_rows(before["selected"]),
            "native_lines": [record.line for record in before["selected"]],
        },
        "replacement": {
            key: after[key] for key in ("boot", "release", "platform", "utc", "command", "digest", "anchor", "event", "code")
        } | {"rows": normalized_rows(after["selected"])},
    }
    if "termination" in before:
        packet["termination"] = before["termination"]
    write_json(output, packet)
    return output


def load_replay(path):
    packet = read_metadata(path)
    target = required_text(packet, "target")
    mode = packet.get("capture_mode", "reboot")
    if mode not in ("reboot", "restart", "restart-sigabrt"):
        raise InputError("invalid replay capture mode")
    pair = []
    for key in ("original", "replacement"):
        source = packet.get(key)
        if not isinstance(source, dict):
            raise InputError(f"missing {key} replay capture")
        info = {
            field: required_text(source, field)
            for field in ("boot", "release", "platform", "utc", "command", "digest", "anchor", "event")
        }
        code = source.get("code")
        if type(code) is not int or not 0 <= code <= 65535:
            raise InputError("invalid replay incident code")
        rows = source.get("rows")
        if not isinstance(rows, list) or len(rows) != 2:
            raise InputError("expected two normalized native records per replay capture")
        lines = []
        for row in rows:
            if not isinstance(row, dict) or type(row.get("oldest")) is not bool:
                raise InputError("invalid replay record")
            fields = [required_text(row, field) for field in ("time", "buffer_set", "buffer", "message")]
            record_code = row.get("code")
            if type(record_code) is not int or not 0 <= record_code <= 65535:
                raise InputError("invalid replay record code")
            time, buffer_set, buffer, message = fields
            oldest = "*" if row["oldest"] else ""
            lines.append(f"{time} {buffer_set} {buffer}{oldest} {record_code} {message}\n")
        anchor, event = rows
        pid = re.search(r"\.([1-9][0-9]*)$", anchor["buffer_set"])
        if (pid is None or anchor["message"] != info["anchor"] or event["message"] != info["event"]
                or event["code"] != code or anchor["buffer_set"] != event["buffer_set"]
                or anchor["buffer"] != event["buffer"]):
            raise InputError(f"{key}: replay row and capture metadata disagree")
        if "native_lines" in source:
            native_lines = source["native_lines"]
            if (not isinstance(native_lines, list) or len(native_lines) != 2
                    or any(type(line) is not int for line in native_lines)
                    or not 0 < native_lines[0] < native_lines[1]):
                raise InputError(f"{key}: invalid native source line numbers")
            info["native_lines"] = native_lines
        info.update(code=code, pid=int(pid[1]), contents="".join(lines).encode("utf-8"))
        pair.append(info)
    before, after = pair
    restart = mode != "reboot"
    if restart and (before["boot"] != after["boot"] or before["pid"] == after["pid"]
                    or before["event"] != after["event"] or before["code"] != after["code"]):
        raise InputError("restart replay requires one boot, different PIDs and the identical event")
    if mode == "restart-sigabrt":
        termination = termination_evidence(before["pid"])
        if packet.get("termination") != termination:
            raise InputError("signal replay requires the original PID's SIGABRT receipt")
        before["termination"] = termination
    elif "termination" in packet:
        raise InputError("unexpected replay termination receipt")
    return target, before, after, restart


def generate_review(args, target, before, after, restart=False, replay=False, wrong_boot=None):
    # Keep logs and manifests in the staging directory. Only receipts leave it.
    with tempfile.TemporaryDirectory(prefix="incident-handoff-native-") as staged:
        staging = Path(staged)
        request_path = staging / "request.json"
        write_json(request_path, {
            "version": 1, "target": target, "session": before["boot"],
            "instance": "original", "code": before["code"], "event": before["event"],
        })
        request = Request.read(request_path)
        manifests = {}
        capture_specs = [
            ("original", "original", before, False),
            ("replacement", "replacement", after, False),
        ]
        if not restart:
            capture_specs.append(("wrong-session-control", "original", before, True))
        for name, instance, info, control in capture_specs:
            contents = info["contents"] if replay else bounded_read(info["path"], MAX_CAPTURE_BYTES)
            if not replay and hashlib.sha256(contents).hexdigest() != info["digest"]:
                raise InputError(f"{name}: export changed while building the handoff")
            log = staging / f"{name}.log"
            log.write_bytes(contents)
            manifests[name] = pack_capture(argparse.Namespace(
                log=log, target=target, session=after["boot"] if control else info["boot"],
                instance=instance, anchor=info["anchor"], release=info["release"],
                kind="sample" if control else "recorded",
                origin=("Synthetic wrong-session label on a copied record" if control
                        else f'{info["platform"]}, {info["utc"]}, {info["command"]}'),
            ))

        replacement_label = "Replacement only · identical event" if restart else "Replacement app only"
        case_specs = [("01-replacement", replacement_label, None, "missing")]
        if not restart:
            case_specs.append(("02-reused-pid", "Same PID, wrong session", "wrong-session-control", "missing"))
        case_specs.append(("03-right-capture", "Original retained export", "original", "present"))
        cases = []
        for name, label, prior, expected in case_specs:
            sources = [manifests["replacement"]]
            if prior:
                sources.append(manifests[prior])
            result = correlate(request, sources)
            if result["status"] != expected:
                raise InputError(f"{label}: expected {expected}, got {result['status']}")
            result["provenance"] = (
                "Replayed normalized QNX capture records. Replay hashes cover the normalized records."
                if replay else "Full native QNX exports from the supplied packet."
            )
            result["capture_mode"] = "restart" if restart else "reboot"
            result["replacement_event_identical"] = restart
            if "termination" in before:
                result["termination"] = before["termination"]
            if result["record"]:
                if replay:
                    result["record"]["original_export_sha256"] = before["digest"]
                    if native_lines := before.get("native_lines"):
                        result["record"]["original_export_location"] = {
                            "source": "before/slog2.log", "anchor_line": native_lines[0], "line": native_lines[1],
                        }
                else:
                    result["record"]["source"] = "before/slog2.log"
            cases.append((name, label, result))

        output = new_output(args.output, "incident-handoff-native-report-")
        for name, _, result in cases:
            write_report(result, output / name, overview=True)
        if wrong_boot:
            control_args = argparse.Namespace(output=output / "wrong-boot")
            generate_review(control_args, *wrong_boot, replay=replay)
        return write_review(output, cases, wrong_boot=bool(wrong_boot))


def native_demo(args):
    with capture_input(args.capture_dir) as source:
        before, after, restart = load_pair(source)
        control = getattr(args, "wrong_boot_capture", None)
        if control is None:
            return generate_review(args, args.target, before, after, restart)
        if not restart:
            raise InputError("--wrong-boot-capture accompanies a same-boot capture")
        with capture_input(control) as earlier:
            control_pair = load_pair(earlier)
            if control_pair[-1]:
                raise InputError("the wrong-boot control requires a two-boot capture")
            return generate_review(args, args.target, before, after, restart,
                                   wrong_boot=(args.target, *control_pair))


def replay_demo(args):
    path = Path(__file__).resolve().parents[1] / "demo" / "replay.json"
    capture = load_replay(path)
    control = None
    if capture[-1]:
        control = load_replay(path.parent / "wrong-boot" / "replay.json")
        if control[-1]:
            raise InputError("the wrong-boot replay must come from two boots")
    return generate_review(args, *capture, replay=True, wrong_boot=control)


def write_review(output, cases, wrong_boot=False):
    from .review_page import render_review

    index = output / "index.html"
    index.write_text(render_review(cases, sample=False, wrong_boot=wrong_boot), encoding="utf-8")
    return index


def new_output(output, prefix):
    if output is None:
        return Path(tempfile.mkdtemp(prefix=prefix))
    output.mkdir(parents=True, exist_ok=False)
    return output


def main():
    parser = argparse.ArgumentParser(description="Check a QNX incident handoff against slog2 exports.")
    commands = parser.add_subparsers(dest="command", required=True)
    sample = commands.add_parser("demo", help="recompute the bundled QNX capture walkthrough")
    sample.add_argument("--output", type=Path, help="new directory for demo reports")
    sample.add_argument("--synthetic", action="store_true", help="generate the synthetic development fixtures instead")
    native = commands.add_parser("native-demo", help="review a collector tar archive or directory")
    native.add_argument("capture_dir", type=Path)
    native.add_argument("--target", required=True, help="label for the recorded target")
    native.add_argument("--output", type=Path, help="new directory for the report bundle")
    native.add_argument("--wrong-boot-capture", type=Path, help="optional earlier two-boot capture alongside a restart")
    replay = commands.add_parser("export-replay", help="derive a shareable two-record replay from a verified packet")
    replay.add_argument("capture_dir", type=Path)
    replay.add_argument("--target", required=True)
    replay.add_argument("--output", required=True, type=Path)
    bench = commands.add_parser("benchmark", help="compare decisions on controlled capture permutations")
    bench.add_argument("--output", type=Path, help="optional new JSON receipt")
    pack = commands.add_parser("pack", help="bind a slog2 export to its recorded metadata")
    pack.add_argument("log", type=Path)
    for name in ("target", "session", "instance", "anchor", "release", "origin"):
        pack.add_argument(f"--{name}", required=True)
    pack.add_argument("--kind", choices=("recorded", "sample"), default="recorded")
    verify = commands.add_parser("verify", help="check one request against one or more capture manifests")
    verify.add_argument("request", type=Path)
    verify.add_argument("captures", type=Path, nargs="+")
    verify.add_argument("--output", type=Path, required=True, help="new directory for the HTML and JSON")
    review = commands.add_parser("review", help="review packed logs without writing a request JSON file")
    review.add_argument("captures", type=Path, nargs="+")
    for field in ("target", "session", "instance", "event"):
        review.add_argument(f"--{field}", required=True)
    review.add_argument("--code", type=int, required=True, help="native slog2 event code")
    review.add_argument("--output", type=Path, required=True, help="new output directory")
    args = parser.parse_args()

    try:
        if args.command == "demo":
            print((synthetic_demo(args) if args.synthetic else replay_demo(args)).resolve())
        elif args.command == "native-demo":
            print(native_demo(args).resolve())
        elif args.command == "export-replay":
            with capture_input(args.capture_dir) as source:
                print(export_replay(source, args.output, args.target).resolve())
        elif args.command == "benchmark":
            from .benchmark import benchmark

            directory = Path(__file__).resolve().parents[1] / "demo"
            fixture = directory / "wrong-boot" / "replay.json"
            target, before, after, _ = load_replay(fixture if fixture.exists() else directory / "replay.json")
            result = benchmark(target, before, after)
            if args.output:
                write_json(args.output, result)
            print(json.dumps(result, indent=2))
        elif args.command == "pack":
            print(pack_capture(args))
        else:
            request = Request.from_dict(vars(args)) if args.command == "review" else Request.read(args.request)
            result = correlate(request, args.captures)
            report = write_report(result, args.output)
            print(f"{STATUS[result['status']]}: {report.resolve()}")
            return {"present": 0, "missing": 1, "unresolved": 2}[result["status"]]
    except (InputError, OSError) as error:
        print(f"incident-handoff: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
