import hashlib
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

from incident_handoff.evidence import Request, correlate

ROOT = Path(__file__).resolve().parents[1]


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        sandbox = tempfile.TemporaryDirectory()
        self.addCleanup(sandbox.cleanup)
        self.directory = Path(sandbox.name)
        self.identity = {"target": "bench", "session": "boot-a", "instance": "first"}
        self.request_path = self.directory / "request.json"
        self.request_path.write_text(json.dumps({
            "version": 1, **self.identity, "event": "sensor read failed", "code": 17,
        }))
        self.request = Request.read(self.request_path)
        self.anchor = "1700000000.001 named.sensor.4104 events* 0 original online\n"
        self.event = "1700000000.006 named.sensor.4104 events 17 sensor read failed\n"

    def make_capture(self, name, raw=None, **overrides):
        text = self.anchor + self.event if raw is None else raw
        export = self.directory / f"{name}.log"
        export.write_text(text)
        metadata = {
            "version": 1, **self.identity, "log": export.name,
            "release": "8.0.6", "origin": "Test fixture", "kind": "sample",
            "anchor": "original online",
            "sha256": hashlib.sha256(export.read_bytes()).hexdigest(), **overrides,
        }
        manifest = self.directory / f"{name}.json"
        manifest.write_text(json.dumps(metadata))
        return manifest

    def test_same_pid_from_another_session_is_excluded(self):
        report = correlate(self.request, [self.make_capture("other", session="boot-b")])
        self.assertEqual("missing", report["status"])
        self.assertEqual(4104, report["captures"][0]["pid"])
        self.assertEqual("Different session", report["captures"][0]["reason"])
        self.assertIsNone(report["record"])

    def test_replacement_instance_is_excluded(self):
        report = correlate(self.request, [self.make_capture("replacement", instance="second")])
        self.assertEqual("missing", report["status"])
        self.assertEqual("Different instance", report["captures"][0]["reason"])

    def test_correct_capture_returns_exact_source_line_and_digest(self):
        report = correlate(self.request, [self.make_capture("original")])
        self.assertEqual("present", report["status"])
        self.assertTrue(report["sample"])
        record = report["record"]
        self.assertEqual(2, record["line"])
        self.assertEqual(1, record["anchor_line"])
        self.assertEqual("named.sensor.4104", record["buffer_set"])
        self.assertEqual(self.event.rstrip(), record["raw"])
        self.assertEqual(hashlib.sha256((self.anchor + self.event).encode()).hexdigest(), record["sha256"])

    def test_the_same_marker_in_a_different_buffer_or_at_an_earlier_line_does_not_match(self):
        for raw in (
            self.anchor + self.event.replace(" events ", " diagnostics "),
            self.anchor + self.event.replace(".4104 ", ".4105 "),
            self.event.replace(".006", ".000") + self.anchor.replace(" events* ", " events "),
            self.anchor + self.event.replace(" read failed", " read failed (recovered)"),
            self.anchor + self.event.replace(" 17 ", " 16 "),
        ):
            with self.subTest(raw=raw):
                report = correlate(self.request, [self.make_capture("unrelated", raw)])
                self.assertEqual("missing", report["status"])

    def test_modifying_a_record_after_pack_is_unresolved(self):
        manifest = self.make_capture("changed")
        (self.directory / "changed.log").write_text(self.anchor)
        report = correlate(self.request, [manifest, self.make_capture("valid")])
        self.assertEqual("unresolved", report["status"])
        self.assertIn("SHA-256", report["captures"][0]["reason"])
        self.assertIsNone(report["record"])

    def test_duplicate_imports_do_not_create_false_ambiguity(self):
        report = correlate(self.request, [self.make_capture("original"), self.make_capture("copy")])
        self.assertEqual("present", report["status"])

    def test_two_distinct_exact_events_are_unresolved(self):
        report = correlate(self.request, [self.make_capture("ambiguous", self.anchor + self.event * 2)])
        self.assertEqual("unresolved", report["status"])

    def test_missing_or_duplicate_anchors_are_unresolved(self):
        for raw in (self.event, self.anchor * 2 + self.event):
            with self.subTest(raw=raw):
                report = correlate(self.request, [self.make_capture("missing-anchor", raw)])
                self.assertEqual("unresolved", report["status"])

    def test_empty_input_or_unexpected_format_cannot_greenlight(self):
        for raw in ("", self.anchor + self.event + "broken line\n",
                    self.anchor + self.event.replace(" 17 ", " 17 SLOG2_ERROR ")):
            with self.subTest(raw=raw):
                report = correlate(self.request, [self.make_capture("bad", raw)])
                self.assertNotEqual("present", report["status"])

    def test_capture_cannot_read_a_log_outside_its_folder(self):
        report = correlate(self.request, [self.make_capture("escape", log="../outside.log")])
        self.assertEqual("unresolved", report["status"])
        self.assertIn("beside", report["captures"][0]["reason"])

    def test_cli_matches_exit_status_and_escapes_report_data(self):
        request = self.directory / "html-request.json"
        request.write_text(json.dumps({
            "version": 1, **self.identity, "event": "<review-marker>", "code": 17,
        }))
        manifest = self.make_capture("markup", self.anchor + self.event.replace(
            "sensor read failed", "<review-marker>"
        ))
        for name, input_path, expected in (
            ("present", manifest, 0),
            ("missing", self.make_capture("wrong", session="other"), 1),
            ("unresolved", self.make_capture("bad-format", "not a native row"), 2),
        ):
            with self.subTest(name=name):
                output = self.directory / name
                run = subprocess.run([
                    sys.executable, "-m", "incident_handoff", "verify", str(request),
                    str(input_path), "--output", str(output),
                ], cwd=ROOT, capture_output=True)
                self.assertEqual(expected, run.returncode, run.stderr.decode())
                self.assertEqual(name, json.loads((output / "report.json").read_text())["status"])
                html = (output / "index.html").read_text()
                self.assertIn("&lt;review-marker&gt;", html)
                self.assertNotIn("<review-marker>", html)
                note = (output / "handoff.txt").read_text()
                self.assertNotIn("review-marker", note)
                self.assertEqual(name == "present", "Source SHA-256" in note)

    def test_review_command_accepts_request_fields_without_json(self):
        manifest = self.make_capture("original", self.anchor + self.event)
        output = self.directory / "review"
        run = subprocess.run([
            sys.executable, "-m", "incident_handoff", "review", str(manifest),
            "--target", self.identity["target"], "--session", self.identity["session"],
            "--instance", self.identity["instance"], "--event", "sensor read failed",
            "--code", "17", "--output", str(output),
        ], cwd=ROOT, capture_output=True)
        self.assertEqual(0, run.returncode, run.stderr.decode())
        report = json.loads((output / "report.json").read_text())
        self.assertEqual("present", report["status"])
        self.assertEqual(2, report["record"]["line"])

    def test_demo_produces_labelled_red_red_green_reports(self):
        output = self.directory / "demo"
        run = subprocess.run([
            sys.executable, "-m", "incident_handoff", "demo", "--synthetic", "--output", str(output),
        ], cwd=ROOT, capture_output=True)
        self.assertEqual(0, run.returncode, run.stderr.decode())
        for case, expected in (
            ("01-replacement", "missing"), ("02-reused-pid", "missing"),
            ("03-right-capture", "present"),
        ):
            result = json.loads((output / case / "report.json").read_text())
            self.assertEqual(expected, result["status"])
            self.assertTrue(result["sample"])
        self.assertIn("Synthetic sample", (output / "index.html").read_text())

    def test_default_demo_uses_captured_qnx_reports(self):
        output = self.directory / "captured-demo"
        run = subprocess.run([
            sys.executable, "-m", "incident_handoff", "demo", "--output", str(output),
        ], cwd=ROOT, capture_output=True)
        self.assertEqual(0, run.returncode, run.stderr.decode())
        match = json.loads((output / "03-right-capture" / "report.json").read_text())
        self.assertTrue(match["recorded"])
        self.assertFalse(match["sample"])
        self.assertEqual("present", match["status"])
        html = (output / "index.html").read_text()
        self.assertIn("QNX 8.0", html)
        self.assertIn('03-right-capture/index.html#source-record', html)
        if match["capture_mode"] == "restart":
            self.assertIn("identical diagnostic", html)
            self.assertIn("SIGABRT", html)
            html = (output / "wrong-boot" / "index.html").read_text()
        self.assertIn("Synthetic session control", html)
        self.assertIn("different boot session", html)
        note = (output / "03-right-capture" / "handoff.txt").read_text()
        self.assertIn(f'Original export SHA-256 {match["record"]["original_export_sha256"]}', note)
        self.assertIn("normalized", match["provenance"])
        self.assertNotEqual(match["record"]["sha256"], match["record"]["original_export_sha256"])

    def test_later_oldest_marker_cannot_connect_two_snapshots(self):
        raw = self.anchor + self.event.replace(" events ", " events* ")
        report = correlate(self.request, [self.make_capture("spliced", raw)])
        self.assertEqual("unresolved", report["status"])
        self.assertIn("oldest-record", report["captures"][0]["reason"])

    def test_impossible_native_event_code_invalidates_the_capture(self):
        raw = self.anchor + self.event + self.event.replace(" 17 ", " 65536 ")
        report = correlate(self.request, [self.make_capture("bad-code", raw)])
        self.assertEqual("unresolved", report["status"])

    def make_reboot_packet(self):
        # Synthetic collector-shaped input tests the host importer without using QNX.
        capture = self.directory / "collector"
        capture.mkdir()
        run_id = "ih-1700000000-77"
        (capture / "run-id.txt").write_text(run_id + "\n")
        for phase, instance, boot, second, utc in (
            ("before", "original", "boot:6553f100", 1700000000, "2023-11-14T22:13:20Z"),
            ("after", "replacement", "boot:6553f150", 1700000120, "2023-11-14T22:15:20Z"),
        ):
            directory = capture / phase
            directory.mkdir()
            anchor = f"IH start run={run_id} boot={boot} instance={instance}"
            event = (f"IH incident run={run_id} example application failure" if phase == "before"
                     else f"IH healthy run={run_id} replacement active")
            buffer = f"ih_{phase}_77"
            for name, content in {
                "platform.txt": "QNX 8.0.6 x86_64",
                "release.txt": "8.0.6",
                "pidin-qtime.txt": f"Section:qtime\n  {boot} CPS:00000000a1ca3421",
                "boot-id.txt": boot,
                "epoch.txt": str(second),
                "utc.txt": utc,
                "pid.txt": "4104",
                "event.txt": event,
                "anchor.txt": anchor,
                "command.txt": f"slog2info -f -b {buffer}",
                "slog2.log": (f"{second}.001 {buffer}.4104 events* 0 {anchor}\n"
                              f"{second}.006 {buffer}.4104 events 17 {event}"),
            }.items():
                (directory / name).write_text(content + "\n")
        return capture

    def native_demo_cli(self, source, output):
        return subprocess.run([
            sys.executable, "-m", "incident_handoff", "native-demo", str(source),
            "--target", "bench", "--output", str(output),
        ], cwd=ROOT, capture_output=True)

    def test_native_demo_imports_two_boots_with_a_reused_pid(self):
        output = self.directory / "native-demo"
        run = self.native_demo_cli(self.make_reboot_packet(), output)
        self.assertEqual(0, run.returncode, run.stderr.decode())
        case = output / "02-reused-pid"
        control = json.loads((case / "report.json").read_text())
        match = json.loads((output / "03-right-capture" / "report.json").read_text())
        self.assertTrue(control["sample"])
        self.assertTrue(control["recorded"])
        self.assertEqual("missing", control["status"])
        self.assertIn("Includes a synthetic session control", (case / "index.html").read_text())
        self.assertIn('href="../index.html"', (case / "index.html").read_text())
        self.assertFalse(match["sample"])
        self.assertEqual("present", match["status"])
        self.assertEqual(4104, match["record"]["pid"])
        self.assertEqual({"01-replacement", "02-reused-pid", "03-right-capture", "index.html"},
                         {path.name for path in output.iterdir()})

    def test_native_demo_refuses_metadata_that_does_not_match_original(self):
        capture = self.make_reboot_packet()
        output = self.directory / "must-not-exist"
        (capture / "after" / "slog2.log").write_bytes((capture / "before" / "slog2.log").read_bytes())
        run = self.native_demo_cli(capture, output)
        self.assertEqual(2, run.returncode)
        self.assertIn(b"anchor", run.stderr)
        self.assertFalse(output.exists())

    def test_native_demo_refuses_spoofed_boot_id_sidecar(self):
        capture = self.make_reboot_packet()
        output = self.directory / "must-not-exist"
        (capture / "after" / "boot-id.txt").write_text("boot:77777777\n")
        run = self.native_demo_cli(capture, output)
        self.assertEqual(2, run.returncode)
        self.assertIn(b"qtime", run.stderr)
        self.assertFalse(output.exists())

    def test_native_demo_reads_archive_directly(self):
        capture = self.make_reboot_packet()
        archive = self.directory / "capture.tar"
        with tarfile.open(archive, "w") as packet:
            for name in ("run-id.txt", "before", "after"):
                packet.add(capture / name, arcname=name)
        output = self.directory / "archive-review"
        run = self.native_demo_cli(archive, output)
        self.assertEqual(0, run.returncode, run.stderr.decode())
        report = json.loads((output / "03-right-capture/report.json").read_text())
        self.assertEqual("before/slog2.log", report["record"]["source"])

    def test_archive_rejects_unexpected_member(self):
        archive = self.directory / "capture.tar"
        with tarfile.open(archive, "w") as packet:
            packet.add(self.request_path, arcname="unexpected.json")
        output = self.directory / "archive-review"
        run = self.native_demo_cli(archive, output)
        self.assertEqual(2, run.returncode)
        self.assertIn(b"unexpected archive member", run.stderr)
        self.assertFalse(output.exists())

    def test_supervised_restart_requires_verified_exit_and_separates_same_event(self):
        capture = self.make_reboot_packet()
        before, after = capture / "before", capture / "after"
        run_id = (capture / "run-id.txt").read_text().strip()
        event = f"IH incident run={run_id} controlled service event"
        for phase in (before, after):
            old_event = (phase / "event.txt").read_text().strip()
            (phase / "event.txt").write_text(event + "\n")
            log = phase / "slog2.log"
            log.write_text(log.read_text().replace(old_event, event))
        for name in ("pidin-qtime.txt", "boot-id.txt", "anchor.txt", "slog2.log"):
            p = after / name
            p.write_text(p.read_text().replace("boot:6553f150", "boot:6553f100").replace(".4104 ", ".5286 "))
        (after / "pid.txt").write_text("5286\n")
        (before / "command.txt").write_text("slog2info -f -l /dev/shmem/slogger2/ih_before_77.4104\n")
        (capture / "mode.txt").write_text("restart-v1\n")
        (capture / "exit-status.txt").write_text("0\n")
        output = self.directory / "restart-review"
        invalid = self.native_demo_cli(capture, output)
        self.assertEqual(2, invalid.returncode)
        self.assertIn(b"exit status", invalid.stderr)
        (capture / "exit-status.txt").write_text("42\n")
        run = self.native_demo_cli(capture, output)
        self.assertEqual(0, run.returncode, run.stderr.decode())
        alone = json.loads((output / "01-replacement/report.json").read_text())
        match = json.loads((output / "03-right-capture/report.json").read_text())
        self.assertEqual("missing", alone["status"])
        self.assertEqual("restart", match["capture_mode"])
        self.assertEqual(4104, match["record"]["pid"])

    def test_benchmark_reports_controlled_comparison(self):
        run = subprocess.run([
            sys.executable, "-m", "incident_handoff", "benchmark",
        ], cwd=ROOT, capture_output=True)
        self.assertEqual(0, run.returncode, run.stderr.decode())
        result = json.loads(run.stdout)
        self.assertEqual(43, result["trials"])
        self.assertEqual(43, result["handoff_correct"])
        self.assertEqual(7, result["first_text_match_correct"])
        self.assertEqual(37, result["scoped_filter_correct"])
        self.assertEqual(0, result["cases"][3]["scoped_filter_correct"])


if __name__ == "__main__":
    unittest.main()
