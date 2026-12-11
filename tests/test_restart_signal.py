import json
import tarfile
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path

from incident_handoff.__main__ import export_replay, generate_review, load_pair, load_replay, native_demo
from incident_handoff.evidence import InputError


class RestartSignalTests(unittest.TestCase):
    def setUp(self):
        sandbox = tempfile.TemporaryDirectory()
        self.addCleanup(sandbox.cleanup)
        self.directory = Path(sandbox.name)
        self.packet = self.directory / "packet"
        self.packet.mkdir()
        run = "ih-1700000000-77"
        boot = "boot:6553f100"
        event = f"IH incident run={run} service configuration open failed: ENOENT"
        (self.packet / "run-id.txt").write_text(f"{run}\n")
        (self.packet / "mode.txt").write_text("restart-sigabrt-v1\n")
        self.receipt = self.packet / "termination.txt"
        self.receipt.write_text("waitpid pid=4104 kind=signal signal=SIGABRT\n")
        for phase, instance, pid, millis in (
            ("before", "original", 4104, 10), ("after", "replacement", 5286, 20),
        ):
            path = self.packet / phase
            path.mkdir()
            buffer = f"ih_{phase}_77"
            anchor = f"IH start run={run} boot={boot} instance={instance}"
            command = f"-l /dev/shmem/slogger2/{buffer}.{pid}" if phase == "before" else f"-b {buffer}"
            for name, content in {
                "platform.txt": "QNX 8.0.6 x86_64",
                "release.txt": "8.0.6",
                "pidin-qtime.txt": f"Section:qtime\n  {boot} CPS:00000000a1ca3421",
                "boot-id.txt": boot,
                "epoch.txt": "1700000000",
                "utc.txt": "2023-11-14T22:13:20Z",
                "pid.txt": str(pid),
                "event.txt": event,
                "anchor.txt": anchor,
                "command.txt": f"slog2info -f {command}",
                "slog2.log": (f"1700000000.{millis:03} {buffer}.{pid} stdout* 0 {anchor}\n"
                              f"1700000000.{millis + 1:03} {buffer}.{pid} stdout 0 {event}"),
            }.items():
                (path / name).write_text(content + "\n")

    def test_collected_signal_packet_links_exited_pid_and_rejects_replacement(self):
        archive = self.directory / "capture.tar"
        with tarfile.open(archive, "w") as tar:
            for path in self.packet.iterdir():
                tar.add(path, arcname=path.name)
        output = self.directory / "review"
        native_demo(Namespace(capture_dir=archive, output=output, target="bench"))
        missing = json.loads((output / "01-replacement" / "report.json").read_text())
        present = json.loads((output / "03-right-capture" / "report.json").read_text())
        self.assertEqual("missing", missing["status"])
        self.assertEqual("Different instance", missing["captures"][0]["reason"])
        self.assertTrue(missing["replacement_event_identical"])
        self.assertEqual("present", present["status"])
        self.assertEqual(4104, present["record"]["pid"])
        self.assertEqual("before/slog2.log", present["record"]["source"])
        self.assertEqual("SIGABRT", present["termination"]["signal"])
        self.assertEqual(4104, present["termination"]["pid"])
        self.assertFalse((output / "02-reused-pid").exists())

    def test_same_boot_replay_and_earlier_wrong_boot_remain_distinct(self):
        replay_path = self.directory / "replay.json"
        export_replay(self.packet, replay_path, "bench")
        capture = load_replay(replay_path)
        demo = Path(__file__).resolve().parents[1] / "demo"
        earlier = demo / "wrong-boot" / "replay.json"
        control = load_replay(earlier if earlier.exists() else demo / "replay.json")
        output = self.directory / "output"
        generate_review(Namespace(output=output), *capture, replay=True, wrong_boot=control)

        present = json.loads((output / "03-right-capture" / "report.json").read_text())
        wrong_boot = json.loads((output / "wrong-boot" / "02-reused-pid" / "report.json").read_text())
        self.assertEqual("SIGABRT", present["termination"]["signal"])
        self.assertEqual("present", present["status"])
        self.assertEqual({"source": "before/slog2.log", "anchor_line": 1, "line": 2},
                         present["record"]["original_export_location"])
        self.assertEqual("missing", wrong_boot["status"])
        self.assertTrue(wrong_boot["sample"])
        self.assertNotIn("termination", wrong_boot)
        self.assertIn('wrong-boot/index.html#case-2', (output / "index.html").read_text())

    def test_signal_replay_rejects_receipt_for_replacement(self):
        replay_path = self.directory / "replay.json"
        export_replay(self.packet, replay_path, "bench")
        replay = json.loads(replay_path.read_text())
        replay["termination"]["pid"] = 5286
        replay_path.write_text(json.dumps(replay))
        with self.assertRaisesRegex(InputError, "original PID"):
            load_replay(replay_path)

    def test_rejects_normal_exit_spoof_or_signal_for_another_pid(self):
        for receipt in (
            "waitpid pid=4104 kind=exit status=134\n",
            "waitpid pid=5286 kind=signal signal=SIGABRT\n",
        ):
            with self.subTest(receipt=receipt):
                self.receipt.write_text(receipt)
                with self.assertRaisesRegex(InputError, "SIGABRT for the original native PID"):
                    load_pair(self.packet)

    def test_rejects_signal_restart_without_termination_receipt(self):
        self.receipt.unlink()
        with self.assertRaisesRegex(InputError, "native waitpid termination receipt"):
            load_pair(self.packet)
