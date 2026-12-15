# How Incident Handoff works

An on-call engineer takes over an incident after a service restarts. The replacement can emit the identical diagnostic on the same boot. An older capture can also contain the same PID on a different boot. Incident Handoff checks the target, boot, process, instance and event before citing a source line and writes its decision into the receipt.

| Stage | Check | Evidence |
|---|---|---|
| Import | Check the tar against the expected path and size limits. Read the qtime kernel boot timestamp from `pidin syspage=qtime` and compare it to the collector's boot ID. Validate clocks, QNX release, observed PID and exact export command. | [Collector importer](incident_handoff/__main__.py) · [Archive checks](incident_handoff/packet.py) |
| Identify | Require the same target, kernel boot ID and app instance as the request. For a paired reboot, the new boot must start after the first export. For a supervised restart, the boot must stay the same and the process IDs must differ. | [QNX qtime](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.building/topic/syspage/qtime.html) · [Dec 10 boot-mismatch control](demo/wrong-boot/index.html#case-2) |
| Check termination | For signal-mode restarts, require the original PID's `waitpid` receipt to report `SIGABRT`. The retained export must use that PID's buffer and the replacement must emit the same event code and diagnostic. | [Native probe](scripts/incident_probe.c) · [Restart runbook](CRASH-CAPTURE.md) |
| Confirm | Find the app’s unique startup anchor in the process-qualified `slog2` buffer. Read the requested event text and code after that anchor in the same buffer. The export digest is calculated from the original bytes. | [Verifier](incident_handoff/evidence.py) · [Original anchor and event](demo/03-right-capture/index.html#source-record) |
| Hand off | Show why each capture matched or was excluded and cite the source line. Send the text note to the ticket and attach the receipt if the next engineer needs to inspect the evidence. | [Handoff note](demo/03-right-capture/handoff.txt) · [JSON receipt](demo/03-right-capture/report.json) |

**When the answer is uncertain.** Wrong target, boot or instance excludes a capture. A changed digest, malformed selected export, missing or duplicate anchor, or multiple distinct matching records leaves the result unresolved. An empty match set leaves evidence missing from the supplied packet. Identical copies of one record are deduplicated. The target label and collector sidecars describe the recorder's claimed identity. SHA-256 checks bytes, and the receipt records the scope of the inputs.

## Check the claims

```sh
python3 -m unittest discover -s tests -v
python3 -m incident_handoff demo
```

The Dec 11 native receipt links anchor `before/slog2.log:3` and incident `before/slog2.log:4` to PID `692247` on `boot:6b1c3661`. Its `waitpid` receipt records `SIGABRT`. Replacement PID `847894` on the same boot logged the identical `ENOENT` diagnostic and code. The verifier excludes it for an instance mismatch. The generated replay recomputes those decisions and preserves the native locator.

The tests cover the same-PID wrong-boot exclusion, an identical replacement event, a boot ID that disagrees with qtime, a signal receipt for the wrong PID, a wrong buffer, a modified digest, and duplicate matches. `python3 -m incident_handoff benchmark` compares the verifier with a filter given the correct boot, PID-qualified buffer and event. The difference is the verifier’s refusal to clear a malformed packet. [Test cases](tests/test_evidence.py) · [Capture on the Legion](CRASH-CAPTURE.md)
