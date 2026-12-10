# How Incident Handoff works

Nina takes over an incident after the device has recovered. The current process looks healthy, and an older capture may contain the same PID. A careful manual workflow checks the target, boot, process, instance and event before citing a line. Incident Handoff applies those checks to every supplied capture and writes its decision into the receipt.

| Stage | Check | Evidence |
|---|---|---|
| Import | Check the tar against the expected path and size limits. Read the qtime kernel boot timestamp from `pidin syspage=qtime` and compare it to the collector's boot ID. Validate clocks, QNX release, observed PID and exact export command. | [Collector importer](incident_handoff/__main__.py) · [Archive checks](incident_handoff/packet.py) |
| Identify | Require the same target, kernel boot ID and app instance as the request. For a paired reboot, the new boot must start after the first export. For a supervised restart, the boot must stay the same and the process IDs must differ. | [QNX qtime](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.building/topic/syspage/qtime.html) · [Boot mismatch control](demo/index.html#case-2) |
| Confirm | Find the app’s unique startup anchor in the process-qualified `slog2` buffer. Read the requested event text and code after that anchor in the same buffer. The export digest is calculated from the original bytes. | [Verifier](incident_handoff/evidence.py) · [Original anchor and event](demo/index.html#case-3) |
| Hand off | Show why each capture matched or was excluded and cite the source line. Send the text note to the ticket and attach the receipt if the next engineer needs to inspect the evidence. | [Handoff note](demo/03-right-capture/handoff.txt) · [JSON receipt](demo/03-right-capture/report.json) |

**When the answer is uncertain.** Wrong target, boot or instance excludes a capture. A changed digest, malformed selected export, missing or duplicate anchor, or multiple distinct matching records leaves the result unresolved. An empty match set leaves evidence missing from the supplied packet. Identical copies of one record are deduplicated. The target label and collector sidecars describe the recorder's claimed identity. SHA-256 checks bytes, and the receipt records the scope of the inputs.

## Check the claims

```sh
python3 -m unittest discover -s tests -v
python3 -m incident_handoff demo
```

The tests include a same-PID wrong-boot exclusion, an identical event on a replacement instance, a boot ID that disagrees with qtime, a record in the wrong buffer, a modified digest, and duplicate matches that must stay unresolved. The bundled native case links `before/slog2.log:1` and `before/slog2.log:2` from PID `651287` on `boot:6b1a48e6`. The generated replay rechecks the same decisions on the published normalized rows. `python3 -m incident_handoff benchmark` compares the verifier with a filter given the correct boot, PID-qualified buffer and event. The difference is the verifier's refusal to clear a malformed evidence packet. [Test cases](tests/test_evidence.py) · [Capture on the Legion](CAPTURE.md)
