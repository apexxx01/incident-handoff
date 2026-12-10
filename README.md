# Incident Handoff

**The service is back. Nina still has to prove which instance failed.** A replacement can look healthy or repeat the same event. Sending its log can leave the next engineer investigating the wrong boot. Incident Handoff links the original line and gives Nina a short handoff note with the boot ID, PID and source digest for the ticket.

Clone or download the source, then run `python3 -m incident_handoff demo` from the project directory and open the path it prints. It needs no QNX installation. Try the same-PID case, then open the original export. To view the prebuilt native walkthrough locally, open `demo/index.html` in a browser.

In a shift handoff, a ticket with only a PID can send Nina through hours of exports from several boots. The next engineer can repeat the search if the ticket cites only a log filename. With Incident Handoff, the ticket can carry the verified boot, PID, exact line and digest. If the original export is missing, the report tells Nina which boot and instance to recover before escalating. This is an example workflow. The fixture benchmark measures attribution decisions.

## Evidence from the Legion

| Review case | What it proves |
|---|---|
| Replacement app only | PID `483352` on `boot:6b1a4fc7` cannot answer for the original instance |
| Same PID, wrong session | The PID matches. The boot label differs. This is a synthetic control using a copy of the original record |
| Original retained export | PID `651287` on `boot:6b1a48e6` produced the anchor at `before/slog2.log:1` and the incident at `before/slog2.log:2` |

The two boots and `slog2info` exports were captured on **QNX 8.0.0 using the x86_64 QEMU Quick Start Target Image**. QNX SDP 8.0 ran in WSL2 Ubuntu on the x86 Lenovo Legion. The POSIX shell collector ran inside the guest. The analyzer ran on Apple Silicon macOS with Python 3 and its standard library. The original event is an authored incident marker recorded on the guest. The two lines and the full-export digest are in the native receipt. [Native HTML receipt](demo/03-right-capture/index.html#source-record) · [Native JSON receipt](demo/03-right-capture/report.json) · [Normalized replay records](demo/replay.json) · [How it works](HOW-IT-WORKS.md)

## Run the analysis

From the checkout, using Python 3.10+ with no package installs:

```sh
# Recompute the three decisions from the bundled normalized QNX records.
python3 -m incident_handoff demo

# Verify a full private capture archive without manually unpacking it.
python3 -m incident_handoff native-demo incident-handoff-capture.tar \
  --target legion-qnx --output out/capture-review
```

Open the printed HTML path in a browser. Click **Handoff note** to get a ticket-sized text file with the verdict and source pointer. The portable replay runs the same verifier on four normalized native records. Its digests describe the replay inputs, and the original export digest is recorded separately. The full archive contains the original logs and stays private. `demo --synthetic` generates development fixtures.

The archive importer derives the requested boot, instance, event and code from the paired capture. It checks the QNX qtime boot stamp, UTC and epoch times, native PID, process-qualified buffer, instance anchor and capture command before rendering a verdict. [QNX qtime](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.building/topic/syspage/qtime.html) · [QNX slog2info](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/slog2info.html)

## Reproduce on QNX

- [Capture the original app and its replacement across two QNX guest boots](CAPTURE.md). This path produced the verified demo.
- [Capture a controlled process crash and replacement on the same QNX boot](CRASH-CAPTURE.md). Build the C probe using QNX SDP 8.0 `qcc -Vgcc_ntox86_64`. The probe logs a failed `open()` and its supervisor checks the original process's `SIGABRT` termination via `waitpid`. The replacement logs the identical failure. The host checks the probe and packet. This path awaits its first QNX guest run.

## Measure the decision

```sh
python3 -m incident_handoff benchmark
```

On **43 controlled input orders**, the verifier returned the intended verdict and source every time. A filter given the correct target, boot, instance, PID-qualified buffer and exact event got **37 of 43**. It agreed on all readable inputs and accepted the valid line beside a malformed export in six permutations of one scenario. The verifier asked for a clean packet in that case. First-text-match got **7 of 43**. These are fixture decisions. Operator time and field performance remain unmeasured.

## Review your own logs

Export plain UTF-8 `slog2info -f` output using the default realtime clock, without severity, thread-ID or color columns. Supply a unique instance anchor on the same buffer as the incident.

```sh
python3 -m incident_handoff pack original.log \
  --target lab-qnx --session boot-7 --instance app-1 --release 8.0.0 \
  --anchor 'worker started run=first' --origin 'Operator export from bench QNX VM'
```

Pass the requested identity and event directly. Add any other capture manifests to check the exports together.

```sh
python3 -m incident_handoff review original.log.capture.json \
  --target lab-qnx --session boot-7 --instance app-1 \
  --event 'configuration open failed' --code 17 --output out/check
```

For automation with a saved request, use `verify request.json original.log.capture.json --output out/check` with the same identity and event fields and `version: 1`. Exit codes are **0** for one source match, **1** for missing evidence and **2** for invalid input or ambiguity. Target and identity metadata come from the recorder. SHA-256 checks the supplied bytes. The verdict covers the packet and preserves uncertainty about earlier or uncollected records.

```sh
python3 -m unittest discover -s tests -v
sh -n scripts/capture_qnx.sh
sh -n scripts/capture_restart_qnx.sh
```
