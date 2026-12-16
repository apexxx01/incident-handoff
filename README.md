# Incident Handoff

**Proof, not a guess.** A QNX process crashes, the supervisor restarts it, and now two PIDs log the same error on the same boot. Incident Handoff tells the next shift which one actually failed, and hands over the receipts.

**Live evidence review: [incident-handoff-qnx.vercel.app](https://incident-handoff-qnx.vercel.app)** (recorded from a real QNX 8.0 run)

[![Watch the 3-minute demo](docs/media/02-two-pids.jpg)](https://youtu.be/HfH5lSshTeY)

**[Watch the demo video (under 3 min)](https://youtu.be/HfH5lSshTeY)**

**Built solo** for the QNX Global Hackathon: one person, two machines, a real QNX 8.0 target.

| | |
|---|---|
| **What** | Finds the exact QNX process behind an error, from its own retained `slog2` log. |
| **Why** | A restart leaves two PIDs with one error. A wrong guess costs the next shift hours. |
| **Who** | On-call and incident engineers running QNX 8.0 systems. |
| **Proof** | Real same-boot crash on QNX 8.0.0 x86_64 (QEMU), 28 unit tests, 43/43 on the controlled benchmark (plain log search: 7/43). |

## The workflow in pictures

| 1. A real crash on QNX | 2. Same boot, two records |
|---|---|
| ![QNX 8.0 booting in QEMU and the probe crashing](docs/media/03-qnx-boot.jpg) | ![Native timestamps 277 ms apart](docs/media/04-277ms.jpg) |
| **3. Verdict: the retained original** | **4. Same PID, different boot: rejected** |
| ![Evidence review picks the original](docs/media/05-verdict.jpg) | ![Wrong-boot control excluded](docs/media/06-wrong-boot.jpg) |
| **5. From crash to receipt** | **6. Benchmark: 43 of 43** |
| ![Architecture from target capture to host receipt](docs/media/07-workflow.jpg) | ![Text match 7/43, identity filter 37/43, full verifier 43/43](docs/media/08-benchmark.jpg) |
| **7. A handoff note for the ticket** | **8. What, why, who** |
| ![Handoff note with boot, PID, source line and digest](docs/media/09-handoff-note.jpg) | ![Summary card](docs/media/10-what-why-who.jpg) |

### How it was built: two machines, one incident

```
 Windows laptop (WSL2 Ubuntu)                      Mac (analysis)
 ┌───────────────────────────────┐   evidence     ┌──────────────────────────────┐
 │ QNX SDP 8.0 + qcc             │   packet (tar) │ python3 -m incident_handoff  │
 │ QEMU → QNX 8.0.0 x86_64 guest │ ─────────────▶ │  verify boot, PID, instance, │
 │   probe crashes (SIGABRT)     │   SSH + cksum  │  exact line, SHA-256 digest  │
 │   replacement starts          │                │ → handoff note, JSON, HTML   │
 │   slog2 + qtime boot captured │                └──────────────────────────────┘
 └───────────────────────────────┘
```

---

## The full story

**The service is back. The on-call engineer still has to prove which instance failed.** On QNX, a replacement can log the identical fault on the same boot. Incident Handoff links the failed instance’s retained record and gives the engineer a short handoff note with the boot ID, PID and source digest for the ticket.

Clone or download the source, then run `python3 -m incident_handoff demo` from the project directory and open the path it prints. It needs no QNX installation. Try **Replacement only · identical event**, then **Original retained export**. To view the prebuilt native walkthrough, open `demo/index.html` in a browser.

In a shift handoff, a ticket with only a PID can send the next engineer through hours of exports from several boots. The next engineer can repeat the search if the ticket cites only a log filename. With Incident Handoff, the ticket can carry the verified boot, PID, exact line and digest. If the original export is missing, the report tells the engineer which boot and instance to recover before escalating. This is an example workflow. The fixture benchmark measures attribution decisions.

## Same-boot crash evidence from the Legion

| Review case | What it proves |
|---|---|
| Replacement only · identical event | PID `847894` logged the same `ENOENT` diagnostic and native event code `0` on `boot:6b1c3661`. The verifier excludes it for a different app instance. |
| Original retained export | `waitpid` confirmed PID `692247` terminated with `SIGABRT` on `boot:6b1c3661`. Its retained export has the original instance anchor at `before/slog2.log:3` and the incident at `before/slog2.log:4`. |

The Dec 11 run used **QNX 8.0.0 on the x86_64 QEMU Quick Start Target Image**. The probe was compiled with QNX SDP 8.0 in WSL2 Ubuntu on the Legion. Both processes hit a controlled missing-file `open()` failure. The original deliberately aborted, and the guest collector read its `slog2info` buffer after termination. The analyzer ran on Apple Silicon macOS with Python 3 and its standard library. [Native source receipt](demo/03-right-capture/index.html#source-record) · [Native JSON receipt](demo/03-right-capture/report.json) · [Portable replay records](demo/replay.json) · [How it works](HOW-IT-WORKS.md)

The Dec 10 capture remains a separate wrong-boot control. It contains two real boots and a clearly labelled synthetic case that copies an original record and changes its boot label while keeping the PID. [Dec 10 wrong-boot control](demo/wrong-boot/index.html#case-2)

## Run the analysis

From the checkout, using Python 3.10+ with no package installs:

```sh
# Recompute the same-boot decisions and earlier wrong-boot control.
python3 -m incident_handoff demo

# Verify a private same-boot capture and put the older two-boot control alongside it.
python3 -m incident_handoff native-demo ~/Downloads/same-boot-capture.tar \
  --wrong-boot-capture ~/Downloads/incident-handoff-capture.tar \
  --target legion-qnx --output out/capture-review
```

Open the printed HTML path in a browser. Click **Handoff note** to get a ticket-sized text file with the verdict and source pointer. The portable replay runs the same verifier on normalized native records. It keeps the normalized digest separate from the full-export digest and preserves the native source locator. The raw archives stay private. `demo --synthetic` generates development fixtures.

The archive importer derives the requested boot, instance, event and code from the paired capture. It checks the QNX qtime boot stamp, UTC and epoch times, native PID, process-qualified buffer, instance anchor and capture command before rendering a verdict. For a signal-mode restart it also verifies that `waitpid` reported `SIGABRT` for the original PID. The same-boot page shows replacement exclusion and original attribution. The separate two-boot page preserves the labelled same-PID, wrong-boot control. [QNX qtime](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.building/topic/syspage/qtime.html) · [QNX slog2info](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/slog2info.html)

## Reproduce on QNX

- [Capture a controlled process crash and replacement on the same QNX boot](CRASH-CAPTURE.md). This path produced the primary Dec 11 evidence. Build the probe with `qcc -Vgcc_ntox86_64`.
- [Capture the original app and its replacement across two QNX guest boots](CAPTURE.md). This path produced the archived Dec 10 control.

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
