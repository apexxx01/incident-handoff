# Review the incident

1. From the project checkout run `python3 -m incident_handoff demo`. Open the printed local path. The header says **Replay of QNX 8.0 capture**.
2. In **Replacement app only**, compare the expected and observed boot and instance. The verdict is **Evidence missing from packet**.
3. Open **Same PID, wrong session**. Both columns show PID 651287. The boot mismatch still excludes the candidate. This comparison is explicitly marked as a synthetic control.
4. Open **Original retained export**. The verdict is **Evidence present**. Read the instance anchor and incident side by side. The full and JSON receipts distinguish replay and original export digests.
5. Run `python3 -m incident_handoff benchmark` to reproduce the controlled 43-case comparison. The baseline is first-text-match and the input changes are fixture controls.
6. With the private accepted capture tar, run `python3 -m incident_handoff native-demo incident-handoff-capture.tar --target legion-qnx --output out/full-review`. Open the printed path. The header changes to **Recorded on QNX 8.0** and the source resolves to `before/slog2.log:2`.

For native reproduction, use [the two-boot runbook](CAPTURE.md). The separate [supervised-exit runbook](CRASH-CAPTURE.md) exercises same-boot retention and needs its first live guest validation.
