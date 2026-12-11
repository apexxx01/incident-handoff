# Review the incident

1. Run `python3 -m incident_handoff demo` from the project checkout and open the path it prints. The header identifies a replay of a QNX 8.0 app restart.
2. In **Replacement only · identical event**, compare the identities. Both show `boot:6b1c3661`. PID `847894` is the replacement and the verdict is **Evidence missing from packet**. The matching diagnostic and code leave the instance mismatch intact.
3. Open **Original retained export**. The verdict is **Evidence present**. `waitpid` records `SIGABRT` for PID `692247`. The native locator is `before/slog2.log:4`, after the instance anchor at line 3. The source digest covers the full original export, and the receipt lists the normalized replay digest separately.
4. Select **Try the earlier two-boot control**. Both PID cells show `651287`, while the boot IDs differ. This copied PID comparison is explicitly synthetic. The two boots in the historical capture are real.
5. Run `python3 -m incident_handoff benchmark` to reproduce the controlled comparison. It uses the Dec 10 replay records and derived fixture inputs.
6. To review both full private archives, run `python3 -m incident_handoff native-demo ~/Downloads/same-boot-capture.tar --wrong-boot-capture ~/Downloads/incident-handoff-capture.tar --target legion-qnx --output out/full-review`. Open the printed path. The header says **Recorded on QNX 8.0**.

Follow the [same-boot runbook](CRASH-CAPTURE.md) or the [two-boot runbook](CAPTURE.md) to collect a new packet.
