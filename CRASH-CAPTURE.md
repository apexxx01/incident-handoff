# Capture a process crash and restart on one QNX boot

Use the licensed x86_64 QNX 8.0 Quick Start Target Image on the Legion. This experiment runs a disposable native C service probe. Both instances actually call `open()` on an absent configuration file, receive `ENOENT`, and log the same diagnostic through QNX `slogger2`. The first aborts. Its supervisor verifies `SIGABRT` with `waitpid()` before the collector reads the retained buffer and starts the replacement. This is a controlled fault injection with a real process termination. The earlier two-boot capture is already verified. This new path has passed host rehearsal and still needs its first QNX guest run. [QNX abnormal termination](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.prog/topic/process_PROCTERM.html) · [QNX wait status](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/w/wait.html)

`termination.txt` records the observed child PID and signal. The collector exports the original PID's retained buffer with `slog2info -f -l`. It stops before starting the replacement if the original buffer is unavailable. Only the dedicated probe's logs and capture metadata go into the packet. [QNX slogger2 retention](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/slogger2.html) · [QNX slog2info options](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/slog2info.html)

## A. Start QEMU and reconnect the bridge

On the Legion, open a WSL2 Ubuntu terminal in the unpacked Quick Start image directory. The [Legion setup](CAPTURE.md) covers the licensed SDK, SSH identity and WSL2 packages. If `mkqnximage --run` keeps the terminal busy, open a second terminal in the same image directory and repeat steps A1 and A2 there before continuing with A4.

**A1.** Load the local QNX SDK environment into the terminal.

```sh
. "$HOME/qnx800/qnxsdp-env.sh"
```

**A2.** Set the SSH identity to the key already set up for your guest. Adjust the local path if yours differs.

```sh
QNX_SSH_KEY="$HOME/.ssh/qnx-legion"
```

**A3.** Start the existing QEMU image with that identity available for root login.

```sh
mkqnximage --run --ssh-ident="$QNX_SSH_KEY"
```

**A4.** Re-add the WSL2 bridge address after starting the guest. If the address already exists, confirm it in A6.

```sh
sudo ip addr add 169.254.57.1/16 dev br0
```

**A5.** Bring the bridge interface up.

```sh
sudo ip link set br0 up
```

**A6.** Confirm `br0` has `169.254.57.1/16` and the `UP` flag. A bridge can report state `UNKNOWN` while the link flag is `UP`.

```sh
ip -4 addr show dev br0
```

**A7.** Resolve the guest's IP from the image directory. If discovery fails, assign the IP displayed by `ifconfig` in the QEMU console to `QNX_GUEST_IP`.

```sh
QNX_GUEST_IP=$(mkqnximage --getip)
```

**A8.** Confirm the guest is QNX 8.0. The verified Quick Start image reported `QNX 8.0.0 x86pc` here.

```sh
ssh -i "$QNX_SSH_KEY" "root@$QNX_GUEST_IP" 'uname -srm'
```

**A9.** Check the guest's instruction set architecture for x86_64.

```sh
ssh -i "$QNX_SSH_KEY" "root@$QNX_GUEST_IP" 'getconf _CS_ARCHITECTURE'
```

**A10.** Check the guest's UTC time before starting a capture.

```sh
ssh -i "$QNX_SSH_KEY" "root@$QNX_GUEST_IP" 'date -u'
```

## B. Build and collect in WSL2

**B1.** Move into your project checkout. Adjust the path for where you copied it on the Legion.

```sh
cd "$HOME/qnx-hackathon"
```

**B2.** Compile the probe for QNX x86_64 and put the binary outside the checkout.

```sh
qcc -Vgcc_ntox86_64 -o /tmp/incident_probe scripts/incident_probe.c
```

**B3.** Copy the native binary to the guest through SSH.

```sh
ssh -i "$QNX_SSH_KEY" "root@$QNX_GUEST_IP" 'cat > /data/home/root/incident_probe' < /tmp/incident_probe
```

**B4.** Let root execute the copied binary.

```sh
ssh -i "$QNX_SSH_KEY" "root@$QNX_GUEST_IP" 'chmod 700 /data/home/root/incident_probe'
```

**B5.** Copy the collector script to the guest.

```sh
ssh -i "$QNX_SSH_KEY" "root@$QNX_GUEST_IP" 'cat > /data/home/root/capture_restart_qnx.sh' < scripts/capture_restart_qnx.sh
```

**B6.** Run the crash and replacement on the same boot. Use a fresh final path such as `incident-handoff-crash-02` for a retry.

```sh
ssh -i "$QNX_SSH_KEY" "root@$QNX_GUEST_IP" 'sh /data/home/root/capture_restart_qnx.sh /data/home/root/incident-handoff-crash /data/home/root/incident_probe'
```

Expect `waitpid pid=... kind=signal signal=SIGABRT`, a saved retained-buffer line for that PID, and a different replacement PID with the same `boot:...` value. If buffer retention fails, the collector leaves the files under the run directory for inspection and emits no tar. The old shell-only exit mode uses the collector without the binary argument and verifies exit status `42`.

**B7.** Pull the completed capture archive to the Legion and check that SSH returns successfully.

```sh
ssh -i "$QNX_SSH_KEY" "root@$QNX_GUEST_IP" 'cat /data/home/root/incident-handoff-crash.tar' > /tmp/incident-handoff-crash.tar
```

**B8.** Check the archive lists `termination.txt`, `before/slog2.log` and `after/slog2.log` before transferring it privately to the Mac.

```sh
tar -tf /tmp/incident-handoff-crash.tar
```

## C. Verify on the Mac

Put the archive in `~/Downloads`. Open a terminal in the project checkout.

**C1.** Import the capture into a fresh report directory and validate the termination PID, boot, instance anchor, exact event and code.

```sh
python3 -m incident_handoff native-demo ~/Downloads/incident-handoff-crash.tar --target legion-qnx --output out/native-crash
```

**C2.** Open the evidence review and compare the replacement and retained-original verdicts.

```sh
open out/native-crash/index.html
```

The replacement-only verdict should be **Evidence missing from packet** even though it emitted the identical diagnostic. The retained original should yield **Evidence present**, pointing to the original `before/slog2.log` source line. The JSON receipt includes `termination` with the observed native PID and `SIGABRT`. Keep the native archive private.
