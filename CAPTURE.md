# Capture Incident Handoff on the Legion

This setup produced the verified Dec 10 capture. The Lenovo Legion (x86 Windows) ran WSL2 Ubuntu with QNX SDP 8.0 and the x86_64 Quick Start Target Image in QEMU. The guest reported `QNX 8.0.0 x86pc`. The Mac ran the analyzer. [QNX QEMU requirements](https://www.qnx.com/developers/docs/qnxeverywhere/com.qnx.doc.target_images/topic/qsti_qemu/about.html) · [Launch the image](https://qnx.com/developers/docs/qnxeverywhere/com.qnx.doc.target_images/topic/qsti_qemu/getting_started.html)

## 1. Start the target and check SSH

On the Legion, install `bridge-utils` and `net-tools` in WSL2 Ubuntu in addition to the Quick Start prerequisites. The local QEMU bridge needed to be up at `169.254.57.1/16`.

```sh
sudo apt install bridge-utils net-tools
if ! ip link show br0 >/dev/null 2>&1; then
  sudo brctl addbr br0
fi
sudo ip addr replace 169.254.57.1/16 dev br0
sudo ip link set dev br0 up
ip -br addr show br0
```

With the license deployed and the SDK and image installed, source the SDK environment. From the unpacked image directory, start the guest with the SSH identity configured through `--ssh-ident`. Set `QNX_SSH_KEY` to the local identity file used for this guest. Keep the same writable guest disk and identity for both boots. [mkqnximage options](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/m/mkqnximage.html)

```sh
. "$HOME/qnx800/qnxsdp-env.sh"
QNX_SSH_KEY="$HOME/.ssh/qnx-legion"
mkqnximage --run --ssh-ident="$QNX_SSH_KEY"
```

In another WSL2 terminal, source the same SDK environment, set `QNX_SSH_KEY` again and work from the image directory. Get the guest IP with `mkqnximage --getip` or use the IP shown by `ifconfig` in the guest console. `169.254.57.1` is the host bridge address.

```sh
QNX_GUEST_IP=$(mkqnximage --getip)
ssh -i "$QNX_SSH_KEY" "root@$QNX_GUEST_IP" 'uname -srm; pidin syspage=qtime; command -v slog2info'
```

Expect QNX 8.0, a nonzero `boot:` field and a path to `slog2info`. The collector stores that kernel boot timestamp and its qtime output. [QNX qtime reference](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.building/topic/syspage/qtime.html)

## 2. Record the original app

The Legion's collector lives at `/data/home/root/capture_qnx.sh`. To put it there from a checkout on the Legion, send [scripts/capture_qnx.sh](scripts/capture_qnx.sh) over the SSH session:

```sh
ssh -i "$QNX_SSH_KEY" "root@$QNX_GUEST_IP" \
  'cat > /data/home/root/capture_qnx.sh' < scripts/capture_qnx.sh
```

Run the first phase as root in the QNX guest:

```sh
sh /data/home/root/capture_qnx.sh before /data/home/root/incident-handoff-capture
```

Wait for `Saved original app PID ...`. The collector logs a deliberately authored incident marker from a disposable app process, then saves its native export, boot ID, observed PID, UTC and epoch timestamps, QNX version and export command. The packet needs a fresh directory. Set the guest clock correctly before capture.

## 3. Reboot the guest and record the replacement

Reboot the QNX guest from its root shell:

```sh
shutdown -S reboot
```

Reconnect as root with the same key after the guest boots. Refresh the guest IP if it changed. Then run the second phase:

```sh
sh /data/home/root/capture_qnx.sh after /data/home/root/incident-handoff-capture
```

The collector checks that the boot timestamp changed before starting the replacement. It packages the saved pre-reboot export and the replacement export. The original export was saved to persistent storage before reboot. [QNX shutdown reference](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/shutdown.html)

## 4. Transfer and validate on the Mac

The Legion pulled the archive via SSH with `cat`. Run this in WSL2 and transfer the resulting tar to the Mac:

```sh
ssh -i "$QNX_SSH_KEY" "root@$QNX_GUEST_IP" \
  'cat /data/home/root/incident-handoff-capture.tar' > incident-handoff-capture.tar.partial &&
mv incident-handoff-capture.tar.partial incident-handoff-capture.tar
```

On the Mac, from this checkout:

```sh
tar -tf ~/Downloads/incident-handoff-capture.tar
python3 -m incident_handoff native-demo ~/Downloads/incident-handoff-capture.tar --target legion-qnx --output out/native
open out/native/index.html
```

The importer checks the archive member list and stages accepted files in a temporary directory. For manual inspection, the same command also accepts an extracted directory:

```sh
mkdir -p out/native-capture
tar -xf ~/Downloads/incident-handoff-capture.tar -C out/native-capture
python3 -m incident_handoff native-demo out/native-capture --target legion-qnx --output out/native-from-directory
```

Use fresh output paths when repeating the capture. The archive contains `run-id.txt`, `before/` and `after/`. A successful import produces missing evidence for the replacement alone, missing evidence for a synthetic same-PID wrong-session control, and a source-linked match for the retained export.

The Dec 10 packet cleared the gate at **12:44 IST**, ahead of the 13:00 deadline. It contained both native logs with the same run ID. The boot IDs were `boot:6b1a48e6` and `boot:6b1a4fc7`. The importer selected `before/slog2.log`, line 2, from PID `651287` after rejecting the replacement and the synthetic control as matches.
