# Alpha 91 AP0 – feasibility probes (experimental, not product code)

Run only against the DEV VM with synthetic media. `./run.sh <probe>` sends the scripts of one probe to the DEV VM
and runs them as root. Prerequisites: snapshot `s07-ci-alpha89-fixtures`, `triagebox-testenv/host/upload.sh afd9e82`.

| Probe | Question |
|---|---|
| s1 | TSK and blkid without UID 0 |
| s2 | helper mounts, unprivileged process inventories through a directory descriptor |
| s3, s3b | adb / usbmuxd / FUSE permissions with emulated USB interfaces |
| s4 | prototype of a tightly restricted root helper |
| s5 | s1, s2, s4 in an emulated ARM64 Debian 12 guest (systemd 252) |
| s6 | resumable, reversible ownership handover on a synthetic tree |

Results: `docs/alpha91-ap0-feasibility.md`. The scripts need the private test environment (`triagebox-testenv`, not in this repository).
