# HyperOS-Xperia

Boot-minimal HyperOS 4 (Android 17) ROM porting tool for Sony Xperia devices, using **Xiaomi 17 (`pudding`, HyperOS 4 / OS4.0.6.0.XPCCNXM)** as the system donor and **LineageOS** as the device/vendor base.

## Supported Devices
- **Sony Xperia XZ1** (`poplar`) — MSM8998 / Linux 4.19 / A-only EROFS
- **Sony Xperia XZ2 Compact** (`apollo`) — SDM845 / Linux 4.9 / A/B EXT4

See [STRUCTURE.md](STRUCTURE.md) for the repository layout, module pipeline, and per-device technical details.

## Quick Start

Place the donor Xiaomi 17 HyperOS 4 firmware (`.tgz`, `.zip`, or `super.img`) and target LineageOS ZIP in `input/`, then run:

```bash
# List available devices
./neva.sh --list-devices

# Build standalone fastboot images (output/<device>/)
./neva.sh --device poplar --clean --img

# Build a TWRP/Recovery flashable ZIP (output/<device>/)
./neva.sh --device apollo --clean --zip
```

## Notes
- First-stage focus is **booting reliably** with persistent logs written to `/data/neva/boot.log` (pull with `./pull_boot_log.sh`).
- Stock HyperOS SetupWizard/Provision is kept for v1 (no injected APKs such as `Provision.apk` or `Phonesky.apk`).
- Sparse `super.img` inside Xiaomi fastboot `.tgz` archives is read directly via `SparseFileView` without creating an intermediate raw `super_raw.img`.

## Credits
- https://github.com/tozn607/coloros-xperia
- https://github.com/MysticGSI/mysticgsi
