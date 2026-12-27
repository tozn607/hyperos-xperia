# HyperOS-Xperia Repository Structure & Device Reference

> **Purpose:** Reference map for debugging or extending a single device (`poplar` or `apollo`) without scanning unrelated device directories.

---

## 1. Repository Layout

```text
hyperos-xperia/
├── port_engine.py                         # Unified engine (--device <codename>)
├── neva.sh                                # CLI wrapper (./neva.sh --device <codename> --img|--zip)
├── pull_boot_log.sh                       # ADB/TWRP boot log & ramoops puller
├── STRUCTURE.md                           # This file
├── README.md                              # Concise quick-start
├── bin/                                   # Shared host tools (mkfs.erofs, mke2fs, e2fsdroid, magiskboot, avbtool, secilc, zstd, ...)
├── security/                              # Shared AOSP test/platform keys & AVB RSA keys
├── input/                                 # Shared firmware archives (gitignored)
├── work/<codename>/                       # Per-device workspace, .neva_checkpoint.json, compiled update-binary (gitignored)
├── output/<codename>/                     # Per-device boot.img, system.img, vendor.img, flashable ZIP (gitignored)
│
├── engine/                                # Shared core engine
│   ├── checkpoint.py                      # Stage checkpointing
│   ├── compat_utils.py                    # Shared Xperia/HyperOS 4 compat (ISA, 32-bit runtime, dmabufheap, libcap_rust, /dev/ion, SELinux CIL)
│   ├── extractors.py                      # Xiaomi .tgz / super.img + A/B payload.bin + A-only .new.dat.br + EROFS/EXT4 unpack
│   ├── fs_utils.py                        # Tree merge, regex file patching
│   ├── isa_check.py                       # AArch64 ELF ISA scanner (armv8.0 vs armv8.2)
│   ├── logger.py                          # Console logger
│   ├── module_manager.py                  # Multi-directory module discovery sorted by (order, id)
│   ├── patch_utils.py                     # Shared DEX/JAR/ELF/XML/init-rc/fstab/aapt2/boot-logger helpers
│   ├── sparse.py                          # Android sparse image reader & zero-copy SparseFileView
│   ├── super_unpack.py                    # Direct LP metadata parser & partition extractor for raw/sparse super.img
│   └── ext4/                              # Pure-Python EXT4 extractor
│
├── layers/hyperos4/                       # Shared Xiaomi 17 (pudding) HyperOS 4 donor layer
│   ├── config.json                        # Donor partitions (system, system_ext, product, mi_ext), debloat, common props
│   └── modules/
│       ├── hyperos_merge/     [order=10]  # Merge system_ext/product/mi_ext into SAR + strip A/B OTA
│       ├── debloat/           [order=20]  # Debloat + purge stale dexpreopt/oat/vdex caches
│       ├── hyperos_common/    [order=25]  # skip_mount.cfg, reboot_on_failure strip, Xiaomi init disables, init permissive, ELF/DEX fixes, boot logger
│       └── props/             [order=40]  # Inject neva_info.json + merged build_prop_tweaks + ro.apex.updatable + 64-bit Zygote fallback
│
└── devices/
    ├── poplar/                            # Sony Xperia XZ1
    │   ├── config.json
    │   ├── neva_info.json
    │   ├── src/updater.c
    │   └── modules/poplar_compat/ [order=30]  # apply.py + linux419.py
    └── apollo/                            # Sony Xperia XZ2 Compact
        ├── config.json
        ├── neva_info.json
        ├── src/updater.c
        └── modules/apollo_compat/ [order=30]  # apply.py + linux49.py, apex_ext4.py
```

---

## 2. Module Pipeline & Config Merging

### Execution Order (`ModuleManager`)
Discovers `layers/hyperos4/modules/*` and `devices/<codename>/modules/*`:
1. **`[10] hyperos_merge`** — Merges `system_ext` and `product` into `/system/<part>` (with root symlinks), merges `mi_ext/product/*` -> `/system/product`, `mi_ext/system/*` -> `/system`, appends `mi_ext/etc/build.prop` -> `/system/build.prop` (preserving `ro.mi.os.version.*`), places remaining `mi_ext` at `/mi_ext`, cleans conflicting donor props, and strips A/B OTA & verity files.
2. **`[20] debloat`** — Applies `debloat` globs across `system`, `system_ext`, `product`, and `mi_ext`, and purges stale dexpreopt/oat/vdex caches.
3. **`[25] hyperos_common`** — Installs `/system/system_ext/etc/init/config/skip_mount.cfg`, strips `reboot_on_failure` from `init.rc`/`apexd.rc`, disables incompatible Xiaomi BPF/partition init hooks (`hyper_bpfloader`, `dynbpfloader`, `miuibpfservice`, `init.miui.opconfig.rc`, `init.miui.mi_ext.rc`, `/cust` mount lines), patches `/system/bin/init` `security_setenforce(1->0)`, removes known crashers (`libdolphin.so`, `Dirac*`, `com.qualcomm.location`), patches `libdmabufheap`, `libcap_rust` (`<5.8` kernels), `/dev/ion` SELinux label, `LockSettingsService.enforceFrpNotActive`, and installs `/data/neva/boot.log` + `/system/bin/neva_hyperos_boot.sh`.
4. **`[30] <device>_compat`** — Applies target-specific kernel, ISA, 32-bit runtime, BPF, APEX, and SELinux CIL validation.
5. **`[40] props`** — Injects `devices/<codename>/neva_info.json` (`ro.neva.*`), merged `build_prop_tweaks`, `ro.apex.updatable=true`, and 64-bit Zygote props (only if `app_process32` is absent).

### Config Merging (`layers/hyperos4/config.json` + `devices/<codename>/config.json`)
- **`target_device` & top-level metadata:** Taken from `devices/<codename>/config.json`.
- **`debloat`:** Union per partition, minus any entries in device `debloat_keep`.
- **`build_prop_tweaks`:** Base list merged with device list; device entries override base entries with the same property key.

---

## 3. Device Reference Cards

### `poplar` — Sony Xperia XZ1 (`devices/poplar/`)
| Attribute | Value |
|---|---|
| **SoC / ISA** | Qualcomm MSM8998 (Snapdragon 835, Kryo 280) — `armv8.0` |
| **Target Base** | LineageOS 24.0 (`poplar`), Android 17, **Linux 4.19** |
| **Partition / FS** | **A-only**, `system.img` = **EROFS (`lz4hc,9`)**, max `5,242,880,000` bytes; `vendor.img` = `1,610,612,736` bytes |
| **Target Extraction** | `boot.img` + `system.new.dat.br` + `vendor.new.dat.br` |
| **Vendor In-Place Patches** | Strip `fileencryption=ice`, add `can-swap-width-height` to HEVC/VP8/VP9 decoders, `zramsize=50%` → `zramsize=60%` |
| **Boot Patches** | Ramdisk `system/etc/fstab.qcom` (insert EROFS `/system` mount, strip `fileencryption`/`avb`, `zramsize=50%->60%`), cmdline `androidboot.selinux=permissive`, sync `os_version` & `os_patch_level` with donor `build.prop` |
| **Display / GPU** | 5.2" 1080x1920 60Hz LCD, `430` DPI, Adreno 540 (`skiagl`, `use_buffer_age=false`, `disable_client_composition_cache=1`) |
| **`poplar_compat` Scope** | • ARMv8.0-A ISA audit & 32-bit Bionic runtime check<br>• Linux 4.19 `uprobestats` APEX, `netbpfload`, `bpfloader`, `/system/etc/bpf`<br>• Root mountpoints (`/cache`, `/persist`, `/bt_firmware`, `/firmware -> /vendor/firmware`)<br>• SELinux CIL conflict resolution + `secilc` validation<br>• Minimal `neva_poplar_compat.rc` + `neva_poplar_boot.sh` |
| **Updater (`src/updater.c`)** | A-only EROFS raw block flasher (`boot`, `system`, `vendor`) |

---

### `apollo` — Sony Xperia XZ2 Compact (`devices/apollo/`)
| Attribute | Value |
|---|---|
| **SoC / ISA** | Qualcomm SDM845 (Snapdragon 845, Kryo 385) — `armv8.2` |
| **Target Base** | LineageOS 22.2 (`apollo`, ZIP alias `xz2c`), Android 15, **Linux 4.9** |
| **Partition / FS** | **A/B**, `system.img` = **EXT4** (`mke2fs` + `e2fsdroid`), max `8,589,934,592` bytes (8192 MiB); `vendor.img` = `1,056,714,752` bytes |
| **Target Extraction** | `payload.bin` (`boot`, `dtbo`, `vbmeta`, `system`, `vendor`) |
| **Vendor In-Place Patches** | Strip `fileencryption=ice` & `,avb`, add `can-swap-width-height` to HEVC/VP8/VP9 decoders, `hvdcp_opti` ubsan mul-overflow bypass, `zramsize=25%` → `zramsize=60%` |
| **Boot Patches** | Ramdisk `fstab.qcom` (strip `fileencryption`/`avb`, `zramsize=25%->60%`), cmdline `androidboot.selinux=permissive loglevel=4`, sync `os_version` & `os_patch_level` with donor `build.prop` |
| **Display / GPU** | 5.0" 1080x2160 60Hz LCD, `480` DPI, Adreno 630 (`skiaglthreaded`, `use_buffer_age=true`, `disable_client_composition_cache=0`, triple buffering) |
| **`apollo_compat` Scope** | • ARMv8.2-A ISA audit & 32-bit Bionic runtime check<br>• Linux 4.9 suite: Bionic `MADV_WIPEONFORK -> MADV_NORMAL`, EROFS/CAPEX→EXT4 APEX conversion (`clatd` 6755, `uprobestats` strip), `/system/xinit` first-stage init + isolated `bpfloader`, `libnetd_updatable.so` (`fmt::v11 -> v12`), `service-connectivity.jar` BPF 4.9 gating (dynamic `SdkLevel.isAtLeastB`), `libcutils` ashmem, `libhwui` `F_SEAL_FUTURE_WRITE` strip (64+32-bit), `libprocessgroup_setup` (`cpuset_v2_mode` strip), `libui` Gralloc2 bypass (64+32-bit verified `pudding` sites), `libgpuwork` eBPF no-op, `/metadata` tmpfs mount, SELinux CIL `nlmsg`/`policycaps` strip + `secilc`<br>• Minimal `neva_apollo_compat.rc` (`/dev/stune` cgroups + `CneApp`/`IWlanService` bind-mask) + `neva_apollo_boot.sh` |
| **Updater (`src/updater.c`)** | A/B EXT4 slot-aware flasher (`boot`, `system`, `vendor`) |
