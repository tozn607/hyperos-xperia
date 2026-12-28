#!/usr/bin/env python3
"""
HyperOS 4 Common Donor Compatibility Module (order=25)
Boot-minimal shared Xiaomi 17 (pudding / Android 17) patches:
- /system/system_ext/etc/init/config/skip_mount.cfg (from MysticGSI patches/37/hyperos)
- Strip reboot_on_failure from init.rc and apexd.rc
- Patch /system/bin/init security_setenforce permissive check (when pattern matches)
- Remove known crashers (libdolphin.so, Dirac*, com.qualcomm.location)
- libdmabufheap, libcap_rust (<5.8 kernels), /dev/ion file_contexts
- LockSettingsService.enforceFrpNotActive void stub in services.jar
- Persistent boot logger (/data/neva/boot.log) & minimal /system/bin/neva_hyperos_boot.sh
"""

import shutil
from pathlib import Path

from engine.compat_utils import (
    patch_ion_file_contexts,
    patch_libcap_rust_cap_within_bound,
    patch_libdmabufheap,
)
from engine.patch_utils import (
    disable_init_services,
    drop_lines_containing,
    install_boot_logger,
    patch_jar_methods,
    resolve_sar_root,
    resolve_subpart_dir,
)

SKIP_MOUNT_CFG = """# Skip "system" mountpoints.
/oem
/product
/system_ext
/mi_ext
# Skip sub-mountpoints of system mountpoints.
/oem/*
/product/*
/system_ext/*
/system/*
/mi_ext/*
"""


def _install_skip_mount_cfg(se_dir: Path, logger):
    cfg = se_dir / "etc" / "init" / "config" / "skip_mount.cfg"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(SKIP_MOUNT_CFG, encoding="utf-8")
    cfg.chmod(0o644)
    logger.info("  [+] Installed /system_ext/etc/init/config/skip_mount.cfg")


def _strip_reboot_on_failure(sys_inner: Path, logger):
    for rel in ("etc/init/hw/init.rc", "etc/init/apexd.rc"):
        p = sys_inner / rel
        if p.exists():
            drop_lines_containing(p, ["reboot_on_failure"])
            logger.info(f"  [+] Stripped reboot_on_failure from /system/{rel}")


def _patch_init_permissive(sys_inner: Path, logger):
    """Apply MysticGSI Android 17 security_setenforce permissive patch if pattern matches."""
    init_path = sys_inner / "bin" / "init"
    if not init_path.exists() or init_path.is_symlink():
        return
    patterns = [
        (
            "security_setenforce(1->0)",
            bytes.fromhex("1F0400710001005420008052"),
            bytes.fromhex("1F0400710001005400008052"),
        ),
        (
            "android17_setenforce(0)",
            bytes.fromhex("BF060071E8079F1A0801164A08010037E003162A"),
            bytes.fromhex("BF060071E8079F1A0801164A1F2003D500008052"),
        ),
    ]
    data = init_path.read_bytes()
    matched = 0
    for label, old_b, new_b in patterns:
        if new_b in data and old_b not in data:
            logger.info(f"  [*] init already patched ({label})")
            matched += 1
            continue
        cnt = data.count(old_b)
        if cnt == 1:
            data = data.replace(old_b, new_b, 1)
            matched += 1
            logger.info(f"  [+] Patched /system/bin/init ({label})")
    if matched:
        init_path.write_bytes(data)
    else:
        logger.warn("  [!] No known security_setenforce pattern matched in /system/bin/init (relying on cmdline permissive)")


def _remove_known_crashers(sys_inner: Path, se_dir: Path, logger):
    removed = 0
    for base in (sys_inner, se_dir):
        for rel in (
            "lib64/libdolphin.so",
            "priv-app/DiracAudioControlService",
            "app/DiracManager",
            "priv-app/com.qualcomm.location",
        ):
            p = base / rel
            if p.is_dir() and not p.is_symlink():
                shutil.rmtree(p, ignore_errors=True)
                removed += 1
            elif p.exists() or p.is_symlink():
                p.unlink(missing_ok=True)
                removed += 1
    if removed:
        logger.info(f"  [-] Removed {removed} known crasher artifact(s) (libdolphin/Dirac/qcom.location)")


def _disable_incompatible_xiaomi_services(sar_root: Path, se_dir: Path, prod_dir: Path, logger):
    """Disable Xiaomi/HyperOS BPF and nonexistent-partition init hooks incompatible with Xperia."""
    se_init = se_dir / "etc" / "init"

    hyper_bpf_rc = se_init / "hyper_bpfloader.rc"
    if hyper_bpf_rc.exists():
        disable_init_services(hyper_bpf_rc, {"hyper_bpfloader", "dynbpfloader"}, logger)
        drop_lines_containing(hyper_bpf_rc, ["exec_start hyper_bpfloader", "start dynbpfloader", "reboot_on_failure"])
        logger.info("  [+] Neutralized hyper_bpfloader/dynbpfloader triggers in hyper_bpfloader.rc")

    disable_init_services(se_init / "bpf_service.rc", {"miuibpfservice"}, logger)

    for rel_rc in (
        prod_dir / "etc" / "init" / "init.miui.opconfig.rc",
        sar_root / "mi_ext" / "etc" / "init" / "init.miui.mi_ext.rc",
    ):
        if rel_rc.exists() or rel_rc.is_symlink():
            rel_rc.unlink(missing_ok=True)
            logger.info(f"  [-] Removed incompatible init rc {rel_rc.relative_to(sar_root)}")

    cust_rc = se_init / "init.miui.cust.rc"
    if cust_rc.exists():
        drop_lines_containing(
            cust_rc,
            [
                "wait ${ro.miui.block_device_path}/cust",
                "mount erofs",
                "mount ext4",
                "exec_start cust_data_keeper",
                "xiaomi_mount_cust",
            ],
        )
        logger.info("  [+] Stripped nonexistent /cust mount hooks from init.miui.cust.rc")


def _patch_surfaceflinger_hwc23_config_group(se_dir: Path, logger):
    """Zero CONFIG_GROUP (attr 7) in HWComposer::getModesFromLegacyDisplayConfigs for HWC 2.3."""
    sf_path = se_dir / "lib64" / "libsurfaceflinger.so"
    if not sf_path.exists() or sf_path.is_symlink():
        return
    prefix = bytes.fromhex("e3008052ea0f00fde80b00f9")
    suffix = bytes.fromhex("e02300b9")
    mov_w0_wzr = bytes.fromhex("e0031f2a")
    data = bytearray(sf_path.read_bytes())
    if prefix + mov_w0_wzr + suffix in data:
        logger.info("  [*] libsurfaceflinger.so HWC 2.3 CONFIG_GROUP already patched")
        return
    matches = []
    start = 0
    while True:
        pos = data.find(prefix, start)
        if pos == -1:
            break
        if pos + 20 <= len(data) and data[pos + 16 : pos + 20] == suffix and (data[pos + 15] & 0xFC) == 0x94:
            matches.append(pos)
        start = pos + 1
    if len(matches) != 1:
        logger.warn(f"  [!] libsurfaceflinger.so HWC 2.3 CONFIG_GROUP pattern matched {len(matches)} site(s); skipping")
        return
    pos = matches[0]
    data[pos + 12 : pos + 16] = mov_w0_wzr
    sf_path.write_bytes(data)
    logger.info(f"  [+] Patched system_ext/lib64/libsurfaceflinger.so (HWC 2.3 CONFIG_GROUP -> 0 at 0x{pos + 12:x})")


def _install_common_boot_script(sys_inner: Path, logger):
    bin_dir = sys_inner / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    boot_sh = bin_dir / "neva_hyperos_boot.sh"
    boot_sh.write_text(
        """#!/system/bin/sh
# Minimal HyperOS 4 post-boot helper (4GB RAM zRAM + VM tuning)

if [ -b /dev/block/zram0 ] && [ -w /sys/block/zram0/disksize ]; then
    cur_zram="$(cat /sys/block/zram0/disksize 2>/dev/null || echo 0)"
    if [ "$cur_zram" -lt 2147483648 ] 2>/dev/null; then
        /system/bin/swapoff /dev/block/zram0 2>/dev/null || true
        echo 1 > /sys/block/zram0/reset 2>/dev/null || true
        echo lz4 > /sys/block/zram0/comp_algorithm 2>/dev/null || true
        echo 2147483648 > /sys/block/zram0/disksize 2>/dev/null || true
        /system/bin/mkswap /dev/block/zram0 2>/dev/null || true
        /system/bin/swapon /dev/block/zram0 2>/dev/null || true
    fi
fi
echo 100 > /proc/sys/vm/swappiness 2>/dev/null || true
echo 0 > /proc/sys/vm/page-cluster 2>/dev/null || true
echo 100 > /proc/sys/vm/vfs_cache_pressure 2>/dev/null || true
""",
        encoding="utf-8",
    )
    boot_sh.chmod(0o755)
    logger.info("  [+] Installed /system/bin/neva_hyperos_boot.sh")


def apply(context):
    fs_dir = Path(context["fs_dir"])
    target_fs_dir = Path(context["target_fs_dir"])
    config = context.get("config", {})
    logger = context["logger"]

    sar_root = resolve_sar_root(fs_dir)
    sys_inner = sar_root / "system"
    se_dir = resolve_subpart_dir(sys_inner, "system_ext")
    prod_dir = resolve_subpart_dir(sys_inner, "product")
    target_vendor = target_fs_dir / "vendor"
    target_dev = config.get("target_device", {})
    fs_type = target_dev.get("system_fs_type", "ext4").lower()
    zram_patch = target_dev.get("zram_patch")
    rom_name = config.get("rom_name", "HyperOS-Xperia")

    _install_skip_mount_cfg(se_dir, logger)
    _strip_reboot_on_failure(sys_inner, logger)
    _disable_incompatible_xiaomi_services(sar_root, se_dir, prod_dir, logger)
    _patch_init_permissive(sys_inner, logger)
    _remove_known_crashers(sys_inner, se_dir, logger)
    patch_libdmabufheap(sys_inner, logger)
    patch_libcap_rust_cap_within_bound(sys_inner, logger)
    patch_ion_file_contexts(sys_inner, logger)
    _patch_surfaceflinger_hwc23_config_group(se_dir, logger)

    patch_jar_methods(
        sys_inner / "framework" / "services.jar",
        {("Lcom/android/server/locksettings/LockSettingsService;", "enforceFrpNotActive"): bytes.fromhex("0e00")},
        logger,
    )

    install_boot_logger(sys_inner, target_vendor, logger, fs_type=fs_type, zram_patch=zram_patch, rom_name=rom_name)
    _install_common_boot_script(sys_inner, logger)
    return True
