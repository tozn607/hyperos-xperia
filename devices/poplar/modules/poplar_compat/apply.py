#!/usr/bin/env python3
"""
Sony Xperia XZ1 (poplar / msm8998) Boot-Minimal Compatibility Module (order=30)
Handles XZ1-specific ARMv8.0-A ISA audit, 32-bit runtime preservation,
root mountpoints, Linux 4.19 BPF stack, SELinux CIL validation, and minimal
post-boot script.
"""

import os
import shutil
from pathlib import Path

from devices.poplar.modules.poplar_compat.linux419 import _port_poplar_bpf_stack
from engine.compat_utils import (
    audit_core_elfs,
    cleanup_apex_dup_libs_and_services,
    preserve_32bit_runtime,
    resolve_and_validate_selinux_cil,
)
from engine.patch_utils import resolve_sar_root, resolve_target_sys_inner


def _install_poplar_boot_compat(sys_inner: Path, logger):
    """Install minimal XZ1 post-boot helper script and init rc."""
    bin_dir = sys_inner / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    boot_sh = bin_dir / "neva_poplar_boot.sh"
    boot_sh.write_text(
        """#!/system/bin/sh
/system/bin/sh /system/bin/neva_hyperos_boot.sh
""",
        encoding="utf-8",
    )
    boot_sh.chmod(0o755)

    init_dir = sys_inner / "etc" / "init"
    init_dir.mkdir(parents=True, exist_ok=True)
    rc_path = init_dir / "neva_poplar_compat.rc"
    rc_path.write_text(
        """# HyperOS-XZ1 minimal post-boot compatibility helper
on post-fs
    setprop vendor.audio.hw.aac.encoder false
    setprop qcom.hw.aac.encoder false

on post-fs-data
    setprop persist.vendor.sys.fp.vendor fpc

on property:ro.persistent_properties.ready=true
    setprop persist.vendor.sys.fp.vendor fpc

on boot
    setprop vendor.audio.hw.aac.encoder false
    setprop qcom.hw.aac.encoder false
    setprop persist.vendor.sys.fp.vendor fpc

on property:sys.boot_completed=1
    start neva_poplar_compat

service neva_poplar_compat /system/bin/sh /system/bin/neva_poplar_boot.sh
    user root
    group root
    seclabel u:r:shell:s0
    disabled
    oneshot
""",
        encoding="utf-8",
    )
    logger.info("  [+] Installed /system/etc/init/neva_poplar_compat.rc + /system/bin/neva_poplar_boot.sh")


def apply(context):
    fs_dir = Path(context["fs_dir"])
    target_fs_dir = Path(context["target_fs_dir"])
    bin_dir = Path(context["bin_dir"])
    config = context.get("config", {})
    logger = context["logger"]

    sar_root = resolve_sar_root(fs_dir)
    sys_inner = sar_root / "system"
    target_sys_inner = resolve_target_sys_inner(target_fs_dir)
    target_vendor = target_fs_dir / "vendor"
    isa_level = config.get("target_device", {}).get("isa_level", "armv8.0")

    logger.info("Applying Sony Xperia XZ1 (poplar / msm8998) boot-minimal compatibility layer...")

    # 1. ARMv8.0-A ISA audit
    audit_core_elfs(sys_inner, target_sys_inner, isa_level, "msm8998", logger)

    # 2. 32-bit Vendor HAL Bridge
    preserve_32bit_runtime(sys_inner, target_sys_inner, "poplar", logger)

    # 3. Root mountpoints (/cache, /persist) & symlinks (/bt_firmware, /firmware)
    for dir_name in ("persist", "bt_firmware", "firmware", "cache"):
        p = sar_root / dir_name
        if p.is_symlink():
            p.unlink()
        elif p.is_dir() and dir_name in ("bt_firmware", "firmware"):
            shutil.rmtree(p, ignore_errors=True)
    for mnt_dir in ("cache", "persist"):
        (sar_root / mnt_dir).mkdir(parents=True, exist_ok=True)
    for link_name, target in (("bt_firmware", "/vendor/bt_firmware"), ("firmware", "/vendor/firmware")):
        lp = sar_root / link_name
        if not lp.exists() and not lp.is_symlink():
            os.symlink(target, lp)

    # 4. Linux 4.19 uprobestats APEX, netbpfload + mainline BPF, bpfloader, & /system/etc/bpf
    if not _port_poplar_bpf_stack(sys_inner, target_sys_inner, bin_dir, logger):
        return False

    # 5. Deduplicate APEX-provided libs and mark graphics services updatable
    cleanup_apex_dup_libs_and_services(sys_inner, logger)

    # 6. SELinux context cleanup & secilc check
    if not resolve_and_validate_selinux_cil(
        sys_inner, target_vendor, bin_dir, logger, default_vers="202604", strip_nlmsg_policycaps=False
    ):
        return False

    # 7. Minimal post-boot compat helper
    _install_poplar_boot_compat(sys_inner, logger)

    logger.success("XZ1 (poplar) boot-minimal compatibility layer applied.")
    return True
