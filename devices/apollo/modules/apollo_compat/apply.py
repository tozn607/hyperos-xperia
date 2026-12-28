#!/usr/bin/env python3
"""
Sony Xperia XZ2 Compact (apollo / sdm845) Boot-Minimal Compatibility Module (order=30)
Handles XZ2c-specific Linux 4.9 compat (Bionic MADV_WIPEONFORK, EROFS->EXT4 APEXes,
/system/xinit first-stage init, BPF/netbpfload, ashmem/memfd, Gralloc2, gpuservice,
/metadata tmpfs, /dev/stune cgroups, CneApp/IWlanService mask) and SELinux CIL validation.
"""

import os
import shutil
from pathlib import Path

from devices.apollo.modules.apollo_compat.apex_ext4 import _convert_erofs_apexes_to_ext4
from devices.apollo.modules.apollo_compat.linux49 import (
    _install_apollo_first_stage_init,
    _patch_bionic_madv_wipeonfork,
    _patch_gpuservice_ebpf,
    _patch_libcutils_ashmem,
    _patch_libhwui_memfd_seal,
    _patch_libprocessgroup_setup,
    _patch_libui_gralloc2,
    _patch_libutils_epoll_pwait2,
    _patch_metadata_tmpfs,
    _port_apollo_bpf_stack,
)
from engine.compat_utils import (
    audit_core_elfs,
    cleanup_apex_dup_libs_and_services,
    preserve_32bit_runtime,
    resolve_and_validate_selinux_cil,
)
from engine.patch_utils import resolve_sar_root, resolve_target_sys_inner


def _install_apollo_boot_compat(sys_inner: Path, logger):
    """Install minimal XZ2c post-boot script, /dev/stune cgroups, and CneApp/IWlanService bind-mask."""
    bin_dir = sys_inner / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    boot_sh = bin_dir / "neva_apollo_boot.sh"
    boot_sh.write_text(
        """#!/system/bin/sh
/system/bin/sh /system/bin/neva_hyperos_boot.sh

# Disable cgroup v2 cached_apps_freezer on Linux 4.9 (avoids cgroup.freeze ENOENT errors)
/system/bin/settings put global cached_apps_freezer disabled 2>/dev/null || true
""",
        encoding="utf-8",
    )
    boot_sh.chmod(0o755)

    empty_dir = sys_inner / "etc" / "apollo_empty"
    empty_dir.mkdir(parents=True, exist_ok=True)
    empty_dir.chmod(0o755)

    init_dir = sys_inner / "etc" / "init"
    init_dir.mkdir(parents=True, exist_ok=True)
    rc_path = init_dir / "neva_apollo_compat.rc"
    rc_path.write_text(
        """# HyperOS-XZ2C minimal post-boot compatibility helper
on init
    # Restore /dev/stune cgroup hierarchy for LineageOS Power HAL (libperfmgr) on Linux 4.9
    # Note: Linux 4.9 schedtune allows 8 cgroups total (root + audio-app + 6 below)
    mkdir /dev/stune/foreground
    mkdir /dev/stune/background
    mkdir /dev/stune/top-app
    mkdir /dev/stune/rt
    mkdir /dev/stune/system-background
    mkdir /dev/stune/camera-daemon
    chown system system /dev/stune
    chown system system /dev/stune/foreground /dev/stune/background /dev/stune/top-app /dev/stune/rt /dev/stune/system-background /dev/stune/camera-daemon
    chown system system /dev/stune/tasks /dev/stune/cgroup.procs
    chown system system /dev/stune/foreground/tasks /dev/stune/background/tasks /dev/stune/top-app/tasks /dev/stune/rt/tasks /dev/stune/system-background/tasks /dev/stune/camera-daemon/tasks
    chown system system /dev/stune/foreground/cgroup.procs /dev/stune/background/cgroup.procs /dev/stune/top-app/cgroup.procs /dev/stune/rt/cgroup.procs /dev/stune/system-background/cgroup.procs /dev/stune/camera-daemon/cgroup.procs
    chmod 0664 /dev/stune/tasks /dev/stune/cgroup.procs
    chmod 0664 /dev/stune/foreground/tasks /dev/stune/background/tasks /dev/stune/top-app/tasks /dev/stune/rt/tasks /dev/stune/system-background/tasks /dev/stune/camera-daemon/tasks
    chmod 0664 /dev/stune/foreground/cgroup.procs /dev/stune/background/cgroup.procs /dev/stune/top-app/cgroup.procs /dev/stune/rt/cgroup.procs /dev/stune/system-background/cgroup.procs /dev/stune/camera-daemon/cgroup.procs
    chmod 0664 /dev/stune/foreground/schedtune.boost /dev/stune/background/schedtune.boost /dev/stune/top-app/schedtune.boost /dev/stune/rt/schedtune.boost /dev/stune/system-background/schedtune.boost /dev/stune/camera-daemon/schedtune.boost
    chmod 0664 /dev/stune/foreground/schedtune.prefer_idle /dev/stune/background/schedtune.prefer_idle /dev/stune/top-app/schedtune.prefer_idle /dev/stune/rt/schedtune.prefer_idle /dev/stune/system-background/schedtune.prefer_idle /dev/stune/camera-daemon/schedtune.prefer_idle
    chmod 0664 /dev/stune/foreground/schedtune.colocate /dev/stune/background/schedtune.colocate /dev/stune/top-app/schedtune.colocate /dev/stune/rt/schedtune.colocate /dev/stune/system-background/schedtune.colocate
    chmod 0664 /dev/stune/foreground/schedtune.sched_boost_no_override /dev/stune/top-app/schedtune.sched_boost_no_override
    write /dev/stune/foreground/schedtune.sched_boost_no_override 1
    write /dev/stune/top-app/schedtune.sched_boost_no_override 1
    write /dev/stune/schedtune.colocate 0
    write /dev/stune/background/schedtune.colocate 0
    write /dev/stune/system-background/schedtune.colocate 0
    write /dev/stune/foreground/schedtune.colocate 0
    write /dev/stune/top-app/schedtune.colocate 1
    write /dev/stune/foreground/schedtune.prefer_idle 1
    write /dev/stune/top-app/schedtune.boost 10
    write /dev/stune/top-app/schedtune.prefer_idle 1

on post-fs
    setprop vendor.audio.hw.aac.encoder false
    setprop qcom.hw.aac.encoder false
    # Mask LineageOS vendor phone-UID APKs whose platform cert may collide with donor Telephony
    mount none /system/etc/apollo_empty /vendor/app/CneApp bind
    mount none /system/etc/apollo_empty /vendor/app/IWlanService bind

on post-fs-data
    setprop persist.vendor.sys.fp.vendor fpc

on property:ro.persistent_properties.ready=true
    setprop persist.vendor.sys.fp.vendor fpc

on boot
    setprop vendor.audio.hw.aac.encoder false
    setprop qcom.hw.aac.encoder false
    setprop persist.vendor.sys.fp.vendor fpc

on property:sys.boot_completed=1
    start neva_apollo_compat

service neva_apollo_compat /system/bin/sh /system/bin/neva_apollo_boot.sh
    user root
    group root
    seclabel u:r:shell:s0
    disabled
    oneshot
""",
        encoding="utf-8",
    )
    logger.info("  [+] Installed /system/etc/init/neva_apollo_compat.rc + /system/bin/neva_apollo_boot.sh")


def apply(context):
    fs_dir = Path(context["fs_dir"])
    target_fs_dir = Path(context["target_fs_dir"])
    base_dir = Path(context["base_dir"])
    bin_dir = Path(context["bin_dir"])
    config = context.get("config", {})
    logger = context["logger"]

    target_dev = config.get("target_device", {})
    fs_type = target_dev.get("system_fs_type", "ext4").lower()
    isa_level = target_dev.get("isa_level", "armv8.2")

    sar_root = resolve_sar_root(fs_dir)
    sys_inner = sar_root / "system"
    target_sys_inner = resolve_target_sys_inner(target_fs_dir)
    target_vendor = target_fs_dir / "vendor"

    logger.info("Applying Sony Xperia XZ2 Compact (apollo / sdm845) boot-minimal compatibility layer...")

    # 1. ARMv8.2-A ISA audit
    audit_core_elfs(sys_inner, target_sys_inner, isa_level, "sdm845", logger)

    # 2. 32-bit Vendor HAL Bridge
    preserve_32bit_runtime(sys_inner, target_sys_inner, "apollo", logger)

    # 3. Root mountpoints (/persist, /cache -> /data/cache) & symlinks (/bt_firmware, /firmware)
    for dir_name in ("persist", "bt_firmware", "firmware"):
        p = sar_root / dir_name
        if p.is_symlink():
            p.unlink()
        elif p.is_dir() and dir_name in ("bt_firmware", "firmware"):
            shutil.rmtree(p, ignore_errors=True)
    (sar_root / "persist").mkdir(parents=True, exist_ok=True)
    cache_p = sar_root / "cache"
    if not cache_p.exists() and not cache_p.is_symlink():
        os.symlink("/data/cache", cache_p)
    for link_name, target in (("bt_firmware", "/vendor/bt_firmware"), ("firmware", "/vendor/firmware_mnt")):
        lp = sar_root / link_name
        if not lp.exists() and not lp.is_symlink():
            os.symlink(target, lp)

    # 4. Linux 4.9 uprobestats APEX, netbpfload + BPF objects, bpfloader, & /system/etc/bpf
    if not _port_apollo_bpf_stack(sys_inner, target_sys_inner, bin_dir, logger):
        return False

    # 5. Deduplicate APEX-provided libs and mark graphics services updatable
    cleanup_apex_dup_libs_and_services(sys_inner, logger)

    # 6. Linux 4.9 runtime/kernel compat patches
    _patch_metadata_tmpfs(sys_inner, logger)
    _patch_libcutils_ashmem(sys_inner, logger)
    _patch_libutils_epoll_pwait2(sys_inner, logger)
    _patch_libhwui_memfd_seal(sys_inner, logger)
    _patch_libprocessgroup_setup(sys_inner, logger)
    _patch_libui_gralloc2(sys_inner, logger)
    _patch_gpuservice_ebpf(sys_inner, logger)

    # 7. SELinux context cleanup & secilc check
    if not resolve_and_validate_selinux_cil(
        sys_inner, target_vendor, bin_dir, logger, default_vers="202404", strip_nlmsg_policycaps=True
    ):
        return False

    # 8. Minimal post-boot compat helper (/dev/stune + CneApp/IWlanService mask)
    _install_apollo_boot_compat(sys_inner, logger)

    # 9. Linux 4.9 Bionic MADV_WIPEONFORK, EROFS -> EXT4 APEX conversion, & apollo first-stage init
    _patch_bionic_madv_wipeonfork(sys_inner, logger)
    if fs_type == "ext4":
        _convert_erofs_apexes_to_ext4(sys_inner, base_dir, bin_dir, logger)
    _install_apollo_first_stage_init(sar_root, sys_inner, target_sys_inner, logger)

    logger.success("XZ2 Compact (apollo) boot-minimal compatibility layer applied.")
    return True
