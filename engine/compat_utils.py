#!/usr/bin/env python3
"""
Shared Xperia / HyperOS 4 (Android 17) boot-minimal compatibility helpers:
- Core ELF ISA auditing (CORE_ELF_PATHS)
- 32-bit Bionic runtime preservation for vendor HALs
- APEX-provided duplicate library cleanup & graphics service updatable marking
- /dev/ion SELinux file_contexts restoration
- libdmabufheap BufferAllocator::DmabufSetName ret-0 no-op
- libcap_rust cap_within_bound <5.8 kernel compat
- Split SELinux CIL conflict resolution & secilc validation
"""

import os
import re
import shutil
import subprocess
from pathlib import Path

from engine.fs_utils import copy_tree_merge, patch_file_content
from engine.isa_check import audit_and_substitute
from engine.patch_utils import (
    drop_lines_containing,
    mark_service_updatable,
    patch_elf_symbol_ret0,
)

CORE_ELF_PATHS = [
    "bin/linker64",
    "bin/bootstrap/linker64",
    "lib64/libc.so",
    "lib64/libm.so",
    "lib64/libdl.so",
    "lib64/bootstrap/libc.so",
    "lib64/bootstrap/libm.so",
    "lib64/bootstrap/libdl.so",
    "bin/init",
    "bin/hw/servicemanager",
    "bin/surfaceflinger",
    "bin/app_process64",
    "bin/audioserver",
    "bin/mediaserver",
    "bin/cameraserver",
    "bin/vold",
    "bin/keystore2",
    "bin/netd",
    "lib64/libbinder.so",
    "lib64/libgui.so",
    "lib64/libui.so",
    "lib64/libhwui.so",
    "lib64/libEGL.so",
    "lib64/libGLESv2.so",
    "lib64/libvulkan.so",
    "lib64/libmedia.so",
    "lib64/libstagefright.so",
    "lib64/libart.so",
]


def _resolve_subpart_dir(sys_inner: Path, part: str) -> Path:
    cand = sys_inner / part
    if cand.is_dir() and not cand.is_symlink():
        return cand
    sar_cand = sys_inner.parent / part
    if sar_cand.is_dir() and not sar_cand.is_symlink():
        return sar_cand
    return cand


def audit_core_elfs(sys_inner: Path, target_sys_inner: Path, isa_level: str, soc_label: str, logger):
    """Audit core system ELFs against target ISA level."""
    if target_sys_inner.exists():
        logger.info(f"  [*] Auditing core ELFs for {isa_level} ({soc_label}) ISA compatibility...")
        sub, unres = audit_and_substitute(sys_inner, target_sys_inner, CORE_ELF_PATHS, logger, isa_level=isa_level)
        logger.info(f"  [*] ISA audit complete: {len(sub)} substituted, {len(unres)} unresolved")
    else:
        logger.warn(f"Target system dir not found at {target_sys_inner}; skipping ISA audit.")


def preserve_32bit_runtime(sys_inner: Path, target_sys_inner: Path, device_label: str, logger):
    """Preserve target 32-bit Bionic runtime when donor is 64-bit-only."""
    is_64bit_only_donor = not (sys_inner / "bin" / "app_process32").exists()
    has_target_32bit = (
        (target_sys_inner / "lib" / "bootstrap" / "libc.so").exists()
        or (target_sys_inner / "lib" / "libc.so").is_symlink()
    )
    if not (is_64bit_only_donor and has_target_32bit):
        return

    logger.info(f"  [*] Donor is 64-bit-only; preserving {device_label} 32-bit Bionic runtime for vendor HALs...")
    target_runtime_apex = target_sys_inner / "apex" / "com.android.runtime.apex"
    if target_runtime_apex.exists():
        shutil.copy2(target_runtime_apex, sys_inner / "apex" / "com.android.runtime.apex")
        logger.info(f"  [+] Ported {device_label} dual-arch (64+32-bit) com.android.runtime.apex")

    (sys_inner / "lib").mkdir(parents=True, exist_ok=True)
    (sys_inner / "lib" / "bootstrap").mkdir(parents=True, exist_ok=True)
    (sys_inner / "bin" / "bootstrap").mkdir(parents=True, exist_ok=True)
    for fn in ("linker", "linker_asan"):
        for sub_dir in (Path("bin"), Path("bin") / "bootstrap"):
            src_bin = target_sys_inner / sub_dir / fn
            dst_bin = sys_inner / sub_dir / fn
            if os.path.lexists(src_bin):
                if os.path.lexists(dst_bin):
                    dst_bin.unlink()
                shutil.copy2(src_bin, dst_bin, follow_symlinks=False)
                if not dst_bin.is_symlink():
                    dst_bin.chmod(0o755)
    copied_32 = copy_tree_merge(target_sys_inner / "lib", sys_inner / "lib", overwrite=False)
    target_se_lib = target_sys_inner / "system_ext" / "lib"
    if target_se_lib.exists():
        se_dir = _resolve_subpart_dir(sys_inner, "system_ext")
        copied_32 += copy_tree_merge(target_se_lib, se_dir / "lib", overwrite=False)
    logger.info(f"  [+] Preserved {copied_32} 32-bit runtime libraries from {device_label} base")


def cleanup_apex_dup_libs_and_services(sys_inner: Path, logger):
    """Deduplicate APEX-provided libs, mark graphics services updatable, and drop libdolphin."""
    for dup_lib in (
        "libstatssocket.so",
        "libstatspull.so",
        "libcom.android.tethering.connectivity_native.so",
    ):
        (sys_inner / "lib64" / dup_lib).unlink(missing_ok=True)

    mark_service_updatable(sys_inner / "etc" / "init" / "surfaceflinger.rc", {"surfaceflinger"}, logger)
    mark_service_updatable(sys_inner / "etc" / "init" / "bootanim.rc", {"bootanim", "rbootanim"}, logger)

    se_dir = _resolve_subpart_dir(sys_inner, "system_ext")
    for dp in (sys_inner / "lib64" / "libdolphin.so", se_dir / "lib64" / "libdolphin.so"):
        if dp.exists():
            dp.unlink()


def patch_ion_file_contexts(sys_inner: Path, logger):
    """Restore /dev/ion -> ion_device label dropped from Android 17 plat_file_contexts."""
    fc_path = sys_inner / "etc" / "selinux" / "plat_file_contexts"
    if not fc_path.is_file():
        return
    txt = fc_path.read_text(encoding="utf-8", errors="ignore")
    if re.search(r"^/dev/ion\s", txt, re.M):
        logger.info("  [*] plat_file_contexts already contains /dev/ion label")
        return
    sep = "" if (not txt or txt.endswith("\n")) else "\n"
    fc_path.write_text(f"{txt}{sep}/dev/ion\tu:object_r:ion_device:s0\n", encoding="utf-8")
    logger.info("  [+] Restored /dev/ion -> u:object_r:ion_device:s0 in plat_file_contexts")


def patch_libdmabufheap(sys_inner: Path, logger):
    """No-op BufferAllocator::DmabufSetName so it returns 0 without calling DMA_BUF_SET_NAME_B."""
    sym_name = "_ZN15BufferAllocator13DmabufSetNameEjRKNSt3__112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE"
    for rel_path in ("lib64/libdmabufheap.so", "lib/libdmabufheap.so"):
        so_path = sys_inner / rel_path
        if so_path.exists() and not so_path.is_symlink():
            patch_elf_symbol_ret0(so_path, sym_name, logger, "BufferAllocator::DmabufSetName")


def patch_libcap_rust_cap_within_bound(sys_inner: Path, logger):
    """Treat cap_get_bound() == -1 (EINVAL) as Ok(false) for <5.8 kernels lacking newer capabilities."""
    so_path = sys_inner / "lib64" / "libcap_rust.dylib.so"
    if not so_path.exists() or so_path.is_symlink():
        return
    old = bytes.fromhex("1f040031200100541f000071f3008052e0d79f1a608200aa")
    new = bytes.fromhex("1f0400311f2003d51f000071f3008052e0d79f1a608200aa")
    data = so_path.read_bytes()
    if new in data and old not in data:
        logger.info("  [*] libcap_rust.dylib.so cap_within_bound already patched")
        return
    hits = data.count(old)
    if hits == 1:
        so_path.write_bytes(data.replace(old, new, 1))
        logger.info("  [+] Patched libcap_rust.dylib.so cap_within_bound (treat EINVAL as Ok(false) for <5.8 kernels)")
    else:
        logger.warn(f"  [!] Expected 1 cap_within_bound pattern in libcap_rust.dylib.so, found {hits}")


def resolve_and_validate_selinux_cil(
    sys_inner: Path,
    target_vendor: Path,
    bin_dir: Path,
    logger,
    default_vers: str = "202404",
    strip_nlmsg_policycaps: bool = False,
) -> bool:
    """Clean conflicting SELinux contexts (Xperia + HyperOS/MysticGSI), resolve split CIL conflicts, and validate with secilc."""
    se_dir = _resolve_subpart_dir(sys_inner, "system_ext")
    prod_dir = _resolve_subpart_dir(sys_inner, "product")

    selinux_clean = [
        "ro.opengles.version",
        "sys.usb.configfs",
        "sys.usb.controller",
        "sys.usb.config",
        "ro.build.fingerprint",
        "opengles.version",
        "actionable_compatible_property.enabled",
        "ab_ota_partitions",
        "postinstall.fstab",
        "software.version",
        "miui.reverse.charge",
        "ro.cust.test",
        "persist.sar.mode",
        "vendor.vibrator",
        "vendor.camera",
        "ro.vendor.trusty.storage.fs_ready",
        "ro.vendor.trusty.storage.fs_ready_rw",
    ]
    for ctx_file in (
        sys_inner / "etc" / "selinux" / "plat_property_contexts",
        sys_inner / "etc" / "selinux" / "plat_file_contexts",
        se_dir / "etc" / "selinux" / "system_ext_property_contexts",
        prod_dir / "etc" / "selinux" / "product_property_contexts",
    ):
        drop_lines_containing(ctx_file, selinux_clean)

    plat_fc = sys_inner / "etc" / "selinux" / "plat_file_contexts"
    patch_file_content(plat_fc, r"u:object_r:logcat_exec:s0", "u:object_r:logd_exec:s0")
    patch_file_content(plat_fc, r"bpfloader_platform_exec", "bpfloader_exec")

    sysext_cil = se_dir / "etc" / "selinux" / "system_ext_sepolicy.cil"
    sysext_debug_cil = se_dir / "etc" / "selinux" / "system_ext_sepolicy_debug.cil"
    drop_lines_containing(sysext_cil, ["genfscon"])
    drop_lines_containing(sysext_debug_cil, ["genfscon"])

    plat_cil = sys_inner / "etc" / "selinux" / "plat_sepolicy.cil"
    plat_debug_cil = se_dir / "etc" / "selinux" / "plat_sepolicy_debug.cil"
    prod_cil = prod_dir / "etc" / "selinux" / "product_sepolicy.cil"

    if strip_nlmsg_policycaps:
        cil_unsupported = ["(nlmsg ", "(policycap netlink_xperm)", "(policycap functionfs_seclabel)"]
        for sc in (plat_cil, plat_debug_cil, sysext_cil, sysext_debug_cil, prod_cil):
            drop_lines_containing(sc, cil_unsupported)
        logger.info("  [+] Stripped Linux 6.13+ nlmsg xperms & unsupported policycaps from CIL files")

    secilc = bin_dir / "secilc"
    vendor_cil = target_vendor / "etc" / "selinux" / "vendor_sepolicy.cil"
    plat_pub_cil = target_vendor / "etc" / "selinux" / "plat_pub_versioned.cil"
    vers_file = target_vendor / "etc" / "selinux" / "plat_sepolicy_vers.txt"
    vers = vers_file.read_text(encoding="utf-8", errors="ignore").strip() if vers_file.exists() else default_vers

    sys_map = sys_inner / "etc" / "selinux" / "mapping" / f"{vers}.cil"
    se_map = se_dir / "etc" / "selinux" / "mapping" / f"{vers}.cil"
    prod_map = prod_dir / "etc" / "selinux" / "mapping" / f"{vers}.cil"

    if vendor_cil.exists():
        vendor_types = set()
        vendor_attrs = set()
        for vc in (vendor_cil, plat_pub_cil):
            if not vc.exists():
                continue
            for ln in vc.read_text(encoding="utf-8", errors="ignore").splitlines():
                mt = re.match(r"^\s*\(type\s+([^\s\)]+)\)", ln)
                if mt:
                    vendor_types.add(mt.group(1))
                ma = re.match(r"^\s*\(typeattribute\s+([^\s\)]+)\)", ln)
                if ma:
                    vendor_attrs.add(ma.group(1))

        sys_cils = [plat_cil, plat_debug_cil, sysext_cil, sysext_debug_cil, prod_cil]
        conflicts = set()
        for sc in sys_cils:
            if not sc.exists():
                continue
            for ln in sc.read_text(encoding="utf-8", errors="ignore").splitlines():
                mt = re.match(r"^\s*\(type\s+([^\s\)]+)\)", ln)
                if mt and mt.group(1) in vendor_attrs:
                    conflicts.add(mt.group(1))
                ma = re.match(r"^\s*\(typeattribute\s+([^\s\)]+)\)", ln)
                if ma and ma.group(1) in vendor_types:
                    conflicts.add(ma.group(1))

        if conflicts:
            logger.info(f"  [*] Resolving {len(conflicts)} split SELinux CIL conflict(s): {', '.join(sorted(conflicts))}")
            for target_cil in sys_cils + [sys_map, se_map, prod_map]:
                drop_lines_containing(target_cil, list(conflicts))

    if secilc.exists() and plat_cil.exists() and vendor_cil.exists():
        def _run_secilc(label, plat_f, se_f):
            inputs = [p for p in (plat_f, sys_map, se_f, se_map, prod_cil, prod_map, plat_pub_cil, vendor_cil) if p.exists()]
            res = subprocess.run(
                [str(secilc), "-m", "-M", "true", "-G", "-N", "-c", "30", "-o", "/dev/null", "-f", "/dev/null"] + [str(p) for p in inputs],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            if res.returncode != 0:
                err_lines = (res.stderr or res.stdout or "").splitlines()[:8]
                logger.error(f"  [-] SELinux CIL ({label}) compilation FAILED:\n      " + "\n      ".join(err_lines))
                return False
            logger.success(f"  [+] SELinux CIL ({label}) compiled cleanly!")
            return True

        if not _run_secilc("release", plat_cil, sysext_cil):
            return False
        if plat_debug_cil.exists() and sysext_debug_cil.exists():
            if not _run_secilc("debug", plat_debug_cil, sysext_debug_cil):
                return False

    return True
