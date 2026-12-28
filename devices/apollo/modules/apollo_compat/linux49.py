#!/usr/bin/env python3
"""Linux 4.9 compatibility patches for Sony Xperia XZ2 Compact (apollo / sdm845)."""

import os
import shutil
import struct
import tempfile
import zipfile
from pathlib import Path

from engine.extractors import unpack_image
from engine.fs_utils import copy_tree_merge
from engine.patch_utils import (
    dex_resolve,
    dt_needed_elf64,
    patch_elf_symbol_ret0,
    patch_jar_methods,
    resolve_subpart_dir,
)


def _port_apollo_bpf_stack(sys_inner: Path, target_sys_inner: Path, bin_dir: Path, logger) -> bool:
    """Port Linux 4.9 uprobestats APEX, netbpfload + BPF objects, bpfloader, & /system/etc/bpf."""
    apex_dir = sys_inner / "apex"
    target_uprobestats = target_sys_inner / "apex" / "com.android.uprobestats.capex"
    if target_uprobestats.exists():
        for old_ap in apex_dir.glob("com.*uprobestats*"):
            old_ap.unlink(missing_ok=True)
        with zipfile.ZipFile(target_uprobestats, "r") as z:
            if "original_apex" in z.namelist():
                dst_ap = apex_dir / "com.android.uprobestats.apex"
                dst_ap.write_bytes(z.read("original_apex"))
                dst_ap.chmod(0o644)
                logger.info("  [+] Ported apollo 4.9-compatible com.android.uprobestats.apex")
            else:
                shutil.copy2(target_uprobestats, apex_dir / "com.android.uprobestats.capex")
                logger.info("  [+] Ported apollo 4.9-compatible com.android.uprobestats.capex")
    else:
        logger.info("  [+] Keeping donor com.android.uprobestats.apex (uprobestatsbpfload/bpf will be stripped during EXT4 conversion)")

    target_tethering = target_sys_inner / "apex" / "com.android.tethering.capex"
    if target_tethering.exists():
        has_mainline_bpf = False
        with tempfile.TemporaryDirectory(prefix="apollo_teth_") as td:
            td_p = Path(td)
            with zipfile.ZipFile(target_tethering) as z:
                if "original_apex" in z.namelist():
                    orig = td_p / "orig.apex"
                    orig.write_bytes(z.read("original_apex"))
                    with zipfile.ZipFile(orig) as z2:
                        payload_bytes = z2.read("apex_payload.img")
                else:
                    payload_bytes = z.read("apex_payload.img")
            pay = td_p / "payload.img"
            pay.write_bytes(payload_bytes)
            unpacked = td_p / "unpacked"
            unpack_image(pay, unpacked, bin_dir)

            src_nbpf = unpacked / "bin" / "netbpfload"
            if src_nbpf.exists():
                dst_nbpf = sys_inner / "bin" / "netbpfload"
                shutil.copy2(src_nbpf, dst_nbpf)
                dst_nbpf.chmod(0o755)
                logger.info("  [+] Ported apollo 4.9-compatible /system/bin/netbpfload")

            src_bpf_mainline = unpacked / "etc" / "bpf" / "mainline"
            src_bpf_dir = unpacked / "etc" / "bpf"
            if src_bpf_mainline.exists():
                has_mainline_bpf = True
                dst_bpf_teth = sys_inner / "etc" / "bpf_tethering"
                shutil.rmtree(dst_bpf_teth, ignore_errors=True)
                copy_tree_merge(src_bpf_mainline, dst_bpf_teth, overwrite=True)
                for obj in dst_bpf_teth.glob("*.o"):
                    obj.chmod(0o644)
                logger.info("  [+] Ported apollo 4.9-compatible /system/etc/bpf_tethering/*.o (mainline)")
            elif src_bpf_dir.exists():
                dst_bpf_teth = sys_inner / "etc" / "bpf_tethering"
                shutil.rmtree(dst_bpf_teth, ignore_errors=True)
                copy_tree_merge(src_bpf_dir, dst_bpf_teth, overwrite=True)
                for obj in dst_bpf_teth.rglob("*.o"):
                    obj.chmod(0o644)
                logger.info("  [+] Ported apollo 4.9-compatible /system/etc/bpf_tethering/ (full etc/bpf)")

            src_netd_upd = unpacked / "lib64" / "libnetd_updatable.so"
            if src_netd_upd.exists():
                dst_netd_dir = sys_inner / "lib64" / "apollo_tethering"
                dst_netd_dir.mkdir(parents=True, exist_ok=True)
                dst_netd_upd = dst_netd_dir / "libnetd_updatable.so"
                upd_bytes = src_netd_upd.read_bytes()
                old_fmt = b"_ZN3fmt3v117vformatENS0_17basic_string_viewIcEENS0_17basic_format_argsINS0_7contextEEE\x00"
                new_fmt = b"_ZN3fmt3v127vformatENS0_17basic_string_viewIcEENS0_17basic_format_argsINS0_7contextEEE\x00"
                if old_fmt in upd_bytes:
                    upd_bytes = upd_bytes.replace(old_fmt, new_fmt)
                    dst_netd_upd.write_bytes(upd_bytes)
                    dst_netd_upd.chmod(0o644)
                    logger.info("  [+] Ported apollo 4.9-compatible libnetd_updatable.so (fmt::v11 -> v12)")
                elif new_fmt in upd_bytes:
                    dst_netd_upd.write_bytes(upd_bytes)
                    dst_netd_upd.chmod(0o644)
                    logger.info("  [+] Ported apollo 4.9-compatible libnetd_updatable.so")
                else:
                    dst_netd_upd.write_bytes(upd_bytes)
                    dst_netd_upd.chmod(0o644)
                    logger.warn("  [!] fmt::v11::vformat not found in apollo libnetd_updatable.so; copied unmodified (verify donor netd libfmt version)")

        nbpf_rc = sys_inner / "etc" / "init" / "netbpfload.rc"
        if nbpf_rc.exists():
            rc_txt = nbpf_rc.read_text(encoding="utf-8", errors="ignore")
            if "netbpfload_apollo" not in rc_txt:
                if "    exec_start bpfloader" not in rc_txt:
                    logger.error("  [-] Expected '    exec_start bpfloader' in netbpfload.rc")
                    return False
                bpf_mount_target = "/apex/com.android.tethering/etc/bpf/mainline" if has_mainline_bpf else "/apex/com.android.tethering/etc/bpf"
                rc_txt = rc_txt.replace(
                    "    exec_start bpfloader",
                    "    mount none /system/bin/netbpfload /apex/com.android.tethering/bin/netbpfload bind\n"
                    f"    mount none /system/etc/bpf_tethering {bpf_mount_target} bind\n"
                    "    mount none /system/lib64/apollo_tethering/libnetd_updatable.so /apex/com.android.tethering/lib64/libnetd_updatable.so bind\n"
                    "    exec_start netbpfload_apollo",
                    1,
                )
                if not rc_txt.endswith("\n"):
                    rc_txt += "\n"
                rc_txt += (
                    "\nservice netbpfload_apollo /system/bin/netbpfload\n"
                    "    disabled\n"
                    "    capabilities CHOWN SYS_ADMIN NET_ADMIN SYSLOG\n"
                    "    group root graphics network_stack net_admin net_bw_acct net_bw_stats net_raw system\n"
                    "    user root\n"
                    "    seclabel u:r:bpfloader:s0\n"
                    "    file /dev/kmsg w\n"
                    "    rlimit memlock 1073741824 1073741824\n"
                    "    oneshot\n"
                    "    updatable\n"
                    "    reboot_on_failure reboot,bpfloader-failed\n"
                )
                nbpf_rc.write_text(rc_txt, encoding="utf-8")
                logger.info(f"  [+] Patched /system/etc/init/netbpfload.rc for netbpfload_apollo ({bpf_mount_target})")

    target_bpfloader = target_sys_inner / "bin" / "bpfloader"
    if target_bpfloader.exists():
        shutil.copy2(target_bpfloader, sys_inner / "bin" / "bpfloader")
        (sys_inner / "bin" / "bpfloader").chmod(0o755)
        logger.info("  [+] Ported apollo 4.9-compatible /system/bin/bpfloader")

    target_bpf = target_sys_inner / "etc" / "bpf"
    if target_bpf.exists():
        dst_bpf = sys_inner / "etc" / "bpf"
        shutil.rmtree(dst_bpf, ignore_errors=True)
        copy_tree_merge(target_bpf, dst_bpf, overwrite=True)
        logger.info("  [+] Ported apollo 4.9-compatible /system/etc/bpf")

    return True


def _patch_service_connectivity_jar(jar_path: Path, logger):
    """Gate Android 16/17-only BpfNetMaps entries in service-connectivity.jar for Linux 4.9 netd.o."""
    if not jar_path.exists():
        return
    cls_bpf = "Landroid/net/connectivity/com/android/server/BpfNetMaps;"
    cls_dep = "Landroid/net/connectivity/com/android/server/BpfNetMaps$Dependencies;"
    cls_lne = "Landroid/net/connectivity/com/android/server/connectivity/LocalNetEventListener;"
    cls_lne_dep = "Landroid/net/connectivity/com/android/server/connectivity/LocalNetEventListener$Dependencies;"
    ret_false = bytes.fromhex("12000f00")
    ret_void = bytes.fromhex("0e00")

    init_bpf_patch = None
    with zipfile.ZipFile(jar_path, "r") as zf:
        if "classes.dex" in zf.namelist():
            dex = zf.read("classes.dex")
            _, m_map, _ = dex_resolve(
                dex,
                methods=(("Landroid/net/connectivity/com/android/modules/utils/build/SdkLevel;", "isAtLeastB"),),
            )
            mid = m_map.get(("Landroid/net/connectivity/com/android/modules/utils/build/SdkLevel;", "isAtLeastB"))
            if mid is not None:
                init_bpf_patch = (
                    "replace",
                    struct.pack("<HHH", 0x0071, mid, 0x0000) + bytes.fromhex("0a0038009f00"),
                    bytes.fromhex("0e0000000000000000000000"),
                )
            else:
                logger.warn("  [!] SdkLevel.isAtLeastB not found in service-connectivity.jar; skipping initBpfMaps patch")

    patches = {
        (cls_bpf, "isL4sSupported"): ret_false,
        (cls_bpf, "isAccessLocalNetworkPermissionEnabled"): ret_false,
        (cls_bpf, "isLocalNetMetricsEnabled"): ret_false,
        (cls_bpf, "isLoopbackAccessMetricsEnabled"): ret_false,
        (cls_bpf, "isPermissionPropagationEnabled"): ret_false,
        (cls_bpf, "isUidMigrationEnabled"): ret_false,
        (cls_bpf, "getChunkPermForUid"): ret_false,
        (cls_dep, "isAccessLocalNetworkPermissionEnabled"): ret_false,
        (cls_lne_dep, "getFileDescriptor"): bytes.fromhex("12001100"),
        (cls_lne, "start"): ret_void,
        (cls_lne, "consumeEvents"): ret_false,
    }
    if init_bpf_patch is not None:
        patches[(cls_bpf, "initBpfMaps")] = init_bpf_patch
    for m_name in (
        "addUidToLocalNetBlockMap",
        "removeUidFromLocalNetBlockMap",
        "addLocalNetAccess",
        "removeLocalNetAccess",
        "addLocalNetUidAccess",
        "removeLocalNetUidAccess",
        "addLocalNetUidHostAccess",
        "removeLocalNetHostAllowlistForInterface",
        "updateLocalNetAccessMap",
        "updateLocalNetUidHostAllowlistMap",
        "incrementLnpGenerationId",
        "setL4sEnabled",
        "setChunkPermListForUids",
        "dumpL4sEnabledConfig",
        "dumpLocalNetNoteOpsConfig",
        "dumpLoopbackAccessMetricsConfig",
        "dumpLoopbackChecksConfig",
        "dumpPermissionPropagationConfig",
        "dumpUidMigrationConfig",
    ):
        patches[(cls_bpf, m_name)] = ret_void
    patch_jar_methods(jar_path, patches, logger)


def _patch_libcutils_ashmem(sys_inner: Path, logger):
    """Force /dev/ashmem instead of memfd (F_SEAL_FUTURE_WRITE unsupported on Linux 4.9)."""
    for rel_path in ("lib64/libcutils.so", "lib/libcutils.so"):
        so_path = sys_inner / rel_path
        if so_path.exists() and not so_path.is_symlink():
            patch_elf_symbol_ret0(so_path, "_Z9use_memfdv", logger, f"{rel_path} (use_memfd)")
            patch_elf_symbol_ret0(so_path, "_ZL11__use_memfdv", logger, f"{rel_path} (__use_memfd)")


def _patch_libhwui_memfd_seal(sys_inner: Path, logger):
    """Strip F_SEAL_FUTURE_WRITE (0x10 -> 0x06) in Bitmap_writeToParcel for Linux 4.9."""
    specs = {
        "lib64/libhwui.so": (
            bytes.fromhex("7f030072c8028052c9008052218180522211881a"),
            bytes.fromhex("7f030072c8008052c9008052218180522211881a"),
        ),
        "lib/libhwui.so": (
            bytes.fromhex("099916224498002940f2094118bf0622"),
            bytes.fromhex("099906224498002940f2094118bf0622"),
        ),
    }
    for rel_path, (old_b, new_b) in specs.items():
        so_path = sys_inner / rel_path
        if not so_path.exists() or so_path.is_symlink():
            continue
        data = so_path.read_bytes()
        hits = data.count(old_b)
        if hits == 1:
            so_path.write_bytes(data.replace(old_b, new_b, 1))
            logger.info(f"  [+] Stripped F_SEAL_FUTURE_WRITE in {rel_path} (Bitmap_writeToParcel)")
        elif new_b in data:
            logger.info(f"  [*] {rel_path} already has F_SEAL_FUTURE_WRITE stripped")
        else:
            logger.warn(f"  [!] Expected 1 F_SEAL_FUTURE_WRITE site in {rel_path}, found {hits}")


def _patch_libprocessgroup_setup(sys_inner: Path, logger):
    """Strip Linux 6.x cpuset_v2_mode mount option from libprocessgroup_setup.so for Linux 4.9 cgroup v1."""
    old = b",noprefix,cpuset_v2_mode\x00"
    new = b",noprefix" + b"\x00" * 16
    assert len(old) == len(new)
    for rel_path in ("lib64/libprocessgroup_setup.so", "lib/libprocessgroup_setup.so"):
        so_path = sys_inner / rel_path
        if not so_path.exists() or so_path.is_symlink():
            continue
        data = so_path.read_bytes()
        if old in data:
            so_path.write_bytes(data.replace(old, new))
            logger.info(f"  [+] Stripped cpuset_v2_mode from {rel_path}")


def _patch_libui_gralloc2(sys_inner: Path, logger):
    """Bypass API > 35 Gralloc4+ gate in libui.so so Gralloc 2.1 mapper works on apollo."""
    specs = {
        "lib64/libui.so": [
            (bytes.fromhex("bbc100941f8c0071ac030054"), bytes.fromhex("bbc100941f8c00711f2003d5")),
            (bytes.fromhex("34be00941f8c0071ac050054"), bytes.fromhex("34be00941f8c00711f2003d5")),
            (bytes.fromhex("fd2500941f8c00716c000054"), bytes.fromhex("fd2500941f8c00711f2003d5")),
        ],
        "lib/libui.so": [
            (bytes.fromhex("24f076e823281bdc"), bytes.fromhex("24f076e8232800bf")),
            (bytes.fromhex("07f0a6ef232803dc"), bytes.fromhex("07f0a6ef232800bf")),
        ],
    }
    for rel_path, pairs in specs.items():
        so_path = sys_inner / rel_path
        if not so_path.exists() or so_path.is_symlink():
            continue
        data = so_path.read_bytes()
        patched = 0
        for old_b, new_b in pairs:
            assert len(old_b) == len(new_b)
            if new_b in data and old_b not in data:
                continue
            hits = data.count(old_b)
            if hits == 1:
                data = data.replace(old_b, new_b, 1)
                patched += 1
            else:
                logger.warn(f"  [!] Expected 1 gralloc4+ gate {old_b.hex()} in {rel_path}, found {hits}")
        if patched:
            so_path.write_bytes(data)
            logger.info(f"  [+] Bypassed API>35 gralloc4+ gate ({patched} site(s)) in {rel_path}")


def _patch_gpuservice_ebpf(sys_inner: Path, logger):
    """No-op GpuWorkeBPF::initialize() and GpuWork::initialize() for Linux 4.9."""
    sym_name = "_ZN7android11GpuWorkeBPF10initializeEv"
    se_dir = resolve_subpart_dir(sys_inner, "system_ext")
    for rel_path in ("lib64/libgpuserviceextimpl.so", "lib/libgpuserviceextimpl.so"):
        patch_elf_symbol_ret0(se_dir / rel_path, sym_name, logger, "android::GpuWorkeBPF::initialize")

    gpuwork_sym = "_ZN7android7gpuwork7GpuWork10initializeEv"
    for rel_path in ("lib64/libgpuwork.so", "lib/libgpuwork.so"):
        patch_elf_symbol_ret0(sys_inner / rel_path, gpuwork_sym, logger, "android::gpuwork::GpuWork::initialize")


def _patch_metadata_tmpfs(sys_inner: Path, logger):
    """Mount tmpfs on /metadata in early-init so aconfigd, apexd, and vold have writable /metadata."""
    init_rc = sys_inner / "etc" / "init" / "hw" / "init.rc"
    if not init_rc.exists():
        return
    txt = init_rc.read_text(encoding="utf-8", errors="ignore")
    if "mount tmpfs tmpfs /metadata" in txt:
        return
    anchor = "    restorecon /metadata\n"
    if anchor not in txt:
        logger.warn("  [!] Expected '    restorecon /metadata' in /system/etc/init/hw/init.rc")
        return
    txt = txt.replace(
        anchor,
        "    # apollo has no /metadata partition; mount tmpfs for aconfigd/apexd/vold\n"
        "    mount tmpfs tmpfs /metadata nosuid nodev mode=0755,uid=0,gid=0\n"
        + anchor,
        1,
    )
    init_rc.write_text(txt, encoding="utf-8")
    logger.info("  [+] Patched /system/etc/init/hw/init.rc to mount tmpfs on /metadata in early-init")


def _patch_bionic_file(path: Path, is_64: bool) -> bool:
    """Replace MADV_WIPEONFORK (0x12) with MADV_NORMAL (0x0) in Bionic _rs_init for Linux 4.9 compat."""
    if not path.exists() or path.is_symlink() or not path.is_file():
        return False
    if is_64:
        old = bytes.fromhex("018a805242028052f30300aa")
        new = bytes.fromhex("018a805202008052f30300aa")
    else:
        old = bytes.fromhex("20464ff489611222")
        new = bytes.fromhex("20464ff489610022")
    data = path.read_bytes()
    if data.count(old) == 0:
        return False
    path.write_bytes(data.replace(old, new, 1))
    return True


def _patch_bionic_madv_wipeonfork(sys_inner: Path, logger):
    """Patch bootstrap Bionic libc.so and linker/linker64 so Linux 4.9 doesn't abort on MADV_WIPEONFORK."""
    targets = (
        ("lib64/bootstrap/libc.so", True),
        ("bin/bootstrap/linker64", True),
        ("lib/bootstrap/libc.so", False),
        ("bin/bootstrap/linker", False),
    )
    patched = sum(1 for rel, is_64 in targets if _patch_bionic_file(sys_inner / rel, is_64))
    logger.info(f"  [+] Patched MADV_WIPEONFORK -> MADV_NORMAL in {patched} bootstrap Bionic binary/binaries")


def _install_apollo_first_stage_init(sar_root: Path, sys_inner: Path, target_sys_inner: Path, logger):
    """Port stock apollo first-stage init + isolated linker64/libs in /system/xinit for legacy SAR handoff."""
    src_init = target_sys_inner / "bin" / "init"
    src_linker = target_sys_inner / "bin" / "bootstrap" / "linker64"
    if not src_init.exists() or not src_linker.exists():
        logger.warn("  [!] Missing apollo stock init or bootstrap linker64; skipping /system/xinit.")
        return

    xinit_dir = sys_inner / "xinit"
    shutil.rmtree(xinit_dir, ignore_errors=True)
    xinit_dir.mkdir(parents=True, exist_ok=True)
    xinit_dir.chmod(0o755)

    linker_bytes = src_linker.read_bytes()
    old_lib = b"/system/lib64\x00"
    new_lib = b"/system/xinit\x00"
    old_lcfg = b"/linkerconfig/ld.config.txt\x00"
    new_lcfg = b"/system/xinit/ld.config.txt\x00"
    assert len(old_lib) == len(new_lib)
    assert len(old_lcfg) == len(new_lcfg)
    if old_lib not in linker_bytes:
        raise RuntimeError("Expected /system/lib64\\0 in apollo bootstrap linker64")
    if old_lcfg not in linker_bytes:
        raise RuntimeError("Expected /linkerconfig/ld.config.txt\\0 in apollo bootstrap linker64")
    dst_linker = xinit_dir / "linker64"
    dst_linker.write_bytes(linker_bytes.replace(old_lib, new_lib).replace(old_lcfg, new_lcfg))
    dst_linker.chmod(0o755)

    init_bytes = src_init.read_bytes()
    old_interp = b"/system/bin/bootstrap/linker64\x00"
    new_interp = b"/system/xinit/linker64" + b"\x00" * 9
    assert len(old_interp) == len(new_interp)
    if init_bytes.count(old_interp) != 1:
        raise RuntimeError(f"Expected 1 PT_INTERP in apollo init, found {init_bytes.count(old_interp)}")
    dst_init = xinit_dir / "init"
    dst_init.write_bytes(init_bytes.replace(old_interp, new_interp, 1))
    dst_init.chmod(0o755)

    bionic_libs = ("libc.so", "libm.so", "libdl.so", "libdl_android.so")
    copied = 0
    for lib in bionic_libs:
        src_so = target_sys_inner / "lib64" / "bootstrap" / lib
        if src_so.exists():
            dst_so = xinit_dir / lib
            shutil.copy2(src_so, dst_so)
            dst_so.chmod(0o644)
            copied += 1

    bionic_set = set(bionic_libs)
    queue = [d for d in dt_needed_elf64(src_init) if d not in bionic_set]
    bpf_bin = sys_inner / "bin" / "bpfloader"
    if bpf_bin.exists() and not bpf_bin.is_symlink():
        queue.extend(d for d in dt_needed_elf64(bpf_bin) if d not in bionic_set and d not in queue)
    seen = set(queue)
    tgt_lib64 = target_sys_inner / "lib64"
    while queue:
        name = queue.pop(0)
        src_so = tgt_lib64 / name
        if not src_so.exists() or src_so.is_symlink():
            continue
        dst_so = xinit_dir / name
        if not dst_so.exists():
            shutil.copy2(src_so, dst_so)
            dst_so.chmod(0o644)
            copied += 1
        for dep in dt_needed_elf64(src_so):
            if dep not in seen and dep not in bionic_set:
                seen.add(dep)
                queue.append(dep)

    if bpf_bin.exists() and not bpf_bin.is_symlink():
        ld64_link = xinit_dir / "ld64"
        if ld64_link.is_symlink() or ld64_link.exists():
            ld64_link.unlink(missing_ok=True)
        os.symlink("linker64", ld64_link)
        bpf_bytes = bpf_bin.read_bytes()
        old_bpf_interp = b"/system/bin/linker64\x00"
        new_bpf_interp = b"/system/xinit/ld64\x00\x00\x00"
        assert len(old_bpf_interp) == len(new_bpf_interp)
        if bpf_bytes.count(old_bpf_interp) == 1:
            bpf_bin.write_bytes(bpf_bytes.replace(old_bpf_interp, new_bpf_interp, 1))
            bpf_bin.chmod(0o755)
            logger.info("  [+] Isolated /system/bin/bpfloader PT_INTERP -> /system/xinit/ld64")

    root_init = sar_root / "init"
    if root_init.is_symlink() or root_init.exists():
        root_init.unlink(missing_ok=True)
    os.symlink("/system/xinit/init", root_init)

    plat_fc = sys_inner / "etc" / "selinux" / "plat_file_contexts"
    if plat_fc.exists():
        fc_txt = plat_fc.read_text(encoding="utf-8", errors="ignore")
        if "/system/xinit" not in fc_txt:
            with open(plat_fc, "a", encoding="utf-8") as f:
                f.write(
                    "\n# apollo first-stage init\n"
                    "/system/xinit(/.*)?         u:object_r:system_file:s0\n"
                    "/system/xinit/init          u:object_r:init_exec:s0\n"
                    "/system/xinit/linker64      u:object_r:system_linker_exec:s0\n"
                    "/system/xinit/ld64          u:object_r:system_linker_exec:s0\n"
                )

    logger.info(f"  [+] Ported apollo first-stage init -> /system/xinit/init ({copied} libs, /init -> /system/xinit/init)")


def _find_dynsym_elf(data: bytes, sym_name: str):
    """Return (ei_class, st_val, file_offset, st_size) for a symbol in .dynsym, or None."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return None
    ei_class = data[4]
    if ei_class == 2:
        e_phoff, e_shoff = struct.unpack_from("<QQ", data, 32)
        e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from("<HHHH", data, 54)
        phdrs = [struct.unpack_from("<IIQQQQQQ", data, e_phoff + i * e_phentsize) for i in range(e_phnum)]
        shdrs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
        for sh in shdrs:
            if sh[1] != 11:  # SHT_DYNSYM
                continue
            strtab = shdrs[sh[6]]
            strs = data[strtab[4] : strtab[4] + strtab[5]]
            for off in range(sh[4], sh[4] + sh[5], sh[9]):
                st_name, _, _, _, st_val, st_size = struct.unpack_from("<IBBHQQ", data, off)
                if st_val == 0:
                    continue
                end = strs.find(b"\x00", st_name)
                if end == -1:
                    continue
                if strs[st_name:end].decode("utf-8", "ignore") == sym_name:
                    for p_type, _, p_off, p_vaddr, _, p_filesz, _, _ in phdrs:
                        if p_type == 1 and p_vaddr <= st_val < p_vaddr + p_filesz:
                            return (2, st_val, p_off + (st_val - p_vaddr), st_size)
    elif ei_class == 1:
        e_phoff, e_shoff = struct.unpack_from("<II", data, 28)
        e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from("<HHHH", data, 42)
        phdrs = [struct.unpack_from("<IIIIIIII", data, e_phoff + i * e_phentsize) for i in range(e_phnum)]
        shdrs = [struct.unpack_from("<IIIIIIIIII", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
        for sh in shdrs:
            if sh[1] != 11:  # SHT_DYNSYM
                continue
            strtab = shdrs[sh[6]]
            strs = data[strtab[4] : strtab[4] + strtab[5]]
            for off in range(sh[4], sh[4] + sh[5], sh[9]):
                st_name, st_val, st_size, _, _, _ = struct.unpack_from("<IIIBBH", data, off)
                if st_val == 0:
                    continue
                end = strs.find(b"\x00", st_name)
                if end == -1:
                    continue
                if strs[st_name:end].decode("utf-8", "ignore") == sym_name:
                    addr = st_val & ~1
                    for p_type, p_off, p_vaddr, _, p_filesz, _, _, _ in phdrs:
                        if p_type == 1 and p_vaddr <= addr < p_vaddr + p_filesz:
                            return (1, st_val, p_off + (addr - p_vaddr), st_size)
    return None


def _patch_libutils_epoll_pwait2(sys_inner: Path, logger):
    """Redirect Looper::pollInnerNs(timespec) to Looper::pollInner(int) in libutils.so for Linux 4.9.

    Android 17's libutils.so calls epoll_pwait2 (Linux 5.11+) inside Looper::pollInnerNs,
    which fails with ENOSYS on Linux 4.9 and causes RenderThread / GrallocUploadThread to
    abort with 'RenderThread Looper POLL_ERROR!'.
    """
    src_sym = "_ZN7android6Looper11pollInnerNsE8timespec"
    dst_sym = "_ZN7android6Looper9pollInnerEi"

    stub64 = bytes.fromhex(
        "5f2403d5"  # bti c
        "3f0000f1"  # cmp x1, #0
        "0b020054"  # b.lt +0x40 (mov w1, #-1)
        "489d98d2"  # mov x8, #0xc4ea
        "0804a0f2"  # movk x8, #0x20, lsl #16 (2147482)
        "3f0008eb"  # cmp x1, x8
        "cc010054"  # b.gt +0x38 (mov w1, #0x7fffffff)
        "087d8052"  # mov w8, #1000
        "287c089b"  # mul x8, x1, x8
        "5f0000f1"  # cmp x2, #0
        "e2b3829a"  # csel x2, xzr, x2, lt
        "e94788d2"  # mov x9, #0x423f
        "e901a0f2"  # movk x9, #0xf, lsl #16 (999999)
        "4200098b"  # add x2, x2, x9
        "29050091"  # add x9, x9, #1 (1000000)
        "4208c99a"  # udiv x2, x2, x9
        "0101028b"  # add x1, x8, x2
        "04000014"  # b +0x10 (tail branch)
        "01008012"  # mov w1, #-1
        "02000014"  # b +0x8 (tail branch)
        "0100b012"  # mov w1, #0x7fffffff
    )
    assert len(stub64) == 84

    stub32 = bytes.fromhex(
        "0029"      # cmp r1, #0
        "1bdb"      # blt +0x36 (mov.w r1, #-1)
        "4cf2ea43"  # movw r3, #0xc4ea
        "c0f22003"  # movt r3, #0x20 (2147482)
        "9942"      # cmp r1, r3
        "19dc"      # bgt +0x32 (mvn r1, #0x80000000)
        "40f2e833"  # movw r3, #1000
        "01fb03f1"  # mul r1, r1, r3
        "002a"      # cmp r2, #0
        "b8bf"      # it lt
        "0022"      # movlt r2, #0
        "44f23f23"  # movw r3, #0x423f
        "c0f20f03"  # movt r3, #0xf (999999)
        "d218"      # adds r2, r2, r3
        "4df68363"  # movw r3, #0xde83
        "c4f21b33"  # movt r3, #0x431b (0x431bde83)
        "a2fb0332"  # umull r3, r2, r2, r3
        "920c"      # lsrs r2, r2, #18
        "8918"      # adds r1, r1, r2
        "00f006b8"  # b.w +0xc (tail branch)
        "4ff0ff31"  # mov.w r1, #-1
        "00f002b8"  # b.w +0x4 (tail branch)
        "6ff00041"  # mvn r1, #0x80000000 (0x7fffffff)
    )
    assert len(stub32) == 72

    prod_dir = resolve_subpart_dir(sys_inner, "product")
    candidates = [
        (sys_inner / "lib64" / "libutils.so", "lib64/libutils.so"),
        (sys_inner / "lib" / "libutils.so", "lib/libutils.so"),
        (prod_dir / "lib64" / "libutils.so", "product/lib64/libutils.so"),
        (prod_dir / "lib" / "libutils.so", "product/lib/libutils.so"),
    ]
    for so_path, label in candidates:
        if not so_path.exists() or so_path.is_symlink():
            continue
        data = bytearray(so_path.read_bytes())
        if b"epoll_pwait2" not in data:
            continue
        src = _find_dynsym_elf(data, src_sym)
        dst = _find_dynsym_elf(data, dst_sym)
        if not src or not dst:
            logger.warn(f"  [!] Missing Looper symbols in {label}; skipping epoll_pwait2 patch")
            continue
        ei_class, src_va, src_foff, src_sz = src
        _, dst_va, _, _ = dst
        if ei_class == 2:
            if src_sz < len(stub64) + 4:
                raise RuntimeError(f"{label}: pollInnerNs too small ({src_sz} bytes)")
            branch_pc = src_va + len(stub64)
            delta = dst_va - branch_pc
            if delta % 4 != 0 or not (-0x8000000 <= delta < 0x8000000):
                raise RuntimeError(f"{label}: pollInner branch out of range ({delta})")
            tail = struct.pack("<I", 0x14000000 | ((delta >> 2) & 0x03FFFFFF))
            patch = stub64 + tail
        else:
            if not (src_va & 1):
                raise RuntimeError(f"{label}: expected Thumb-2 pollInnerNs (got {hex(src_va)})")
            if src_sz < len(stub32) + 4:
                raise RuntimeError(f"{label}: pollInnerNs too small ({src_sz} bytes)")
            src_addr = src_va & ~1
            dst_addr = dst_va & ~1
            branch_pc = src_addr + len(stub32)
            delta = dst_addr - (branch_pc + 4)
            if delta % 2 != 0 or not (-0x1000000 <= delta < 0x1000000):
                raise RuntimeError(f"{label}: Thumb-2 pollInner branch out of range ({delta})")
            S = (delta >> 24) & 1
            I1 = (delta >> 23) & 1
            I2 = (delta >> 22) & 1
            J1 = (~(I1 ^ S)) & 1
            J2 = (~(I2 ^ S)) & 1
            hw1 = 0xF000 | (S << 10) | ((delta >> 12) & 0x3FF)
            hw2 = 0x9000 | (J1 << 13) | (J2 << 11) | ((delta >> 1) & 0x7FF)
            tail = struct.pack("<HH", hw1, hw2)
            patch = stub32 + tail

        if data[src_foff : src_foff + len(patch)] == patch:
            logger.info(f"  [*] {label} already redirects Looper::pollInnerNs -> pollInner")
            continue
        data[src_foff : src_foff + len(patch)] = patch
        so_path.write_bytes(data)
        logger.info(f"  [+] Patched {label}: Looper::pollInnerNs -> pollInner (Linux 4.9 epoll_pwait2 bypass)")
