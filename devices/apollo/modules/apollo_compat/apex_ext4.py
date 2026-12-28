#!/usr/bin/env python3
"""EROFS -> EXT4 APEX payload converter for Sony Xperia XZ2 Compact (apollo / Linux 4.9)."""

import os
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from devices.apollo.modules.apollo_compat.linux49 import (
    _patch_bionic_file,
    _patch_service_connectivity_jar,
)
from engine.ext4.filesystem import ROOT_INODE, Ext4Filesystem
from engine.extractors import unpack_image
from engine.patch_utils import find_build_tool, resolve_subpart_dir


def _read_ext4_metadata(img_path: Path):
    """Read uid/gid/mode and SELinux labels from an EXT4 image via Ext4Filesystem."""
    fs_meta = {}
    fc_meta = {}
    with Ext4Filesystem(str(img_path)) as fs:
        root = fs.read_inode(ROOT_INODE)
        fs_meta[""] = (root.uid, root.gid, root.mode & 0o7777)
        root_lbl = fs.selinux_label(root)
        if root_lbl:
            fc_meta[""] = root_lbl.decode("utf-8", "ignore")

        visited = {ROOT_INODE}
        pending = [(root, "")]
        while pending:
            directory, rel = pending.pop()
            for name_b, number in fs.iter_dir(directory):
                name = os.fsdecode(name_b)
                if not rel and name == "lost+found":
                    continue
                child_rel = f"{rel}/{name}" if rel else name
                inode = fs.read_inode(number)
                fs_meta[child_rel] = (inode.uid, inode.gid, inode.mode & 0o7777)
                lbl = fs.selinux_label(inode)
                if lbl:
                    fc_meta[child_rel] = lbl.decode("utf-8", "ignore")
                if inode.is_dir and number not in visited:
                    visited.add(number)
                    pending.append((inode, child_rel))
    return fs_meta, fc_meta


def _convert_single_erofs_apex(
    apex_path: Path,
    pubkey_bytes: bytes,
    avb_key: Path,
    pk8: Path,
    cert: Path,
    bin_dir: Path,
    mke2fs_bin: Path,
    e2fsdroid_bin: Path,
    avbtool_bin: Path,
    zipalign_bin: Path,
    apksigner_bin: Path,
    logger=None,
) -> str:
    """Convert one EROFS APEX/CAPEX to EXT4 (re-signing AVB + APK) if EROFS or runtime/uprobestats/tethering."""
    stem = apex_path.stem
    is_capex = apex_path.suffix == ".capex"
    is_runtime = stem == "com.android.runtime"
    is_uprobestats = stem == "com.android.uprobestats"
    is_tethering = stem == "com.android.tethering"

    with tempfile.TemporaryDirectory(prefix=f"apex_{stem}_") as td:
        td_p = Path(td)
        if is_capex:
            with zipfile.ZipFile(apex_path, "r") as zc:
                if "original_apex" not in zc.namelist():
                    return "skip"
                src_apex = td_p / "original.apex"
                src_apex.write_bytes(zc.read("original_apex"))
        else:
            src_apex = apex_path

        with zipfile.ZipFile(src_apex, "r") as zin:
            if "apex_payload.img" not in zin.namelist():
                return "skip"
            pay_hdr = zin.open("apex_payload.img").read(2048)

        is_erofs = len(pay_hdr) >= 1028 and struct.unpack_from("<I", pay_hdr, 1024)[0] == 0xE0F5E1E2
        if not is_erofs and not is_runtime and not is_uprobestats and not is_tethering:
            return "skip"

        raw_pay = td_p / "apex_payload.img"
        with zipfile.ZipFile(src_apex, "r") as zin:
            raw_pay.write_bytes(zin.read("apex_payload.img"))

        unp = td_p / "unp"
        unpack_image(raw_pay, unp, bin_dir)
        payload_root = unp / "apex_payload" if (unp / "apex_payload").is_dir() else unp

        if is_runtime:
            for rel, is_64 in (
                ("lib64/bionic/libc.so", True),
                ("bin/linker64", True),
                ("lib/bionic/libc.so", False),
                ("bin/linker", False),
            ):
                _patch_bionic_file(payload_root / rel, is_64)

        if is_uprobestats:
            (payload_root / "bin" / "uprobestatsbpfload").unlink(missing_ok=True)
            shutil.rmtree(payload_root / "etc" / "bpf", ignore_errors=True)
        if is_tethering:
            _patch_service_connectivity_jar(payload_root / "javalib" / "service-connectivity.jar", logger)

        shutil.rmtree(payload_root / "lost+found", ignore_errors=True)

        orig_fs = unp / "config" / "apex_payload_fs_config"
        orig_fc = unp / "config" / "apex_payload_file_contexts"
        ext4_fs_meta, ext4_fc_meta = ({}, {})
        if (not orig_fs.exists() or not orig_fc.exists()) and not is_erofs:
            ext4_fs_meta, ext4_fc_meta = _read_ext4_metadata(raw_pay)

        norm_fs = td_p / "fs_config"
        fs_lines = []
        seen_fs = set()
        root_line = "/ 1000 1000 0755\n"
        if orig_fs.exists():
            for ln in orig_fs.read_text(encoding="utf-8", errors="ignore").splitlines():
                parts = ln.strip().split()
                if len(parts) < 4:
                    continue
                p_raw = parts[0].strip("/")
                if p_raw == "apex_payload" or p_raw == "":
                    root_line = f"/ {' '.join(parts[1:])}\n"
                    continue
                p_rel = p_raw[len("apex_payload/"):] if p_raw.startswith("apex_payload/") else p_raw
                if is_uprobestats and (p_rel == "bin/uprobestatsbpfload" or p_rel == "etc/bpf" or p_rel.startswith("etc/bpf/")):
                    continue
                if is_tethering and p_rel == "bin/for-system":
                    parts[1], parts[2], parts[3] = "1029", "1000", "0750"
                elif is_tethering and p_rel == "bin/for-system/clatd":
                    parts[1], parts[2], parts[3] = "1029", "1029", "6755"
                if p_rel and p_rel not in seen_fs:
                    seen_fs.add(p_rel)
                    fs_lines.append(f"{p_rel} {' '.join(parts[1:])}\n")
        else:
            # EXT4 payloads unpacked via pure-Python extract_ext4 lack config/*_fs_config;
            # preserve exact uid/gid/mode from the source EXT4 image, with safe defaults as fallback.
            if "" in ext4_fs_meta:
                r_uid, r_gid, r_mode = ext4_fs_meta[""]
                root_line = f"/ {r_uid} {r_gid} {r_mode:04o}\n"
            for root, dirs, files in os.walk(payload_root, followlinks=False):
                rel_root = Path(root).relative_to(payload_root)
                rel_root_str = "" if str(rel_root) == "." else str(rel_root)
                for d in sorted(dirs):
                    p_rel = f"{rel_root_str}/{d}".lstrip("/")
                    if is_uprobestats and (p_rel == "etc/bpf" or p_rel.startswith("etc/bpf/")):
                        continue
                    if p_rel not in seen_fs:
                        seen_fs.add(p_rel)
                        if is_tethering and p_rel == "bin/for-system":
                            fs_lines.append(f"{p_rel} 1029 1000 0750\n")
                        elif p_rel in ext4_fs_meta:
                            uid, gid, mode = ext4_fs_meta[p_rel]
                            fs_lines.append(f"{p_rel} {uid} {gid} {mode:04o}\n")
                        else:
                            is_sym = (Path(root) / d).is_symlink()
                            fs_lines.append(f"{p_rel} 0 0 {'0777' if is_sym else '0755'}\n")
                for fn in sorted(files):
                    fp = Path(root) / fn
                    p_rel = f"{rel_root_str}/{fn}".lstrip("/")
                    if is_uprobestats and (p_rel == "bin/uprobestatsbpfload" or p_rel.startswith("etc/bpf/")):
                        continue
                    if p_rel in seen_fs:
                        continue
                    seen_fs.add(p_rel)
                    if is_tethering and p_rel == "bin/for-system/clatd":
                        fs_lines.append(f"{p_rel} 1029 1029 6755\n")
                    elif p_rel in ext4_fs_meta:
                        uid, gid, mode = ext4_fs_meta[p_rel]
                        fs_lines.append(f"{p_rel} {uid} {gid} {mode:04o}\n")
                    elif fp.is_symlink():
                        fs_lines.append(f"{p_rel} 0 0 0777\n")
                    elif p_rel.startswith("bin/") or "/bin/" in f"/{p_rel}" or os.access(fp, os.X_OK):
                        fs_lines.append(f"{p_rel} 0 2000 0755\n")
                    else:
                        fs_lines.append(f"{p_rel} 0 0 0644\n")
        norm_fs.write_text(root_line + "".join(fs_lines), encoding="utf-8")

        norm_fc = td_p / "file_contexts"
        fc_lines = ["/.* u:object_r:system_file:s0\n"]
        seen_fc = {"/.* u:object_r:system_file:s0"}
        if orig_fc.exists():
            for ln in orig_fc.read_text(encoding="utf-8", errors="ignore").splitlines():
                s = ln.strip()
                if not s or s.startswith("#") or not s.isascii():
                    continue
                parts = s.split()
                if len(parts) < 2 or not parts[-1].startswith("u:object_r:"):
                    continue
                pat = parts[0]
                if pat in ("/", "/apex_payload", "/apex_payload/"):
                    continue
                if pat.startswith("/apex_payload/"):
                    pat = pat[len("/apex_payload"):]
                entry = f"{pat} {parts[-1]}"
                if entry not in seen_fc:
                    seen_fc.add(entry)
                    fc_lines.append(entry + "\n")
        elif ext4_fc_meta:
            root_lbl = ext4_fc_meta.get("")
            if root_lbl and root_lbl != "u:object_r:system_file:s0":
                entry = f"/ {root_lbl}"
                if entry not in seen_fc:
                    seen_fc.add(entry)
                    fc_lines.append(entry + "\n")
            for p_rel, lbl in sorted(ext4_fc_meta.items()):
                if not p_rel or not lbl or lbl == "u:object_r:system_file:s0":
                    continue
                if is_uprobestats and (p_rel == "bin/uprobestatsbpfload" or p_rel == "etc/bpf" or p_rel.startswith("etc/bpf/")):
                    continue
                pat = "/" + re.escape(p_rel)
                entry = f"{pat} {lbl}"
                if entry not in seen_fc:
                    seen_fc.add(entry)
                    fc_lines.append(entry + "\n")
        if is_tethering:
            clatd_fc = "/bin/for-system/clatd u:object_r:clatd_exec:s0"
            if clatd_fc not in seen_fc:
                seen_fc.add(clatd_fc)
                fc_lines.append(clatd_fc + "\n")
        norm_fc.write_text("".join(fc_lines), encoding="utf-8")

        content_bytes = 0
        inode_count = 1
        for root, dirs, files in os.walk(payload_root, followlinks=False):
            inode_count += len(dirs) + len(files)
            for fn in files:
                fp = Path(root) / fn
                if not fp.is_symlink():
                    try:
                        content_bytes += fp.stat().st_size
                    except OSError:
                        pass

        img_size = max(content_bytes + 4 * 1024 * 1024, int(content_bytes * 1.15))
        img_size = ((img_size + 4095) // 4096) * 4096
        num_inodes = max(inode_count + 256, int(inode_count * 1.25))

        ext4_pay = td_p / "ext4_payload.img"
        subprocess.run(
            [
                str(mke2fs_bin), "-t", "ext4", "-b", "4096",
                "-O", "^has_journal,ext_attr,dir_index,filetype,extent,sparse_super,large_file,huge_file,uninit_bg,dir_nlink,extra_isize",
                "-m", "0", "-N", str(num_inodes), "-F", str(ext4_pay), str(img_size // 4096),
            ],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        subprocess.run(
            [
                str(e2fsdroid_bin), "-e", "-T", "0",
                "-C", str(norm_fs), "-S", str(norm_fc),
                "-f", str(payload_root), "-a", "/", str(ext4_pay),
            ],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        if is_tethering:
            with Ext4Filesystem(str(ext4_pay)) as fs_chk:
                fs_dir_ino = fs_chk.stat("/bin/for-system")
                if (fs_dir_ino.uid, fs_dir_ino.gid, fs_dir_ino.mode & 0o7777) != (1029, 1000, 0o750):
                    raise RuntimeError(
                        f"tethering /bin/for-system metadata mismatch: "
                        f"got uid={fs_dir_ino.uid} gid={fs_dir_ino.gid} mode={fs_dir_ino.mode & 0o7777:04o}, "
                        f"expected uid=1029 gid=1000 mode=0750"
                    )
                clatd_ino = fs_chk.stat("/bin/for-system/clatd")
                clatd_lbl = fs_chk.selinux_label(clatd_ino)
                if (
                    (clatd_ino.uid, clatd_ino.gid, clatd_ino.mode & 0o7777) != (1029, 1029, 0o6755)
                    or clatd_lbl != b"u:object_r:clatd_exec:s0"
                ):
                    raise RuntimeError(
                        f"tethering /bin/for-system/clatd metadata mismatch: "
                        f"got uid={clatd_ino.uid} gid={clatd_ino.gid} mode={clatd_ino.mode & 0o7777:04o} selinux={clatd_lbl!r}, "
                        f"expected uid=1029 gid=1029 mode=6755 selinux=b'u:object_r:clatd_exec:s0'"
                    )
        subprocess.run(
            [
                os.sys.executable, str(avbtool_bin), "add_hashtree_footer",
                "--do_not_generate_fec", "--hash_algorithm", "sha256",
                "--key", str(avb_key), "--algorithm", "SHA256_RSA4096",
                "--image", str(ext4_pay),
            ],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )

        unaligned = td_p / "unaligned.apex"
        aligned = td_p / "aligned.apex"
        with zipfile.ZipFile(src_apex, "r") as zin, zipfile.ZipFile(unaligned, "w") as zout:
            for info in zin.infolist():
                if info.filename.startswith("META-INF/"):
                    continue
                zi = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                zi.external_attr = info.external_attr
                if info.filename == "apex_payload.img":
                    zi.compress_type = zipfile.ZIP_STORED
                    zout.writestr(zi, ext4_pay.read_bytes())
                elif info.filename == "apex_pubkey":
                    zi.compress_type = zipfile.ZIP_STORED
                    zout.writestr(zi, pubkey_bytes)
                else:
                    zi.compress_type = info.compress_type
                    zout.writestr(zi, zin.read(info.filename))

        subprocess.run([str(zipalign_bin), "-f", "4096", str(unaligned), str(aligned)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        subprocess.run(
            [
                str(apksigner_bin), "sign",
                "--key", str(pk8), "--cert", str(cert),
                "--v1-signing-enabled", "true", "--v2-signing-enabled", "true", "--v3-signing-enabled", "true",
                str(aligned),
            ],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )

        with open(aligned, "rb") as f, zipfile.ZipFile(f, "r") as zchk:
            pi = zchk.getinfo("apex_payload.img")
            if pi.compress_type != zipfile.ZIP_STORED:
                raise RuntimeError(f"{apex_path.name}: apex_payload.img not ZIP_STORED")
            f.seek(pi.header_offset + 26)
            fn_l, ex_l = struct.unpack("<HH", f.read(4))
            data_off = pi.header_offset + 30 + fn_l + ex_l
            if data_off % 4096 != 0:
                raise RuntimeError(f"{apex_path.name}: apex_payload.img misaligned ({data_off})")
            f.seek(data_off + 1080)
            if struct.unpack("<H", f.read(2))[0] != 0xEF53:
                raise RuntimeError(f"{apex_path.name}: apex_payload.img not EXT4")

        out_apex = apex_path.with_suffix(".apex") if is_capex else apex_path
        shutil.copy2(aligned, out_apex)
        out_apex.chmod(0o644)
        if is_capex and apex_path != out_apex:
            apex_path.unlink(missing_ok=True)
    return "converted"


def _convert_erofs_apexes_to_ext4(sys_inner: Path, base_dir: Path, bin_dir: Path, logger):
    """Convert EROFS APEX payloads in system/system_ext/product to EXT4 for Linux 4.9 compatibility."""
    apex_dirs = [
        d for d in (
            sys_inner / "apex",
            resolve_subpart_dir(sys_inner, "system_ext") / "apex",
            resolve_subpart_dir(sys_inner, "product") / "apex",
        )
        if d.is_dir()
    ]
    if not apex_dirs:
        return
    mke2fs_bin = bin_dir / "mke2fs"
    e2fsdroid_bin = bin_dir / "e2fsdroid"
    avbtool_bin = bin_dir / "avbtool"
    zipalign_bin = find_build_tool("zipalign")
    apksigner_bin = find_build_tool("apksigner")
    avb_key = base_dir / "security" / "avb" / "testkey_rsa4096.pem"
    pk8 = base_dir / "security" / "aosp_platform.pk8"
    cert = base_dir / "security" / "aosp_platform.x509.pem"
    if not all(p and p.exists() for p in (mke2fs_bin, e2fsdroid_bin, avbtool_bin, zipalign_bin, apksigner_bin, avb_key, pk8, cert)):
        logger.error("  [-] Missing tools/keys for EROFS->EXT4 APEX conversion!")
        raise RuntimeError("Missing tools/keys for EROFS->EXT4 APEX conversion")

    with tempfile.TemporaryDirectory(prefix="apex_pubkey_") as td:
        pubkey_path = Path(td) / "apex_pubkey"
        subprocess.run(
            [os.sys.executable, str(avbtool_bin), "extract_public_key", "--key", str(avb_key), "--output", str(pubkey_path)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        pubkey_bytes = pubkey_path.read_bytes()

    apex_files = sorted(
        ap for d in apex_dirs for ap in list(d.glob("*.apex")) + list(d.glob("*.capex"))
    )
    logger.info(f"  [*] Converting EROFS APEXes in system/system_ext/product to EXT4 ({len(apex_files)} candidates)...")
    converted = 0
    workers = min(8, os.cpu_count() or 4)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [
            pool.submit(
                _convert_single_erofs_apex,
                ap, pubkey_bytes, avb_key, pk8, cert, bin_dir,
                mke2fs_bin, e2fsdroid_bin, avbtool_bin, zipalign_bin, apksigner_bin, logger,
            )
            for ap in apex_files
        ]
        for fut in futs:
            if fut.result() == "converted":
                converted += 1
    logger.success(f"  [+] Converted {converted} APEX(es) to EXT4 (4096-byte aligned & AVB/APK signed)")


