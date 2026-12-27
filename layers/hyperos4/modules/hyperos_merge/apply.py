#!/usr/bin/env python3
"""
HyperOS 4 Partition Merge & A/B Cleanup Module (order=10)
Merges Xiaomi system_ext, product, and mi_ext partitions into a single SAR
system tree, appends mi_ext/etc/build.prop while preserving ro.mi.os.version.*,
cleans conflicting donor build.prop keys, and strips A/B OTA / verity files.
"""

import os
import shutil
from pathlib import Path

from engine.fs_utils import copy_tree_merge


def _resolve_part_root(fs_dir: Path, part: str) -> Path | None:
    base = fs_dir / part
    if not base.exists():
        return None
    nested = base / part
    if nested.exists() and nested.is_dir():
        return nested
    if part != "system" and (base / "config").is_dir():
        if all(p.name in {"config", ".DS_Store"} for p in base.iterdir()):
            return None
    return base


def _drop_prop_keys(prop_file: Path, keys):
    if not prop_file.exists():
        return
    with open(prop_file, "r", encoding="utf-8", errors="ignore") as f:
        lines = f.readlines()
    out = []
    for line in lines:
        s = line.strip()
        if s and not s.startswith("#") and "=" in s:
            k = s.split("=", 1)[0].strip()
            if k in keys:
                continue
        out.append(line)
    with open(prop_file, "w", encoding="utf-8") as f:
        f.writelines(out)


def _merge_tree_fast(src: Path, dst: Path):
    if not src.exists():
        return
    if not dst.exists():
        shutil.move(str(src), str(dst))
    else:
        copy_tree_merge(src, dst, overwrite=True)
        shutil.rmtree(src, ignore_errors=True)


def apply(context):
    fs_dir = Path(context["fs_dir"])
    logger = context["logger"]

    sar_root = _resolve_part_root(fs_dir, "system")
    if not sar_root:
        logger.error("Expected SAR system directory under fs/system")
        return False
    sys_inner = sar_root / "system"
    if not sys_inner.exists():
        logger.error(f"Expected SAR system directory at {sys_inner}")
        return False

    logger.info("Merging HyperOS 4 partitions into SAR system root...")

    # 1. Merge system_ext and product into /system/system_ext and /system/product with root symlinks
    for part in ("system_ext", "product"):
        part_root = _resolve_part_root(fs_dir, part)
        if not part_root or not part_root.exists() or not any(part_root.iterdir()):
            continue

        target_dir = sys_inner / part
        if target_dir.is_symlink():
            target_dir.unlink()
        elif target_dir.exists():
            shutil.rmtree(target_dir, ignore_errors=True)

        _merge_tree_fast(part_root, target_dir)

        root_link = sar_root / part
        if root_link.is_symlink() or root_link.exists():
            if root_link.is_dir() and not root_link.is_symlink():
                shutil.rmtree(root_link, ignore_errors=True)
            else:
                root_link.unlink(missing_ok=True)
        os.symlink(f"/system/{part}", root_link)
        logger.info(f"  [+] Merged {part} -> /system/{part} (symlink /{part} -> /system/{part})")

    sys_build_prop = sys_inner / "build.prop"
    drop_keys_device = {
        "ro.product.model",
        "ro.product.name",
        "ro.product.device",
        "ro.product.odm.model",
        "ro.product.odm.name",
        "ro.product.vendor.model",
        "ro.product.vendor.name",
        "ro.product.bootimage.model",
        "ro.product.bootimage.name",
        "ro.product.marketname",
        "ro.product.first_api_level",
        "ro.sf.lcd_density",
        "ro.zygote",
        "ro.build.ab_update",
        "ro.build.system_root_image",
        "ro.frp.pst",
        "ro.actionable_compatible_property.enabled",
        "media.settings.xml",
    }

    # 2. Merge mi_ext (product/* -> /system/product, system/* -> /system, build.prop -> system/build.prop)
    mi_ext_root = _resolve_part_root(fs_dir, "mi_ext")
    if mi_ext_root and mi_ext_root.exists() and any(mi_ext_root.iterdir()):
        mi_prod = mi_ext_root / "product"
        if mi_prod.is_dir():
            _merge_tree_fast(mi_prod, sys_inner / "product")
            logger.info("  [+] Merged mi_ext/product -> /system/product")
        mi_sys = mi_ext_root / "system"
        if mi_sys.is_dir():
            _merge_tree_fast(mi_sys, sys_inner)
            logger.info("  [+] Merged mi_ext/system -> /system")

        for prop_rel in ("etc/build.prop", "build.prop"):
            pf = mi_ext_root / prop_rel
            if pf.is_file():
                _drop_prop_keys(pf, drop_keys_device)
                content = pf.read_text(encoding="utf-8", errors="ignore").strip()
                if content and sys_build_prop.exists():
                    with open(sys_build_prop, "a", encoding="utf-8") as out_f:
                        out_f.write(f"\n# Merged from mi_ext/{prop_rel}\n{content}\n")
                logger.info(f"  [+] Merged mi_ext/{prop_rel} into system/build.prop (preserved ro.mi.os.version.*)")
                break

        dst_mi = sar_root / "mi_ext"
        if dst_mi.is_symlink():
            dst_mi.unlink()
        elif dst_mi.exists():
            shutil.rmtree(dst_mi, ignore_errors=True)
        _merge_tree_fast(mi_ext_root, dst_mi)
        sys_mi_link = sys_inner / "mi_ext"
        if not sys_mi_link.exists() and not sys_mi_link.is_symlink():
            os.symlink("/mi_ext", sys_mi_link)
        logger.info("  [+] Placed remaining mi_ext contents -> /mi_ext")

    # 3. Clean conflicting donor build.prop keys (MysticGSI clean_build_props + device keys)
    _drop_prop_keys(sys_build_prop, drop_keys_device)
    prod_drop = drop_keys_device | {
        "ro.product.ab_ota_partitions",
        "ro.sys.sdcardfs",
        "persist.vendor.debug.sensors.accel_cal",
        "persist.vendor.testing_battery_profile",
        "masterclear.allow_retain_esim_profiles_after_fdr",
        "ro.postinstall.fstab.prefix",
        "ro.gfx.driver.1",
        "graphics.gpu.profiler.support",
        "graphics.gpu.profiler.vulkan_layer_apk",
        "ro.vendor.camera.extensions.package",
        "ro.vendor.camera.extensions.service",
    }
    _drop_prop_keys(sys_inner / "product" / "etc" / "build.prop", prod_drop)
    _drop_prop_keys(sys_inner / "system_ext" / "etc" / "build.prop", {"media.settings.xml", "ro.build.ab_update", "ro.frp.pst"})

    # 4. Clean A/B OTA & recovery-from-boot artifacts
    ab_targets = [
        "etc/init/bufferhubd.rc",
        "etc/init/cppreopts.rc",
        "etc/init/otapreopt.rc",
        "etc/init/performanced.rc",
        "etc/init/recovery-persist.rc",
        "etc/init/recovery-refresh.rc",
        "etc/init/update_verifier.rc",
        "etc/init/virtual_touchpad.rc",
        "etc/init/update_engine.rc",
        "bin/update_verifier",
        "bin/update_engine",
        "bin/install-recovery.sh",
    ]
    removed = 0
    for rel in ab_targets:
        p = sys_inner / rel
        if p.exists() or p.is_symlink():
            p.unlink(missing_ok=True)
            removed += 1

    for pat in ("verity_key", "init.recovery*", "recovery-from-boot.*"):
        for root_base in (sar_root, sys_inner):
            for match in root_base.glob(pat):
                if match.is_dir() and not match.is_symlink():
                    shutil.rmtree(match, ignore_errors=True)
                else:
                    match.unlink(missing_ok=True)
                removed += 1

    logger.success(f"HyperOS merge complete; removed {removed} A/B & verity artifacts.")
    return True
