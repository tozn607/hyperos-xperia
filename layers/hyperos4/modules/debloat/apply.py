#!/usr/bin/env python3
"""
HyperOS 4 Debloat & ART Cache Cleanup Module (order=20)
Trims heavy preinstalled apps in product, system_ext, system, and mi_ext,
and purges stale dexpreopt/oat/vdex caches so the merged image fits within
the target device's system partition.
"""

import glob
import os
import shutil
from pathlib import Path

from engine.patch_utils import resolve_sar_root, resolve_subpart_dir


def _dir_size_mb(path: Path) -> float:
    total = 0
    for root, _, files in os.walk(path, followlinks=False):
        for fn in files:
            fp = Path(root) / fn
            if not fp.is_symlink():
                try:
                    total += fp.stat().st_size
                except OSError:
                    pass
    return total / (1024 * 1024)


def apply(context):
    fs_dir = Path(context["fs_dir"])
    config = context.get("config", {})
    logger = context["logger"]

    sar_root = resolve_sar_root(fs_dir)
    sys_inner = sar_root / "system"

    before_mb = _dir_size_mb(sar_root)
    logger.info(f"Starting HyperOS debloat (current SAR tree: {before_mb:.1f} MB)...")

    part_roots = {
        "system": sys_inner,
        "system_ext": resolve_subpart_dir(sys_inner, "system_ext"),
        "product": resolve_subpart_dir(sys_inner, "product"),
        "mi_ext": sar_root / "mi_ext",
    }

    purged = 0
    for cat, patterns in config.get("debloat", {}).items():
        base_dir = part_roots.get(cat)
        if not base_dir or not base_dir.exists():
            continue
        cat_count = 0
        for pat in patterns:
            for m in glob.glob(str(base_dir / pat)):
                mp = Path(m)
                if mp.exists() or mp.is_symlink():
                    if mp.is_dir() and not mp.is_symlink():
                        shutil.rmtree(mp, ignore_errors=True)
                    else:
                        mp.unlink(missing_ok=True)
                    cat_count += 1
                    purged += 1
        if cat_count:
            logger.info(f"  [-] Debloated {cat_count} items from {cat}")

    # Purge stale dexpreopt caches & oat/vdex/art artifacts
    logger.info("  [*] Purging stale dexpreopt boot caches and oat directories...")
    fw_dir = sys_inner / "framework"
    if fw_dir.exists():
        for sub in ("arm", "arm64"):
            shutil.rmtree(fw_dir / sub, ignore_errors=True)
        for ext in ("*.vdex", "*.art", "*.oat"):
            for cf in fw_dir.glob(ext):
                cf.unlink(missing_ok=True)

    etc_dir = sys_inner / "etc"
    if etc_dir.exists():
        (etc_dir / "boot-image.prof").unlink(missing_ok=True)
        (etc_dir / "boot-image.bprof").unlink(missing_ok=True)

    for oat_dir in sar_root.glob("**/oat"):
        if oat_dir.is_dir() and not oat_dir.is_symlink():
            shutil.rmtree(oat_dir, ignore_errors=True)
            purged += 1

    after_mb = _dir_size_mb(sar_root)
    saved_mb = before_mb - after_mb
    logger.success(
        f"Debloat complete: removed {purged} items, saved {saved_mb:.1f} MB "
        f"(uncompressed SAR tree: {after_mb:.1f} MB)."
    )
    return True
