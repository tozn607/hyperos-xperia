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
    build_rro_overlay,
    disable_init_services,
    drop_lines_containing,
    install_boot_logger,
    patch_apk_methods,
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

    launch_boost_rc = se_init / "init.launch_boost.rc"
    if launch_boost_rc.exists():
        disable_init_services(launch_boost_rc, {"iorapd"}, logger)
        drop_lines_containing(launch_boost_rc, ["start iorapd"])
        logger.info("  [+] Disabled incompatible iorapd service in init.launch_boost.rc")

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


def _install_hyperos_display_overlays(sys_inner: Path, se_dir: Path, prod_dir: Path, base_dir: Path, logger) -> bool:
    """Install priority=1100 static RROs fixing Xiaomi 17 14-bit brightness, cutout, corners, and status bar padding."""
    overlay_dir = prod_dir / "overlay"
    stale_apk = overlay_dir / "NevaHyperOSBrightnessOverlay.apk"
    if stale_apk.exists() or stale_apk.is_symlink():
        stale_apk.unlink(missing_ok=True)
        logger.info("  [-] Removed superseded /product/overlay/NevaHyperOSBrightnessOverlay.apk")

    brightness_xml = """<?xml version="1.0" encoding="utf-8"?>
<resources>
    <!-- Override Xiaomi 17 (pudding) 14-bit (0..16383) AospFrameworkResOverlay back to 8-bit (0..255) -->
    <integer name="config_screenBrightnessSettingMaximum_hyper">255</integer>
    <integer name="config_screenBrightnessSettingMinimum_hyper">1</integer>
    <integer name="config_screenBrightnessSettingDefault_hyper">102</integer>
    <integer name="config_screenBrightnessDim_hyper">10</integer>

    <!-- -2.0 tells DisplayDeviceConfig to derive float constraints from device vendor RRO integer min/max/default -->
    <item name="config_screenBrightnessSettingMinimumFloat" format="float" type="dimen">-2.0</item>
    <item name="config_screenBrightnessSettingMaximumFloat" format="float" type="dimen">-2.0</item>
    <item name="config_screenBrightnessSettingDefaultFloat" format="float" type="dimen">-2.0</item>
    <item name="config_screenBrightnessDimFloat" format="float" type="dimen">0.05</item>

    <!-- Stock 8-bit ramp rates (replacing Xiaomi 17 14-bit 4932/3946) -->
    <integer name="config_brightness_ramp_rate_fast">180</integer>
    <integer name="config_brightness_ramp_rate_slow">60</integer>
    <item name="config_brightnessRampRateFast" format="float" type="dimen">0.705882</item>
    <item name="config_brightnessRampRateSlow" format="float" type="dimen">0.232283</item>

    <!-- 8-bit / 600-nit auto-brightness curve matching Xperia LCD (replacing Xiaomi 17 14-bit / 3500-nit OLED curve) -->
    <integer-array name="config_autoBrightnessLevels">
        <item>1</item>
        <item>5</item>
        <item>10</item>
        <item>50</item>
        <item>100</item>
        <item>200</item>
        <item>500</item>
        <item>1000</item>
        <item>3000</item>
        <item>5000</item>
        <item>10000</item>
        <item>30000</item>
    </integer-array>
    <array name="config_autoBrightnessDisplayValuesNits">
        <item>7</item>
        <item>13</item>
        <item>27</item>
        <item>43</item>
        <item>97</item>
        <item>133</item>
        <item>157</item>
        <item>200</item>
        <item>343</item>
        <item>450</item>
        <item>520</item>
        <item>570</item>
        <item>600</item>
    </array>
    <integer-array name="config_autoBrightnessLcdBacklightValues">
        <item>10</item>
        <item>20</item>
        <item>35</item>
        <item>55</item>
        <item>80</item>
        <item>110</item>
        <item>135</item>
        <item>160</item>
        <item>185</item>
        <item>205</item>
        <item>225</item>
        <item>240</item>
        <item>255</item>
    </integer-array>
    <!-- Nits-to-backlight spline required when vendor RRO omits it (e.g. apollo) -->
    <integer-array name="config_screenBrightnessBacklight">
        <item>0</item>
        <item>1</item>
        <item>10</item>
        <item>20</item>
        <item>35</item>
        <item>55</item>
        <item>80</item>
        <item>110</item>
        <item>135</item>
        <item>160</item>
        <item>185</item>
        <item>205</item>
        <item>225</item>
        <item>240</item>
        <item>255</item>
    </integer-array>
    <array name="config_screenBrightnessNits">
        <item>0</item>
        <item>2</item>
        <item>7</item>
        <item>13</item>
        <item>27</item>
        <item>43</item>
        <item>97</item>
        <item>133</item>
        <item>157</item>
        <item>200</item>
        <item>343</item>
        <item>450</item>
        <item>520</item>
        <item>570</item>
        <item>600</item>
    </array>
</resources>
"""
    geometry_xml = """<?xml version="1.0" encoding="utf-8"?>
<resources>
    <!-- Override Xiaomi 17 (pudding) DevicesAndroidOverlay.apk (190px corners, 150px status bar, punch-hole cutout) -->
    <dimen name="rounded_corner_radius">0dp</dimen>
    <dimen name="rounded_corner_radius_top">0dp</dimen>
    <dimen name="rounded_corner_radius_bottom">0dp</dimen>
    <dimen name="status_bar_height_default">24dp</dimen>
    <dimen name="status_bar_height_portrait">24dp</dimen>
    <dimen name="status_bar_height_landscape">24dp</dimen>
    <string name="config_mainBuiltInDisplayCutout" translatable="false"></string>
    <string name="config_mainBuiltInDisplayCutoutRectApproximation" translatable="false"></string>
    <string name="config_mainDisplayShape" translatable="false"></string>
</resources>
"""
    fw_apk = overlay_dir / "NevaHyperOSDisplayOverlay.apk"
    ok_fw = build_rro_overlay(
        apk_out=fw_apk,
        package_name="com.neva.hyperos.display.overlay",
        target_package="android",
        resource_files={
            "brightness_config.xml": brightness_xml,
            "display_geometry.xml": geometry_xml,
        },
        sys_inner=sys_inner,
        base_dir=base_dir,
        logger=logger,
        priority=1100,
    )
    if not ok_fw:
        logger.error("  [!] Failed to build NevaHyperOSDisplayOverlay.apk")
        return False
    logger.info("  [+] Built & installed /product/overlay/NevaHyperOSDisplayOverlay.apk (8-bit brightness + geometry, priority=1100)")

    sysui_xml = """<?xml version="1.0" encoding="utf-8"?>
<resources>
    <!-- Override Xiaomi 17 (pudding) DevicesOverlay.apk (100px corner padding, 36px/20px status bar padding) -->
    <dimen name="rounded_corner_content_padding">4dp</dimen>
    <dimen name="status_bar_padding_top">0dp</dimen>
    <dimen name="status_bar_padding_bottom">0dp</dimen>
    <dimen name="status_bar_padding_start">4dp</dimen>
    <dimen name="status_bar_padding_end">4dp</dimen>
</resources>
"""
    sysui_apk = overlay_dir / "NevaHyperOSSystemUIOverlay.apk"
    ok_sysui = build_rro_overlay(
        apk_out=sysui_apk,
        package_name="com.neva.hyperos.systemui.overlay",
        target_package="com.android.systemui",
        resource_files={"dimens.xml": sysui_xml},
        sys_inner=sys_inner,
        base_dir=base_dir,
        logger=logger,
        extra_includes=[se_dir / "priv-app" / "MiuiSystemUI" / "MiuiSystemUI.apk"],
        priority=1100,
    )
    if not ok_sysui:
        logger.error("  [!] Failed to build NevaHyperOSSystemUIOverlay.apk")
        return False
    logger.info("  [+] Built & installed /product/overlay/NevaHyperOSSystemUIOverlay.apk (status bar & corner padding, priority=1100)")
    return True


def _patch_device_features_display(prod_dir: Path, logger):
    """Disable Xiaomi rounded-corner and FOD flags in /product/etc/device_features/*.xml."""
    feat_dir = prod_dir / "etc" / "device_features"
    if not feat_dir.is_dir():
        return
    replacements = [
        ('<bool name="support_round_corner">true</bool>', '<bool name="support_round_corner">false</bool>', "support_round_corner"),
        ('<integer name="fod_solution">3</integer>', '<integer name="fod_solution">0</integer>', "fod_solution"),
    ]
    for xml_path in sorted(feat_dir.glob("*.xml")):
        if not xml_path.is_file():
            continue
        txt = xml_path.read_text(encoding="utf-8", errors="ignore")
        updated = txt
        changed = []
        for old, new, label in replacements:
            if old in updated:
                updated = updated.replace(old, new)
                changed.append(label)
        if changed:
            xml_path.write_text(updated, encoding="utf-8")
            logger.info(f"  [+] Patched {', '.join(changed)} in /product/etc/device_features/{xml_path.name}")


def _patch_usb_configfs_rc(sys_inner: Path, logger):
    """Strip Xiaomi ro.boot.ramdump=disable guard from init.usb.configfs.rc mtp/mtp,adb triggers."""
    usb_rc = sys_inner / "etc" / "init" / "hw" / "init.usb.configfs.rc"
    if not usb_rc.exists() or usb_rc.is_symlink():
        return
    txt = usb_rc.read_text(encoding="utf-8", errors="ignore")
    guard = " && property:ro.boot.ramdump=disable"
    if guard not in txt:
        logger.info("  [*] /system/etc/init/hw/init.usb.configfs.rc already has clean AOSP mtp/mtp,adb triggers")
        return
    updated = txt.replace(guard, "")
    usb_rc.write_text(updated, encoding="utf-8")
    logger.info("  [+] Restored AOSP mtp/mtp,adb triggers in /system/etc/init/hw/init.usb.configfs.rc")


def _patch_finddevice_mtdservice_deadlock(prod_dir: Path, base_dir: Path, logger) -> bool:
    """Stub MIUIFindDeviceCN mtdservice storage helpers so Provision FindDeviceState never hangs."""
    fd_apk = prod_dir / "priv-app" / "MIUIFindDeviceCN" / "MIUIFindDeviceCN.apk"
    if not fd_apk.exists() or fd_apk.is_symlink():
        return True
    ret_void = bytes.fromhex("0e00")
    return patch_apk_methods(
        fd_apk,
        {
            ("Laf/e;", "b"): ret_void,
            ("Laf/e;", "c"): ret_void,
            ("Laf/e;", "d"): ret_void,
        },
        base_dir,
        logger,
    )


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
    base_dir = Path(context["base_dir"])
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
    _patch_usb_configfs_rc(sys_inner, logger)
    _disable_incompatible_xiaomi_services(sar_root, se_dir, prod_dir, logger)
    _patch_init_permissive(sys_inner, logger)
    _remove_known_crashers(sys_inner, se_dir, logger)
    patch_libdmabufheap(sys_inner, logger)
    patch_libcap_rust_cap_within_bound(sys_inner, logger)
    patch_ion_file_contexts(sys_inner, logger)
    _patch_surfaceflinger_hwc23_config_group(se_dir, logger)
    if not _install_hyperos_display_overlays(sys_inner, se_dir, prod_dir, base_dir, logger):
        return False
    _patch_device_features_display(prod_dir, logger)
    if not _patch_finddevice_mtdservice_deadlock(prod_dir, base_dir, logger):
        return False

    patch_jar_methods(
        sys_inner / "framework" / "services.jar",
        {("Lcom/android/server/locksettings/LockSettingsService;", "enforceFrpNotActive"): bytes.fromhex("0e00")},
        logger,
    )

    install_boot_logger(sys_inner, target_vendor, logger, fs_type=fs_type, zram_patch=zram_patch, rom_name=rom_name)
    _install_common_boot_script(sys_inner, logger)
    return True
