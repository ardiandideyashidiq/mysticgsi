import os

import fsops

from ..context import PatchContext
from ..framework import edit_framework
from ..tethering import prepare_tethering_bpf_compat


def get_display_name(ctx: PatchContext) -> str | None:
    system_prop = ctx.partition_prop("system")
    if ctx.rom_type == "miui":
        return f"MIUI [{system_prop.get_build_incremental()}]"
    if ctx.rom_type == "hyperos":
        return f"HyperOS [{system_prop.get_hyperos_version()}]"
    return None


def patch(ctx: PatchContext) -> None:
    system_dir = ctx.partition_dirs["system"]
    mi_ext = ctx.partition_dirs.get("mi_ext")
    product = ctx.partition_dirs["product"]
    system = os.path.join(system_dir, "system")

    device_features_path = os.path.join(product, "etc/device_features")
    if ctx.is_android_version(11):
        device_features_path = (
            f"{ctx.partition_dirs['system']}/mystic/device_features"
        )
    elif not ctx.is_android_at_least(10):
        device_features_path = f"{system}/etc/device_features"

    fsops.cp_r(
        os.path.join(ctx.patches_dir, "miui_device_features", "*"),
        device_features_path,
        clobber=False,
    )

    # mi_ext carries the HyperOS logo and version.
    if mi_ext:
        fsops.cp_r(f"{mi_ext}/product/*", product)
        fsops.cp_r(f"{mi_ext}/system/*", system)
        fsops.rmrf(f"{mi_ext}/system/*")
        fsops.rmrf(f"{mi_ext}/product/*")
        fsops.append_file(f"{mi_ext}/etc/build.prop", f"{system}/build.prop")

        # Reload so the mi_ext props appended above are visible later.
        system_prop = ctx.reload_props(
            "system", os.path.join(system, "build.prop")
        )
        # system's own incremental names the shared missi build.
        ctx.info.build_incremental = (
            system_prop.get_value("ro.mi.os.version.incremental")
            or ctx.info.build_incremental
        )

    if product:
        poco_launcher_path = os.path.join(
            product, "priv-app", "MiLauncherGlobal"
        )

        if os.path.exists(poco_launcher_path):
            fsops.append_text(
                os.path.join(system, "build.prop"),
                "\nro.miui.product.home=com.mi.android.globallauncher",
            )


# Android 16 (25Q2) tethering APEX requires kernel >= 5.4, but the
# spinel donor (Xiaomi Redmi Note 15 4G) and its Infinix X670 target
# ship 4.19 vendor kernels. netbpfload then exits before loading any
# BPF programs and init reboots with reason bpfloader-failed. Generated
# at build time from the ROM's own tethering APEX and bind-mounted only
# on ro.product.vendor.device=spinel/Infinix-X670 via init.spinel_x670.rc
# so newer-kernel GSI targets remain untouched. Only
# the failing 25Q2 version-gate branches are NOPed; every real BPF/BTF
# check stays intact, and 4.19 already passes the lower version tiers.
_A16_BPF_HEXPATCHES = {
    "bin/netbpfload": (
        "bin/netbpfload_spinel",
        0o755,
        (
            # "Android 25Q2 requires kernel 5.4." gate: helper(5, 4) call
            # followed by tbz w0, #0, <log error & return 1>. The 20-byte
            # context is required: the bare tbz encoding occurs twice.
            (
                "a000805281008052e2031f2a94060094e0160036",
                "a000805281008052e2031f2a940600941f2003d5",
            ),
        ),
        None,
    ),
    "lib64/libnetd_updatable.so": (
        "lib64/libnetd_updatable_spinel.so",
        0o644,
        (
            # "25Q2+ platform with kernel version < 5.4.0 is unsupported"
            # gate: packed kernel-version cmp against the 5.3.255
            # threshold, then b.ls <build error Status>.
            (
                "687a40b909c37e111f01096be9430054",
                "687a40b909c37e111f01096b1f2003d5",
            ),
        ),
        None,
    ),
}


def after_rom_patches(ctx: PatchContext) -> None:
    if not ctx.is_android_at_least(16):
        return
    prepare_tethering_bpf_compat(ctx, _A16_BPF_HEXPATCHES)


def patch_frameworks(ctx: PatchContext) -> None:
    if ctx.rom_type not in ("miui", "hyperos"):
        return
    if not ctx.is_android_version(14):
        return
    path = os.path.join(
        ctx.partition_dirs["system_ext"], "framework", "miui-services.jar"
    )
    edit_framework(path, _edit_services)


def _edit_services(out_dir: str) -> bool:
    # Fix brightness in Xiaomi 14 ports (HyperOS 1.0 only).
    hysteric_path = os.path.join(
        out_dir,
        "smali/com/android/server/display/HysteresisLevelsImpl.smali",
    )
    if not os.path.exists(hysteric_path):
        return False
    with open(hysteric_path, "r") as f:
        content = f.read()
    updated = content.replace(
        "iget v1, v1, Lcom/android/server/display/"
        "DisplayDeviceConfig$HighBrightnessModeData;->minimumLux:F",
        "const/high16 v1, 0x3f800000    # 1.0f",
    )
    if updated == content:
        return False
    with open(hysteric_path, "w") as f:
        f.write(updated)
    return True
