import os

import fsops

from ..binary import patch_elf_symbol
from ..context import PatchContext
from ..framework import edit_framework
from ..tethering import (
    apply_bpf_patches,
    patch_jar_method_insns,
    prepare_tethering_bpf_compat,
    prepare_tethering_jar_compat,
)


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
# The isAtLeast25Q2 flag stores are also NOPed (flag stays false, as in
# upstream's gate on kernel>=5.4) so downstream 25Q2-only feature paths
# are skipped instead of merely bypassing the early returns, and
# non-optional BPF program load failures continue instead of failing
# the whole loader (fuck-bpf Connectivity 0011/0015 equivalents).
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
            # Non-optional program load failure: after the error log,
            # tbz w8, #31, <continue loop> falls through to recording a
            # fatal result. Make it unconditional so loading continues,
            # like the optional-program path.
            (
                "c0008052e1031baaa2ffffd042b020915b20009468024bb848c5ff36",
                "c0008052e1031baaa2ffffd042b020915b20009468024bb82afeff17",
            ),
            # isAtLeast25Q2 flag store (api>35): NOP so the flag stays
            # false on <5.4 kernels and 25Q2-only paths are skipped.
            (
                "e8d79f1a490800901f90007128910439",
                "e8d79f1a490800901f9000711f2003d5",
            ),
            # Shared failure epilogue (mov w0, #1; ret): jump to the
            # "done" path (0xda68) which sets bpf.progs_loaded=1 and
            # returns 0. Load failures on <5.4 kernels (no BTF) must
            # not reboot via reboot_on_failure, and netd/GpuWork/GpuMem
            # block forever if bpf.progs_loaded remains unset.
            (
                "c0008052191c009420008052681740f9",
                "c0008052191c0094b6feff17681740f9",
            ),
            # Critical-failure path: sleep(20) then return 2. Skip the
            # sleep and jump to the shared epilogue above (0xdf90 ->
            # sets bpf.progs_loaded=1 and returns 0); banner logs stay.
            (
                "80028052d11b009440008052d8feff17",
                "1f2003d51f2003d500008052d7feff17",
            ),
            # Transfer-of-control execve calls (uprobestatsbpfload,
            # then platform /system/bin/bpfloader): NOP both so this
            # process keeps walking into the failure epilogue above
            # (now exit 0) instead of being replaced by a loader that
            # cannot load CO-RE programs without kernel BTF.
            (
                "e1830291e02b803def1a0094a2ffffb0",
                "e1830291e02b803d1f2003d5a2ffffb0",
            ),
            (
                "e21f40f9e1830291e00314aae02b803de01a00940b1a0094",
                "e21f40f9e1830291e00314aae02b803d1f2003d50b1a0094",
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
            # isAtLeast25Q2 flag store (api>35): NOP, as in netbpfload.
            (
                "1f8c007128d1013969000090e8d79f1a28a10139",
                "1f8c007128d1013969000090e8d79f1a1f2003d5",
            ),
        ),
        None,
    ),
}


# netd: after logging "libnetd_updatable_init failed" it calls exit(1).
# On <5.4 kernels the updatable init fails its version gates, so netd
# must stay up without it instead of dying (fuck-bpf netd 0002).
_NETD_HEXPATCHES = (
    (
        "c0008052ac000194200080524a030194",
        "c0008052ac000194200080521f2003d5",
    ),
)


def _patch_netd(ctx: PatchContext) -> None:
    path = os.path.join(ctx.system_root(), "bin", "netd")
    try:
        with open(path, "rb") as f:
            patched = apply_bpf_patches(f.read(), _NETD_HEXPATCHES)
    except OSError as e:
        ctx.log(f"netd patch: cannot read {path} ({e})")
        return
    if patched is None:
        ctx.log("netd patch: exit(1) pattern not found, skipping")
        return
    with open(path, "wb") as f:
        f.write(patched)


def _drop_hyper_bpfloader_reboot(ctx: PatchContext) -> None:
    # Xiaomi's loader has no hard kernel gate, but any load failure on
    # <5.4 kernels (CO-RE/BTF, ringbuf objects) must not reboot the
    # device (fuck-bpf Connectivity 0016 equivalent for hyper loader).
    system_ext = ctx.partition_dirs.get("system_ext")
    if not system_ext:
        return
    removed = fsops.drop_lines(
        os.path.join(system_ext, "etc/init/hyper_bpfloader.rc"),
        r"reboot_on_failure reboot,hyper-bpfloader-failed",
    )
    if removed:
        ctx.log("Removed hyper-bpfloader-failed reboot_on_failure")


def _disable_boringssl_self_test(ctx: PatchContext) -> None:
    # The system BoringSSL self-tests run as synchronous exec_start on
    # init (init.boringssl.${ro.zygote}.rc); a failure there blocks or
    # reboots the boot before any service comes up. The test is a boot
    # sanity gate, not needed for crypto to function, so on these
    # legacy-kernel ports it must not gate the boot. The reboot
    # observed on the X670 target came from the vendor
    # boringssl_self_test*_vendor services in the target vendor
    # partition, which is not part of this GSI image; removing the
    # system-side exec_start/reboot directives keeps the same failure
    # from recurring on the system path (e.g. zygote64_32 targets).
    hw_dir = os.path.join(ctx.system_root(), "etc/init/hw")
    removed = 0
    for name in (
        "init.boringssl.zygote64.rc",
        "init.boringssl.zygote64_32.rc",
    ):
        path = os.path.join(hw_dir, name)
        if fsops.islink(path):
            continue
        removed += fsops.drop_lines(
            path, r"exec_start boringssl_self_test"
        )
        removed += fsops.drop_lines(
            path, r"reboot_on_failure reboot,boringssl-self-check-failed"
        )
    removed += fsops.drop_lines(
        os.path.join(hw_dir, "init.rc"),
        r"reboot_on_failure reboot,boringssl-self-check-failed",
    )
    if removed:
        ctx.log(f"Removed {removed} BoringSSL self-test gate line(s)")


def _allow_init_mounton_tethering(ctx: PatchContext) -> None:
    # init.spinel_x670.rc bind-mounts the patched tethering binaries
    # over the APEX copies at post-fs-data, but init may not mounton
    # the APEX target labels (bpfloader_exec, system_lib_file), so
    # stock netbpfload ran and rebooted the device with
    # bpfloader-failed. Grant init mounton on exactly those two
    # target types; no neverallow restricts init mounton.
    path = os.path.join(
        ctx.system_root(), "etc/selinux/plat_sepolicy.cil"
    )
    rules = (
        "(allow init bpfloader_exec (file (mounton)))\n",
        "(allow init system_lib_file (file (mounton)))\n",
        "(allow init system_file (file (mounton)))\n",
    )
    try:
        with open(path) as f:
            text = f.read()
    except OSError as e:
        ctx.log(f"tethering mounton policy: cannot read {path} ({e})")
        return
    missing = [rule for rule in rules if rule.strip() not in text]
    if not missing:
        return
    if not text.endswith("\n"):
        text += "\n"
    with open(path, "w") as f:
        f.write(text + "".join(missing))
    ctx.log(
        f"Added {len(missing)} init mounton rule(s) for tethering APEX"
    )


def _label_patched_netbpfload(ctx: PatchContext) -> None:
    # The bpfloader domain may entrypoint only from bpfloader_exec
    # files, but the staged bind-mount source in system/bin would
    # otherwise be labelled system_file by the generic rules. Give
    # the exact path the label its APEX target file carries.
    path = os.path.join(
        ctx.system_root(), "etc/selinux/plat_file_contexts"
    )
    rule = "/system/bin/netbpfload_spinel\tu:object_r:bpfloader_exec:s0\n"
    try:
        with open(path) as f:
            text = f.read()
    except OSError as e:
        ctx.log(f"netbpfload label: cannot read {path} ({e})")
        return
    if "netbpfload_spinel" in text:
        return
    if text and not text.endswith("\n"):
        text += "\n"
    with open(path, "w") as f:
        f.write(text + rule)
    ctx.log("Labelled netbpfload_spinel as bpfloader_exec")


def _patch_persistent_data_block(ctx: PatchContext) -> None:
    # Some targets (e.g. Infinix-X670) fail to format/read ro.frp.pst
    # with ENOSPC, leaving mInitDoneSignal unset and crashing
    # system_server at BootPhase 500. Make waitForInitDoneSignal() a
    # no-op return-void in services.jar so boot proceeds.
    fw_dir = os.path.join(ctx.system_root(), "framework")
    jar_path = os.path.join(fw_dir, "services.jar")
    if not os.path.isfile(jar_path):
        return
    with open(jar_path, "rb") as f:
        raw = f.read()
    patched = patch_jar_method_insns(
        raw,
        "Lcom/android/server/pdb/PersistentDataBlockService;",
        "waitForInitDoneSignal",
        b"\x0e\x00",
    )
    if patched is None:
        return
    with open(jar_path, "wb") as f:
        f.write(patched)
    fsops.rmrf(os.path.join(fw_dir, "oat", "arm64", "services.*"))
    ctx.log("Patched PersistentDataBlockService.waitForInitDoneSignal()")


def _patch_camera_activity_scene_mode(ctx: PatchContext) -> None:
    # CameraActivitySceneMode.decideActivitySceneMode() calls
    # SystemProperties.set("persist.vendor.camera.3rdhighResolutionBlob.scenes",
    # "false"), which is denied on non-Xiaomi vendors and crashes
    # system_server on CameraOpt_Dispatcher.
    sys_ext = ctx.partition_dirs.get("system_ext")
    if not sys_ext:
        return
    fw_dir = os.path.join(sys_ext, "framework")
    jar_path = os.path.join(fw_dir, "miui-services.jar")
    if not os.path.isfile(jar_path):
        return
    with open(jar_path, "rb") as f:
        patched = f.read()
    changed = False
    for cls_desc, method, insns in (
        (
            "Lcom/android/server/camera/CameraActivitySceneMode;",
            "decideActivitySceneMode",
            b"\x0e\x00",
        ),
        (
            "Lcom/android/server/camera/CameraActivitySceneMode;",
            "initSystemBooted",
            b"\x0e\x00",
        ),
        # BrightnessSynchronizer.brightnessFloatToInt() on HyperOS returns
        # 14-bit (14..16383), while LightsService's 8-bit fallback masks
        # with & 0xff (wrapping across the slider). Shift >> 6, clamp
        # non-zero backlight to >= 5 so the slider floor never turns the
        # panel off, and pack 0xFFRRGGBB directly for id == 0.
        (
            "Lcom/android/server/lights/LightsManagerImpl;",
            "brightnessToColor",
            bytes.fromhex(
                "39041500"  # if-nez v4, +21
                "e1000506"  # ushr-int/lit8 v0, v5, 6
                "38050700"  # if-eqz v5, +7
                "13010500"  # const/16 v1, 5
                "35100300"  # if-ge v0, v1, +3
                "0110"      # move v0, v1
                "e0010010"  # shl-int/lit8 v1, v0, 16
                "e0020008"  # shl-int/lit8 v2, v0, 8
                "b610"      # or-int/2addr v0, v1
                "b620"      # or-int/2addr v0, v2
                "150100ff"  # const/high16 v1, 0xff000000
                "b610"      # or-int/2addr v0, v1
                "0f00"      # return v0
                "12f0"      # const/4 v0, -1
                "0f00"      # return v0
            ),
        ),
        # Non-Xiaomi vendors do not set persist.vendor.sys.fp.vendor,
        # causing FingerprintServiceStubImpl.isFpHardwareDetected() to
        # return false even when FingerprintProvider/defaultHIDL is up.
        (
            "Lcom/android/server/biometrics/sensors/fingerprint/"
            "FingerprintServiceStubImpl;",
            "isFpHardwareDetected",
            b"\x12\x10\x0f\x00",
        ),
    ):
        cand = patch_jar_method_insns(patched, cls_desc, method, insns)
        if cand is not None:
            patched = cand
            changed = True
    if not changed:
        return
    with open(jar_path, "wb") as f:
        f.write(patched)
    fsops.rmrf(os.path.join(fw_dir, "oat", "arm64", "miui-services.*"))
    ctx.log("Patched miui-services.jar scene prop & backlight scaling")


def _patch_gpu_meminfo_bpf(ctx: PatchContext) -> None:
    # On < 5.4 kernels without BPF gpumem/gpuwork maps, libmeminfo's
    # ReadProcessGpuUsageKb aborts system_server during meminfo/crash
    # dumps and libgpuwork's GpuWork::initialize aborts gpuservice.
    lib64 = os.path.join(ctx.system_root(), "lib64")
    meminfo = os.path.join(lib64, "libmeminfo.so")
    if os.path.isfile(meminfo):
        for sym in (
            "_ZN7android7meminfo21ReadProcessGpuUsageKbEjjPm",
            "_ZN7android7meminfo19ReadGpuTotalUsageKbEPm",
            "_ZN7android7meminfo20ReadPerProcessGpuMemEPNSt3__113unordered_map"
            "IjmNS1_4hashIjEENS1_8equal_toIjEENS1_9allocatorINS1_4pair"
            "IKjmEEEEEE",
        ):
            patch_elf_symbol(ctx, meminfo, sym, "00008052c0035fd6")
    gpuwork = os.path.join(lib64, "libgpuwork.so")
    if os.path.isfile(gpuwork):
        patch_elf_symbol(
            ctx,
            gpuwork,
            "_ZN7android7gpuwork7GpuWork10initializeEv",
            "00008052c0035fd6",
        )


def after_rom_patches(ctx: PatchContext) -> None:
    if not ctx.is_android_at_least(16):
        return
    prepare_tethering_bpf_compat(ctx, _A16_BPF_HEXPATCHES)
    prepare_tethering_jar_compat(
        ctx,
        "javalib/service-connectivity.jar",
        "framework/service-connectivity_spinel.jar",
        "Landroid/net/connectivity/com/android/server/BpfNetMaps;",
        "isAtLeast25Q2",
    )
    _patch_persistent_data_block(ctx)
    _patch_camera_activity_scene_mode(ctx)
    _patch_gpu_meminfo_bpf(ctx)
    _patch_netd(ctx)
    _drop_hyper_bpfloader_reboot(ctx)
    _disable_boringssl_self_test(ctx)
    _allow_init_mounton_tethering(ctx)
    _label_patched_netbpfload(ctx)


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
