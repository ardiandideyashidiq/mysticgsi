---
name: gsi-boot-debugging
description: >-
  Diagnose MysticGSI bootloops, early-boot hangs, fastboot super resize
  failures, and legacy-kernel (< 5.4) netbpfload/SELinux issues. Use when
  flashing or debugging a built GSI on a target device, analyzing pstore or
  logcat boot logs, or adjusting EROFS image compression to fit super.
---

# MysticGSI Boot Debugging & Legacy-Kernel Bring-up

## 1. Partition Sizing (`Not enough space to resize partition`)

If `fastboot flash system <img.img>` fails to resize `system_a` in `super`:

1. Switch to EROFS with `--format lz4hc` (significantly smaller than `ext4` or
   `lz4`, e.g. ~4.3 GiB vs ~6.5–6.9 GiB):
   ```sh
   uv run mysticgsi repatch <name> --format lz4hc
   ```
   `--format` on `repatch` / `rebuild` persists the new format in
   `tmp/gsilist.json` for subsequent runs.
2. Omit `--compress` during fastboot iteration—only the `.img` is needed.
   Remove any stale `.zip` in `out/<name>/` once switching to zip-less runs.

## 2. Triage by Boot Stage

Determine how far the device boots before picking a log source:

1. **Check host USB state** (`adb devices -l`, `lsusb`):
   - **No USB device enumerates**: hang is before `adbd`/USB gadget init.
     `--adb-insecure` will not help here.
   - **ADB enumerates (`device`)**: pull live state and full logcat:
     ```sh
     adb shell 'getprop sys.boot_completed; getprop init.svc.zygote; getprop init.svc.surfaceflinger; getprop init.svc.system_server; getprop init.svc.netd'
     adb logcat -d -b all > /tmp/gsi-boot-logcat.txt
     ```
2. **Pulling `pstore` from recovery** (when GSI never reaches ADB):
   - **Do not** suggest decrypting `/data` or pulling `/data/boot_lc_main.txt`
     when the GSI never reaches `vold`/userspace.
   - Wait long enough on splash (~2–5 min) for `khungtaskd` / panic to
     finalize `ramoops` before forcing fastboot, then boot recovery (`fastboot
     boot twrp.img`) and pull `/sys/fs/pstore/console-ramoops-0` and
     `pmsg-ramoops-0` immediately (sitting in recovery wraps/overwrites
     `pstore`).
   - **Verify log origin before diagnosing**: confirm `init` second-stage /
     `apexd` / `servicemanager` markers are present and `u:r:recovery:s0` is
     absent.

## 3. Legacy Kernel (< 5.4) Tethering APEX (`netbpfload`) Checklist

When bind-mounting a patched `netbpfload` / `libnetd_updatable.so` over
`/apex/com.android.tethering/...` on kernels lacking BTF/5.4+ BPF:

1. **SELinux `mounton` policy** (`plat_sepolicy.cil`): allow `init` `mounton`
   on both `bpfloader_exec` and `system_lib_file`.
2. **File context** (`plat_file_contexts`): label the staged `netbpfload`
   binary as `bpfloader_exec` (not `system_file`).
3. **Exit-0 on load failure**: bypassing the kernel version gate alone is
   insufficient if `netbpfload` exits nonzero on program load or platform
   loader failures (which triggers `bpfloader-failed` reboots); patch the
   failure epilogue/critical-failure path to exit `0`.
4. **Clean init `.rc`**: do not leave temporary `exec_start diag_bpf` runs in
   `.rc` files after debugging—they pollute pinned BPF state.

## 4. `system_server` Restart Loop on Bootanim

If `zygote` and `surfaceflinger` are `running` but bootanim never finishes:

1. Check if `system_server` PIDs are rotating in `logcat` and inspect the
   last `SystemServerTiming` / `Watchdog` stack before death (e.g.,
   `StartNetworkManagementService` blocking on `connectNativeNetdService`).
2. Cross-check `init.svc.netd` and `pidof netd` / `E netd` in `logcat`.
