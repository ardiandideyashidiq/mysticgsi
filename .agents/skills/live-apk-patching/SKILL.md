---
name: live-apk-patching
description: >-
  Iteratively patch Android system/privileged APKs (smali dex-swap, zipalign,
  SELinux bind-mount, process restart, and screenshot verification) using
  `mysticgsi debug apk-patch`. Use when modifying system APKs live on a rooted
  device, writing declarative patch bundles, or customizing HyperOS
  Dynamic Island (`MIUISystemUIPlugin.apk`) geometry and multi-pill behavior.
---

# Live APK Patching & HyperOS UI Iteration

## 1. Automated Loop (`mysticgsi debug apk-patch`)

Prefer `uv run mysticgsi debug apk-patch` over manual `apktool` / `zipalign` /
`mount -o bind` commands:

```sh
uv run mysticgsi debug apk-patch \
    --work-dir /tmp/apk_work \
    --bundle /tmp/apk_work/patch.json \
    --dex classes3.dex \
    --build --deploy --wait 8 --unlock \
    --screencap /tmp/apk_work/screen.png
```

- **Dex-swap preserves signatures**: `build_dex_swap_apk` rebuilds via
  `apktool b` and swaps only `classes*.dex` into the original APK before
  `zipalign -p -f 4`, keeping original system/platform signatures intact.
- **Declarative bundles**: Put `target`, `oat_dir`, `process`, and `patches[]`
  in `patch.json` with `count: 1` assertions and `on_failure: "stop" | "skip"`.
  If a target file has `\r\n` endings, normalize to `\n` before matching.

## 2. Device & `screencap` Guardrails

- **Staged APK permissions**: `adb push` cannot overwrite a root-owned /
  `u:object_r:system_file:s0` bind-mounted file in `/data/local/tmp/`. Always
  `umount -l` the target and `rm -f` the staged APK before `adb push`, and
  bind-mount an empty directory over `oat/` so ART does not load stale `.odex`.
- **Never `pkill -f` in `adb shell`**: `pkill -f com.android.systemui` kills
  the `adb shell` process itself (`rc=143`); use `killall <process>`.
- **Wake before `screencap`**: `wm dismiss-keyguard` does not wake a sleeping
  panel. Run `input keyevent 224`, wait, dismiss keyguard, and allow ~6–10 s
  for SystemUI + plugins to reload before `screencap`.
- **Physical cutout blind spot**: `adb screencap` captures the framebuffer
  *under* the hardware notch. Always check `adb shell dumpsys display`
  (`DisplayCutout`) before sizing notch-covering UI.

## 3. HyperOS `MIUISystemUIPlugin.apk` Notes

- **Three visual layers**: `DynamicIslandAnimationDelegate$containerScheduleUpdate$1.getOutline`
  clips the container, `DynamicIslandBackgroundView.onDraw` draws the outer
  pill stroke (`drawable`), and `DynamicIslandBaseContentView.updateShadow`
  sets `MiShadowUtils.setMiShadow`. Changing only `getOutline` leaves the old
  pill border and shadow visible.
- **Multi-pill (`HasSmallIsland`) parity**: `DynamicIslandBaseContentView`
  uses separate `setBigIsland*HasSmallIsland` width/X setters when a secondary
  small island is active.
- **Smooth expand/collapse**: Keep `DynamicIslandAnimationDelegate.containerClipRadius()`
  cap aligned with the expanded card radius and switch out of the collapsed
  custom `Path` right above collapsed height so the spring interpolates
  smoothly without a split-second corner snap.
