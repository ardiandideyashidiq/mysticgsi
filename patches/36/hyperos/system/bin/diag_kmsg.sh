#!/system/bin/sh
# Mirror boot-relevant logcat lines into the kernel log (visible in
# pstore console-ramoops) so a userspace stall before adbd still
# leaves a trace. Filtered to keep the 256 KiB ring useful. init and
# boringssl lines are included: init command failures and the
# early-init BoringSSL self-test gate are otherwise invisible here.
logcat -v time -b all | grep --line-buffered -E \
  'init:|boringssl|vold|keystore|KeyMint|keymint|gatekeeper|apexd|zygote|surfaceflinger|SurfaceFlinger|hwservicemanager|servicemanager|checkpoint|installkey|fscrypt|netbpf|bpfloader|BootReceiver|boot_completed' \
  | while IFS= read -r line; do
      printf '%s\n' "$line" > /dev/kmsg
    done
