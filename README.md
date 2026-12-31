# warsaw-gki-kernel

Rootless stealth GKI 6.6 kernel patch set and Google Official Kleaf CI build for **Redmi K90 Ultra (`warsaw` / SM8750)** running **MuneotOS (ColorOS 17 / Android 17)**.

## Stock Baseline
- Kernel release: `6.6.118-android15-8-g0908354dac1b-ab16143355-4k`
- AOSP `kernel/common` commit: `0908354dac1b8a65a215da1ca0c9c78dcd83014f` (`Thu Aug 20 09:40:32 UTC 2026`)
- Toolchain: Google Kleaf hermetic `clang-r510928` (`11368308`), `CONFIG_LTO_NONE=y`, `CONFIG_CFI_CLANG=y`, `kmi_symbol_list_strict_mode=True`
- Full KMI ABI preservation for all **604** stock Xiaomi/QCOM `.ko` vendor/system modules

## Patch Series (`patches/`)
1. `0001-bootconfig-cmdline-green-spoof.patch`: Native rootless verified-boot sanitization for `/proc/bootconfig` and `/proc/cmdline`, gated on `selinux_initialized()` so `first_stage_init` / `fs_mgr_avb` observes raw bootloader state while `second_stage_init` (`PropertyInit()`) and userspace observe locked green state natively. Zero dynamic kernel backdoors.
2. `0002-baseband-guard-stealth-lsm.patch`: Hardened, Kleaf-clean Baseband-Guard anti-wipe LSM (fixes upstream `IS_ERR` NULL-deref, SMP hashtable RCU/spinlock, `flask.h` Kbuild race, Clang 18 `-Wpointer-sign` / `SECSID_NULL` race, and bootconfig `slot_suffix`), hidden from `/sys/kernel/security/lsm` and `dmesg`.
3. `0003-f2fs-unicode-zerowidth-fix.patch`: Preserves `Default_Ignorable_Code_Point` bytes in `fs/unicode/utf8-norm.c` to block `/storage/emulated/0/Android/data/<pkg>\u200b` zero-width path enumeration while retaining legacy emoji compatibility via ignorable-only F2FS linear lookup fallback.
4. `0004-sanitize-ikconfig-stock-parity.patch`: Sanitizes embedded `/proc/config.gz` (`IKCONFIG`) to match stock `ab16143355` config 1:1.
5. `0005-allow-stock-system-dlkm-modules.patch`: Keeps standalone `boot.img` drop-in compatible with stock Google-signed `system_dlkm_a` protected GKI modules (`604/604` live modules loaded, `CONFIG_MODULE_SIG_PROTECT=y` and 0-diff `config.gz` preserved).
