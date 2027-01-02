#!/usr/bin/env python3
"""
Post-build verification gate for warsaw GKI 6.6.118 custom kernel Image & System.map.
Verifies:
  1. ARM64 Image header magic.
  2. Exact stock /proc/version banner parity (6.6.118-android15-8-g0908354dac1b-ab16143355-4k).
  3. Embedded IKCONFIG (/proc/config.gz) parity with stock config (0 effective diff).
  4. Zero custom/Telegram/branding leaks in Image strings.
  5. Presence of all patch-series symbols in System.map (0001..0008: BBG, F2FS, HANS, oplus_sync, osvelte).
  6. Strict 9,116 / 9,116 KMI symvers parity (CRC, module, export type, namespace; 0 missing, 0 changed, 0 extra).
"""
import argparse
import difflib
import gzip
import re
import sys
from pathlib import Path

EXPECTED_BANNER = (
    "Linux version 6.6.118-android15-8-g0908354dac1b-ab16143355-4k "
    "(kleaf@build-host) "
    "(Android (11368308, +pgo, +bolt, +lto, +mlgo, based on r510928) "
    "clang version 18.0.0 "
    "(https://android.googlesource.com/toolchain/llvm-project "
    "477610d4d0d988e69dbc3fae4fe86bff3f07f2b5), LLD 18.0.0) "
    "#1 SMP PREEMPT Thu Aug 20 09:40:32 UTC 2026"
)

FORBIDDEN_IMAGE_SUBSTRINGS = [
    b"qdykernel",
    b"t.me/",
    b"muneot",
    b"maybe-dirty",
    b"-dirty",
]

REQUIRED_SYSTEM_MAP_SYMBOLS = [
    "lsm_selinux_ready",
    "lsm_selinux_policy_cookie",
    "lsm_selinux_cred_sids",
    "bbg_init",
    "bb_file_permission",
    "bb_file_ioctl",
    "bb_inode_setattr",
    "bb_bprm_set_creds",
    "utf8_has_ignorable",
    "hans_core_init",
    "hans_report",
    "oplus_sync_init",
    "osvelte_init",
]


EXPECTED_KMI_SYMBOL_COUNT = 9116


def parse_symvers(path: Path) -> tuple[dict[str, tuple[str, str, str, str]], list[str]]:
    """Parse Module.symvers / vmlinux.symvers -> ({symbol: (crc, mod, export_type, ns)}, parse_errors)."""
    syms: dict[str, tuple[str, str, str, str]] = {}
    parse_errors: list[str] = []
    for lineno, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        parts = raw.split("\t")
        if len(parts) < 4:
            parts = line.split()
        if len(parts) not in (4, 5):
            parse_errors.append(f"{path.name}:{lineno}: malformed row ({len(parts)} fields): {line!r}")
            continue
        crc = parts[0].strip().lower()
        name = parts[1].strip()
        mod = parts[2].strip()
        export_type = parts[3].strip()
        ns = parts[4].strip() if len(parts) == 5 else ""
        if name in syms:
            parse_errors.append(f"{path.name}:{lineno}: duplicate symbol {name!r}")
            continue
        syms[name] = (crc, mod, export_type, ns)
    return syms, parse_errors


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", required=True, type=Path)
    ap.add_argument("--system-map", required=True, type=Path)
    ap.add_argument("--stock-config", required=True, type=Path)
    ap.add_argument("--symvers", required=True, type=Path)
    ap.add_argument("--stock-symvers", required=True, type=Path)
    ap.add_argument("--out-config", required=True, type=Path)
    ap.add_argument("--out-report", required=True, type=Path)
    args = ap.parse_args()

    img = args.image.read_bytes()
    smap = args.system_map.read_text(encoding="utf-8", errors="replace")
    stock_cfg_lines = args.stock_config.read_text(encoding="utf-8").splitlines()

    errors = []
    report = []

    # 1. Check ARM64 Image magic (MZ + ARM\x64 at 0x38 per Linux arm64/booting.rst)
    if len(img) < 0x40 or img[:2] != b"MZ" or img[0x38:0x3C] != b"ARM\x64":
        errors.append(
            f"Invalid ARM64 Image magic: head={img[:4]!r} off38={img[0x38:0x3C]!r}"
        )
    report.append(f"Image size: {len(img)} bytes")

    # 2. Extract and check exact /proc/version banner
    m = re.search(rb"Linux version 6\.6\.[^\x00\n]+", img)
    if not m:
        errors.append("Failed to locate Linux version banner in Image")
        actual_banner = "<NOT FOUND>"
    else:
        actual_banner = m.group(0).decode("utf-8", "replace")
    report.append(f"Actual banner  : {actual_banner}")
    report.append(f"Expected banner: {EXPECTED_BANNER}")
    if actual_banner != EXPECTED_BANNER:
        errors.append(
            f"Banner mismatch!\n  actual  : {actual_banner}\n  expected: {EXPECTED_BANNER}"
        )

    # 3. Extract and check IKCFG_ST .. IKCFG_ED
    st = img.find(b"IKCFG_ST")
    ed = img.find(b"IKCFG_ED", st) if st >= 0 else -1
    if st < 0 or ed < 0:
        errors.append("IKCFG_ST..IKCFG_ED missing in Image")
    else:
        built_cfg_text = gzip.decompress(img[st + 8 : ed]).decode("utf-8", "replace")
        args.out_config.write_text(built_cfg_text, encoding="utf-8", newline="\n")
        built_lines = built_cfg_text.splitlines()
        leaks = [
            l for l in built_lines
            if (
                re.search(r"\bCONFIG_BBG\b|\bCONFIG_BBG_", l)
                or "baseband_guard" in l
                or "Baseband Security Guard" in l
            )
        ]
        if leaks:
            errors.append(f"IKCONFIG leaks custom symbols: {leaks}")
        if "CONFIG_LTO_NONE=y" not in built_lines:
            errors.append("Built config is missing CONFIG_LTO_NONE=y")
        diff = list(
            difflib.unified_diff(
                stock_cfg_lines,
                built_lines,
                fromfile="stock_6.6.118_ab16143355.config",
                tofile="built_config.txt",
                lineterm="",
            )
        )
        report.append(f"IKCONFIG diff lines vs stock: {len(diff)}")
        if diff:
            report.append("--- IKCONFIG DIFF (first 60 lines) ---")
            report.extend(diff[:60])
            # Fail if anything other than harmless compiler/pahole version metadata differs
            bad_diff = [
                d for d in diff
                if d.startswith(("+", "-"))
                and not d.startswith(("+++", "---"))
                and not any(
                    allow in d
                    for allow in ("CONFIG_PAHOLE_VERSION", "CONFIG_AS_VERSION", "CONFIG_LD_VERSION", "CONFIG_LLD_VERSION", "# Linux/arm64")
                )
            ]
            if bad_diff:
                errors.append(f"Unexpected IKCONFIG diff vs stock: {bad_diff[:20]}")

    # 4. Forbidden strings check
    img_lower = img.lower()
    for pat in FORBIDDEN_IMAGE_SUBSTRINGS:
        if pat in img_lower:
            errors.append(f"Forbidden substring found in Image: {pat!r}")

    # 5. Required symbols in System.map
    smap_syms = {
        parts[2]
        for line in smap.splitlines()
        if len(parts := line.split()) >= 3
    }
    missing = [s for s in REQUIRED_SYSTEM_MAP_SYMBOLS if s not in smap_syms]
    report.append(f"Required patch symbols present: {len(REQUIRED_SYSTEM_MAP_SYMBOLS) - len(missing)}/{len(REQUIRED_SYSTEM_MAP_SYMBOLS)}")
    if missing:
        errors.append(f"Missing expected symbols in System.map: {missing}")

    # 6. Strict 9,116-symbol KMI metadata parity gate vs stock vmlinux.symvers
    if not args.symvers.is_file() or not args.stock_symvers.is_file():
        errors.append(
            f"Symvers file missing: built={args.symvers.is_file()} stock={args.stock_symvers.is_file()}"
        )
    else:
        stock_syms, stock_parse_errs = parse_symvers(args.stock_symvers)
        built_syms, built_parse_errs = parse_symvers(args.symvers)
        for pe in (stock_parse_errs + built_parse_errs)[:20]:
            errors.append(f"Symvers parse error: {pe}")
        if len(stock_syms) != EXPECTED_KMI_SYMBOL_COUNT:
            errors.append(
                f"Stock symvers baseline cardinality mismatch: got={len(stock_syms)} expected={EXPECTED_KMI_SYMBOL_COUNT}"
            )
        if len(built_syms) != EXPECTED_KMI_SYMBOL_COUNT:
            errors.append(
                f"Built symvers cardinality mismatch: got={len(built_syms)} expected={EXPECTED_KMI_SYMBOL_COUNT}"
            )
        missing_kmi = sorted(s for s in stock_syms if s not in built_syms)
        changed_kmi = sorted(
            (s, stock_syms[s], built_syms[s])
            for s in stock_syms
            if s in built_syms and stock_syms[s] != built_syms[s]
        )
        extra_kmi = sorted(s for s in built_syms if s not in stock_syms)
        report.append(
            f"KMI symvers parity: stock={len(stock_syms)} built={len(built_syms)} "
            f"missing={len(missing_kmi)} changed={len(changed_kmi)} extra={len(extra_kmi)}"
        )
        if missing_kmi:
            errors.append(
                f"KMI regression: {len(missing_kmi)} stock symbols missing (first 20): {missing_kmi[:20]}"
            )
        if changed_kmi:
            sample = [f"{s}: stock={sc} built={bc}" for s, sc, bc in changed_kmi[:20]]
            errors.append(
                f"KMI metadata/CRC regression: {len(changed_kmi)} symbols changed (first 20): {sample}"
            )
        if extra_kmi:
            errors.append(
                f"KMI regression: {len(extra_kmi)} extra exported symbols (first 20): {extra_kmi[:20]}"
            )

    if errors:
        report.append("STATUS: FAILED")
        report.extend([f"ERROR: {e}" for e in errors])
    else:
        report.append("STATUS: PASSED")

    report_text = "\n".join(report) + "\n"
    args.out_report.write_text(report_text, encoding="utf-8", newline="\n")
    print(report_text)
    if errors:
        sys.exit(1)


if __name__ == "__main__":
    main()
