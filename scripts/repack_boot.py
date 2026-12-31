#!/usr/bin/env python3
"""
Repack a Kleaf-built uncompressed ARM64 `Image` into a Redmi K90 Ultra (warsaw)
Android Boot Image v4 (`boot.img`, 96 MiB = 100,663,296 bytes, zero ramdisk)
with a clean AVB hash footer matching stock partition geometry.
"""
import argparse
import os
import struct
import subprocess
import sys
from pathlib import Path

BOOT_PARTITION_SIZE = 100_663_296  # 96 MiB (exact Redmi K90 Ultra boot_a/boot_b)
PAGE_SIZE = 4096
BOOT_HDR_V4_SIZE = 1584


def align_up(val: int, align: int) -> int:
    return ((val + align - 1) // align) * align


def build_v4_boot_img(image_path: Path, out_path: Path, os_version: int = 0) -> int:
    kernel = image_path.read_bytes()
    if len(kernel) < 0x40 or kernel[:2] != b"MZ" or kernel[0x38:0x3C] != b"ARM\x64":
        raise ValueError(
            f"{image_path} does not look like an uncompressed ARM64 Image "
            f"(magic0={kernel[:4]!r}, magic38={kernel[0x38:0x3C]!r})"
        )
    if len(kernel) > BOOT_PARTITION_SIZE - 1024 * 1024:
        raise ValueError(f"Kernel Image too large ({len(kernel)} B)")

    # boot_img_hdr_v4 layout (1584 bytes):
    #   0..7    magic[8]        = "ANDROID!"
    #   8..11   kernel_size     = len(kernel)
    #  12..15   ramdisk_size    = 0
    #  16..19   os_version      = 0 (matches stock warsaw boot.img)
    #  20..23   header_size     = 1584
    #  24..39   reserved[4]     = 0
    #  40..43   header_version  = 4
    #  44..1579 cmdline[1536]   = 0
    # 1580..1583 signature_size = 0
    hdr = struct.pack(
        "<8sIIII4II1536sI",
        b"ANDROID!",
        len(kernel),
        0,
        os_version,
        BOOT_HDR_V4_SIZE,
        0, 0, 0, 0,
        4,
        b"",
        0,
    )
    assert len(hdr) == BOOT_HDR_V4_SIZE

    hdr_page = hdr + b"\x00" * (PAGE_SIZE - len(hdr))
    k_padded_len = align_up(len(kernel), PAGE_SIZE)
    k_pad = b"\x00" * (k_padded_len - len(kernel))

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("wb") as f:
        f.write(hdr_page)
        f.write(kernel)
        f.write(k_pad)

    return PAGE_SIZE + k_padded_len


def add_avb_footer(out_path: Path, avbtool: Path) -> None:
    cmd = [
        sys.executable,
        str(avbtool),
        "add_hash_footer",
        "--image", str(out_path),
        "--partition_size", str(BOOT_PARTITION_SIZE),
        "--partition_name", "boot",
        "--prop", "com.android.build.boot.os_version:15",
        "--prop", "com.android.build.boot.security_patch:2026-09-01",
        "--prop", "com.android.build.boot.fingerprint:Redmi/warsaw/warsaw:15/AQ3A.250226.002/OS4.0.5.1.XHPCN:user/release-keys",
    ]
    subprocess.run(cmd, check=True)


def main() -> None:
    ap = argparse.ArgumentParser(description="Repack warsaw GKI 6.6 boot.img v4")
    ap.add_argument("--image", required=True, type=Path, help="Path to uncompressed ARM64 Image")
    ap.add_argument("--out", required=True, type=Path, help="Output boot.img path")
    ap.add_argument(
        "--avbtool",
        type=Path,
        default=Path("/mnt/e/museeee/warsaw-coloros-port/scripts/avbtool.py"),
        help="Path to avbtool.py (optional; skips footer if absent and --no-avb)",
    )
    ap.add_argument("--no-avb", action="store_true", help="Skip AVB hash footer")
    args = ap.parse_args()

    raw_size = build_v4_boot_img(args.image, args.out)
    print(f"Wrote v4 boot.img payload: {raw_size} bytes (kernel={args.image.stat().st_size} B)")

    if not args.no_avb:
        if not args.avbtool.exists():
            raise FileNotFoundError(f"avbtool.py not found at {args.avbtool}")
        add_avb_footer(args.out, args.avbtool)
        final_size = args.out.stat().st_size
        assert final_size == BOOT_PARTITION_SIZE, f"Expected {BOOT_PARTITION_SIZE}, got {final_size}"
        print(f"Added AVB hash footer: final size = {final_size} bytes")


if __name__ == "__main__":
    main()
