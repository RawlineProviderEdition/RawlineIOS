#!/usr/bin/env python3
"""Validate a device-only iOS XCFramework before trusting it from cache or after building.

Rejects simulator/x86_64 slices, non-arm64 architectures, missing framework metadata/binaries, misaligned
dynamic Mach-O tables, missing exported symbols, or missing generated headers. Validates actual Mach-O
architectures and platform load commands for dynamic binaries and static archive members, rather than
trusting only the XCFramework plist. Static archives such as RawlineCore's static framework binary are
checked as non-empty archives without an executable-bit check.
"""
import argparse
import os
import plistlib
import shutil
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_macho_align import misaligned  # noqa: E402

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
CPU_TYPE_ARM64 = 0x0100000C
LC_BUILD_VERSION = 0x32
LC_VERSION_MIN_MACOSX = 0x24
LC_VERSION_MIN_IPHONEOS = 0x25
LC_VERSION_MIN_TVOS = 0x2F
LC_VERSION_MIN_WATCHOS = 0x30
PLATFORM_IOS = 2


def fail(message: str) -> None:
    raise SystemExit(f"validate_xcframework: {message}")


def load_plist(path: Path):
    try:
        with path.open("rb") as handle:
            return plistlib.load(handle)
    except Exception as exc:  # noqa: BLE001
        fail(f"{path}: cannot parse plist: {exc}")


def unwrap_fat(data: bytes, label: str) -> bytes:
    """Returns the single arm64 slice from a thin/fat Mach-O wrapper; rejects multi-arch wrappers."""
    if len(data) < 8:
        return data
    if data[:4] == b"\xca\xfe\xba\xbe":
        endian, is64 = ">", False
    elif data[:4] == b"\xca\xfe\xba\xbf":
        endian, is64 = ">", True
    elif data[:4] == b"\xbe\xba\xfe\xca":
        endian, is64 = "<", False
    elif data[:4] == b"\xbf\xba\xfe\xca":
        endian, is64 = "<", True
    else:
        return data
    nfat = struct.unpack_from(endian + "I", data, 4)[0]
    if nfat != 1:
        fail(f"{label}: expected exactly one arm64 slice, found fat file with {nfat} slices")
    header_size = 32 if is64 else 20
    if len(data) < 8 + header_size:
        fail(f"{label}: truncated fat header")
    if is64:
        cputype, _, offset, size, _, _ = struct.unpack_from(endian + "IIQQII", data, 8)
    else:
        cputype, _, offset, size, _ = struct.unpack_from(endian + "IIIII", data, 8)
    if cputype != CPU_TYPE_ARM64:
        fail(f"{label}: fat slice is not arm64 (cputype {cputype:#x})")
    if size == 0 or offset + size > len(data):
        fail(f"{label}: fat slice is out of bounds")
    return data[offset:offset + size]


def validate_macho(data: bytes, label: str) -> bool:
    """Checks a thin 64-bit little-endian Mach-O. Returns whether an explicit iOS platform marker exists."""
    if len(data) < 32:
        fail(f"{label}: truncated Mach-O")
    magic, cputype, _, _, ncmds, sizeofcmds, _ = struct.unpack_from("<IIIIIII", data, 0)
    if magic != MH_MAGIC_64:
        fail(f"{label}: expected a thin 64-bit little-endian Mach-O")
    if cputype != CPU_TYPE_ARM64:
        fail(f"{label}: expected arm64 Mach-O, got cputype {cputype:#x}")
    end = 32 + sizeofcmds
    if end > len(data):
        fail(f"{label}: truncated Mach-O load commands")
    offset = 32
    saw_ios = False
    for _ in range(ncmds):
        if offset + 8 > end:
            fail(f"{label}: truncated Mach-O load command")
        cmd, cmdsize = struct.unpack_from("<II", data, offset)
        if cmdsize < 8 or offset + cmdsize > end:
            fail(f"{label}: invalid Mach-O load command size")
        if cmd == LC_BUILD_VERSION:
            if cmdsize < 24:
                fail(f"{label}: truncated LC_BUILD_VERSION")
            platform = struct.unpack_from("<I", data, offset + 8)[0]
            if platform != PLATFORM_IOS:
                fail(f"{label}: expected iOS platform, got platform {platform}")
            saw_ios = True
        elif cmd == LC_VERSION_MIN_IPHONEOS:
            if cmdsize < 16:
                fail(f"{label}: truncated LC_VERSION_MIN_IPHONEOS")
            saw_ios = True
        elif cmd in (LC_VERSION_MIN_MACOSX, LC_VERSION_MIN_TVOS, LC_VERSION_MIN_WATCHOS):
            fail(f"{label}: non-iOS platform load command {cmd:#x}")
        offset += cmdsize
    if offset != end:
        fail(f"{label}: Mach-O load command size mismatch")
    return saw_ios


def validate_archive(data: bytes, label: str) -> None:
    """Validates a thin ar archive containing only arm64 iOS Mach-O objects (plus symbol tables)."""
    if data[:8] != b"!<arch>\n":
        fail(f"{label}: not an ar archive")
    offset = 8
    macho_members = 0
    ios_members = 0
    while offset < len(data):
        if offset + 60 > len(data):
            fail(f"{label}: truncated archive member header")
        header = data[offset:offset + 60]
        if header[58:60] != b"`\n":
            fail(f"{label}: invalid archive member header")
        raw_name = header[:16].decode("ascii", errors="replace").rstrip()
        try:
            size = int(header[48:58].decode("ascii", errors="replace").strip())
        except ValueError:
            fail(f"{label}: invalid archive member size")
        if size < 0:
            fail(f"{label}: negative archive member size")
        offset += 60
        if offset + size > len(data):
            fail(f"{label}: truncated archive member")
        member = data[offset:offset + size]
        offset += size
        if offset & 1:
            if offset >= len(data):
                fail(f"{label}: missing archive member padding")
            offset += 1

        if raw_name in ("/", "//", "/SYM64/"):
            continue
        name = raw_name
        payload = member
        if name.startswith("#1/"):
            try:
                name_len = int(name[3:])
            except ValueError:
                fail(f"{label}: invalid BSD archive member name")
            if name_len > len(member):
                fail(f"{label}: truncated BSD archive member name")
            name = member[:name_len].rstrip(b"\0").decode("utf-8", errors="replace")
            payload = member[name_len:]
        elif name.endswith("/"):
            name = name[:-1]
        if name in ("/", "//", "/SYM64/") or name.startswith(("__.SYMDEF", "__.GOSYMDEF")):
            continue
        payload = unwrap_fat(payload, f"{label}({name})")
        try:
            is_macho = len(payload) >= 4 and struct.unpack_from("<I", payload, 0)[0] == MH_MAGIC_64
        except struct.error:
            is_macho = False
        if not is_macho:
            fail(f"{label}: unexpected non-Mach-O archive member {name!r}")
        macho_members += 1
        if validate_macho(payload, f"{label}({name})"):
            ios_members += 1
    if macho_members == 0:
        fail(f"{label}: archive contains no Mach-O objects")
    if ios_members == 0:
        fail(f"{label}: archive has no explicit iOS platform Mach-O object")


def validate_with_lipo(binary: Path) -> None:
    if not shutil.which("lipo"):
        return
    result = subprocess.run(["lipo", "-archs", str(binary)], text=True, capture_output=True)
    if result.returncode != 0:
        fail(f"{binary}: lipo failed: {result.stderr.strip()}")
    archs = result.stdout.split()
    if archs != ["arm64"]:
        fail(f"{binary}: lipo reports architectures {archs!r}, expected only arm64")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("path")
    parser.add_argument("--nm-symbol", action="append", default=[])
    parser.add_argument("--header-symbol", action="append", default=[])
    args = parser.parse_args()

    root = Path(args.path)
    if not root.is_dir() or root.suffix != ".xcframework":
        fail(f"{root}: not an .xcframework directory")
    info = load_plist(root / "Info.plist")
    libraries = info.get("AvailableLibraries")
    if not isinstance(libraries, list) or len(libraries) != 1:
        fail(f"{root}: expected exactly one device library, got {libraries!r}")

    lib = libraries[0]
    platform = lib.get("SupportedPlatform")
    variant = lib.get("SupportedPlatformVariant")
    archs = lib.get("SupportedArchitectures")
    identifier = lib.get("LibraryIdentifier")
    if platform != "ios":
        fail(f"{root}: expected SupportedPlatform=ios, got {platform!r}")
    if variant:
        fail(f"{root}: simulator/variant slice is not allowed (SupportedPlatformVariant={variant!r})")
    if archs != ["arm64"]:
        fail(f"{root}: expected only arm64, got {archs!r}")
    expected_id = "ios-arm64"
    if identifier != expected_id:
        fail(f"{root}: expected LibraryIdentifier={expected_id}, got {identifier!r}")

    library_path = lib.get("LibraryPath")
    if not isinstance(library_path, str) or not library_path.endswith(".framework"):
        fail(f"{root}: invalid LibraryPath {library_path!r}")
    framework_dir = root / identifier / library_path
    if not framework_dir.is_dir():
        fail(f"{root}: missing framework directory {framework_dir}")

    # Dynamic Rust/Aivpn frameworks carry our Info.plist; gomobile's static framework uses a versioned
    # bundle with an empty/absent root Info.plist. The outer plist and the Mach-O load commands are both
    # checked; the binary itself must also confirm arm64 + iOS.
    fw_info_path = framework_dir / "Info.plist"
    executable = None
    if fw_info_path.is_file():
        fw_info = load_plist(fw_info_path)
        platforms = fw_info.get("CFBundleSupportedPlatforms") or []
        if platforms and ("iPhoneOS" not in platforms or "iPhoneSimulator" in platforms):
            fail(f"{root}: expected iPhoneOS only, got {platforms!r}")
        if isinstance(fw_info.get("CFBundleExecutable"), str):
            executable = fw_info["CFBundleExecutable"]
    framework_name = framework_dir.stem
    if not executable:
        executable = framework_name

    binary_path = lib.get("BinaryPath")
    if isinstance(binary_path, str) and binary_path:
        binary = root / identifier / binary_path
    elif (framework_dir / executable).is_file():
        binary = framework_dir / executable
    else:
        binary = framework_dir / framework_name
    if not binary.is_file():
        # gomobile keeps the real binary under Versions/Current or Versions/A.
        candidates = [p for p in framework_dir.rglob(framework_name) if p.is_file()]
        if len(candidates) != 1:
            fail(f"{root}: missing framework binary {binary}")
        binary = candidates[0]
    if binary.stat().st_size == 0:
        fail(f"{root}: empty framework binary {binary}")
    data = binary.read_bytes()
    payload = unwrap_fat(data, str(binary))
    if payload.startswith(b"!<arch>\n"):
        is_static_archive = True
        validate_archive(payload, str(binary))
        if args.nm_symbol:
            fail(f"{root}: --nm-symbol requires a dynamic Mach-O framework, got static archive")
    elif payload.startswith(b"!<thin>\n"):
        fail(f"{root}: thin archives are not allowed: {binary}")
    else:
        is_static_archive = False
        if not os.access(binary, os.X_OK):
            fail(f"{root}: dynamic framework binary is not executable: {binary}")
        if not validate_macho(payload, str(binary)):
            fail(f"{root}: missing explicit iOS platform load command: {binary}")
        try:
            if misaligned(str(binary)):
                fail(f"{root}: Mach-O symbol/string tables are not 8-byte aligned: {binary}")
        except SystemExit as exc:
            fail(str(exc))
        except Exception as exc:  # noqa: BLE001
            fail(f"{root}: cannot validate Mach-O {binary}: {exc}")
    validate_with_lipo(binary)

    headers_dir = framework_dir / "Headers"
    headers = []
    if headers_dir.is_dir():
        headers = list(headers_dir.rglob("*.h"))
    if not headers:
        headers = [p for p in framework_dir.rglob("*.h")]
    for symbol in args.header_symbol:
        if not any(symbol in header.read_text(encoding="utf-8", errors="replace") for header in headers):
            fail(f"{root}: header symbol {symbol!r} not found in headers")

    if args.nm_symbol:
        if not shutil.which("nm"):
            fail(f"{root}: nm is required to validate exported symbols")
        result = subprocess.run(["nm", "-gU", str(binary)], text=True, capture_output=True)
        if result.returncode != 0:
            fail(f"{root}: nm failed: {result.stderr.strip()}")
        exported = {line.split()[-1] for line in result.stdout.splitlines() if line.strip()}
        for symbol in args.nm_symbol:
            if symbol not in exported:
                fail(f"{root}: exported symbol {symbol!r} missing")

    kind = "static archive" if is_static_archive else "dynamic Mach-O"
    print(f"validated {root.name}: ios-arm64 (iPhoneOS, arm64, {kind})")


if __name__ == "__main__":
    main()
