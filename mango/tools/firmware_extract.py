"""Generic firmware container extraction for U-Boot uImage / LZMA / CPIO / SquashFS.

Some camera firmware (for example D-Link DCS-930L 1.15.04) stores an LZMA
uImage kernel whose decompressed image contains a second LZMA-compressed
initramfs CPIO archive.  This module exposes a small, dependency-free
extractor for that pattern and keeps a manifest of every step.

Some router firmware (for example TP-Link TL-WR841N V14) wraps a kernel and a
SquashFS 4.0 root filesystem (xz) behind a vendor header.  SquashFS is not
decoded in-process; when an embedded SquashFS superblock is found this module
invokes the external ``unsquashfs`` tool with the exact image offset and
records the command result in the manifest.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import os
import stat
import struct
import subprocess
from pathlib import Path


UIMAGE_MAGIC = b"\x27\x05\x19\x56"  # big-endian 0x27051956
CPIO_MAGICS = (b"070701", b"070702")
SQUASHFS_MAGICS = {b"hsqs": "<", b"sqsh": ">"}  # v4.0 little / big endian
SQUASHFS_COMPRESSORS = {1: "gzip", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4", 6: "zstd"}
SQUASHFS_HEADER_SIZE = 96


class ExtractionError(RuntimeError):
    pass


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def parse_squashfs_header(data, offset=0):
    """Parse a SquashFS 4.0 superblock and reject implausible candidates."""
    if offset < 0 or offset + SQUASHFS_HEADER_SIZE > len(data):
        raise ExtractionError("truncated SquashFS superblock")
    magic = data[offset:offset + 4]
    if magic not in SQUASHFS_MAGICS:
        raise ExtractionError("not a SquashFS 4.0 superblock")
    endian = SQUASHFS_MAGICS[magic]
    (magic_value, inodes, mkfs_time, block_size, fragments,
     compression, block_log, flags, no_ids, major, minor,
     root_inode, bytes_used, id_table_start, xattr_id_table_start,
     inode_table_start, directory_table_start, fragment_table_start,
     lookup_table_start) = struct.unpack_from(endian + "5I6H8Q", data, offset)
    del magic_value
    if major != 4:
        raise ExtractionError(f"unsupported SquashFS major version {major}")
    if compression not in SQUASHFS_COMPRESSORS:
        raise ExtractionError(f"unsupported SquashFS compression id {compression}")
    if block_size == 0 or (block_size & (block_size - 1)) or not 4096 <= block_size <= 1 << 20:
        raise ExtractionError("invalid SquashFS block size")
    if bytes_used < SQUASHFS_HEADER_SIZE or offset + bytes_used > len(data):
        raise ExtractionError("SquashFS bytes_used exceeds image bounds")
    return {
        "offset": offset,
        "endianness": "little" if endian == "<" else "big",
        "magic": magic.decode("latin-1"),
        "inodes": inodes,
        "mkfs_time": mkfs_time,
        "block_size": block_size,
        "fragments": fragments,
        "compression": compression,
        "compression_name": SQUASHFS_COMPRESSORS[compression],
        "block_log": block_log,
        "flags": flags,
        "no_ids": no_ids,
        "major": major,
        "minor": minor,
        "root_inode": root_inode,
        "bytes_used": bytes_used,
        "id_table_start": id_table_start,
        "xattr_id_table_start": xattr_id_table_start,
        "inode_table_start": inode_table_start,
        "directory_table_start": directory_table_start,
        "fragment_table_start": fragment_table_start,
        "lookup_table_start": lookup_table_start,
    }


def find_squashfs_headers(data, max_candidates=8, start=0):
    """Return plausible SquashFS superblocks found at any image offset."""
    found = []
    position = start
    while len(found) < max_candidates:
        offsets = [pos for pos in (data.find(magic, position) for magic in SQUASHFS_MAGICS)
                   if pos >= 0]
        if not offsets:
            break
        pos = min(offsets)
        position = pos + 1
        try:
            found.append(parse_squashfs_header(data, pos))
        except ExtractionError:
            continue
    return found


def detect_vendor_header(data):
    """Recognise a few common non-standard prefixes without decoding them."""
    if len(data) >= 13 and data[:4] == b"\x03\x00\x00\x00" and \
            data[4:13].rstrip(b"\x00") == b"ver. 2.0":
        return {"kind": "vendor-header", "format": "tplink",
                "magic": "ver. 2.0", "note": "TP-Link header before embedded kernel/rootfs"}
    return None


def extract_squashfs(image_path, output, offset, header, tool=None, runner=None):
    """Extract one embedded SquashFS filesystem with the external unsquashfs tool."""
    output = Path(output)
    # unsquashfs creates the destination directory itself and refuses to run
    # when it already exists.  Do not pre-create it here.
    output.parent.mkdir(parents=True, exist_ok=True)
    tool = tool or os.environ.get("UNSQUASHFS") or "unsquashfs"
    command = [str(tool), "-o", str(int(offset)), "-d", str(output), str(image_path)]
    try:
        if runner is None:
            proc = subprocess.run(command, capture_output=True, text=True, timeout=600)
        else:
            proc = runner(command)
    except FileNotFoundError:
        raise ExtractionError(
            f"{tool} not found; install squashfs-tools to extract embedded SquashFS") from None
    except subprocess.TimeoutExpired:
        raise ExtractionError("unsquashfs timed out") from None
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[-400:]
        raise ExtractionError(f"unsquashfs failed with exit code {proc.returncode}: {detail}")
    entries = []
    for path in sorted(output.rglob("*")):
        rel = path.relative_to(output).as_posix()
        if path.is_symlink():
            try:
                target = os.readlink(path)
            except OSError:
                target = ""
            entries.append({"path": rel, "type": "symlink", "target": target})
        elif path.is_dir():
            entries.append({"path": rel, "type": "dir"})
        elif path.is_file():
            entries.append({"path": rel, "type": "file", "size": path.stat().st_size,
                            "sha256": sha256_file(path)})
    return {"entries": len(entries), "files": entries, "tool": str(tool),
            "compression": header.get("compression_name"),
            "endianness": header.get("endianness"),
            "inodes": header.get("inodes"), "bytes_used": header.get("bytes_used")}


def parse_uimage_header(data, offset=0):
    if offset < 0 or offset + 64 > len(data) or data[offset:offset + 4] != UIMAGE_MAGIC:
        raise ExtractionError("not a U-Boot uImage header")
    magic, hcrc, timestamp, size, load, entry, dcrc = struct.unpack_from(">7I", data, offset)
    os_id, arch, image_type, compression = struct.unpack_from(">4B", data, offset + 28)
    name = data[offset + 32:offset + 64].split(b"\x00", 1)[0].decode("latin-1", "replace")
    if offset + 64 + size > len(data) or size <= 0:
        raise ExtractionError("uImage payload exceeds file bounds")
    return {"offset": offset, "header_size": 64, "payload_offset": offset + 64,
            "size": size, "load": load, "entry": entry, "os": os_id, "arch": arch,
            "image_type": image_type, "compression": compression, "name": name}


def iter_uimages(data):
    start = 0
    while True:
        pos = data.find(UIMAGE_MAGIC, start)
        if pos < 0:
            return
        try:
            yield parse_uimage_header(data, pos)
        except ExtractionError:
            pass
        start = pos + 4


def decompress_uimage_payload(payload, compression):
    if compression == 0:
        return payload
    try:
        if compression == 1:
            import gzip
            return gzip.decompress(payload)
        if compression == 2:
            import bz2
            return bz2.decompress(payload)
        if compression == 3:
            return lzma.decompress(payload, format=lzma.FORMAT_ALONE)
    except Exception as exc:
        raise ExtractionError(f"uImage decompression failed: {type(exc).__name__}: {exc}") from None
    raise ExtractionError(f"unsupported uImage compression type {compression}")


def extract_uimage_payload(data, header):
    payload = data[header["payload_offset"]:header["payload_offset"] + header["size"]]
    return decompress_uimage_payload(payload, header["compression"])


def _cpio_int(header, index):
    return int(header[6 + index * 8:6 + (index + 1) * 8], 16)


def find_cpio_offsets(data):
    offsets = []
    start = 0
    while True:
        pos = min((data.find(magic, start) for magic in CPIO_MAGICS if data.find(magic, start) >= 0),
                  default=-1)
        if pos < 0 or pos + 110 > len(data):
            return offsets
        try:
            header = data[pos:pos + 110]
            namesize = _cpio_int(header, 11)
            if 1 <= namesize <= 256:
                name = data[pos + 110:pos + 110 + namesize - 1]
                if name and b"/" not in name[:1] or name.startswith(b"/"):
                    offsets.append(pos)
        except Exception:
            pass
        start = pos + 1


def iter_cpio(data, offset=0):
    """Yield newc CPIO entries with path traversal checks applied by callers."""
    pos = offset
    while pos + 110 <= len(data) and data[pos:pos + 6] in CPIO_MAGICS:
        header = data[pos:pos + 110]
        values = [_cpio_int(header, i) for i in range(13)]
        mode = values[1]
        filesize = values[6]
        namesize = values[11]
        if namesize < 1 or pos + 110 + namesize > len(data):
            raise ExtractionError("truncated CPIO name")
        name = data[pos + 110:pos + 110 + namesize - 1].decode("utf-8", "replace")
        pos = (pos + 110 + namesize + 3) & ~3
        if filesize > len(data) - pos:
            raise ExtractionError("truncated CPIO payload")
        payload = data[pos:pos + filesize]
        pos = (pos + filesize + 3) & ~3
        if name == "TRAILER!!!":
            break
        yield {"name": name, "mode": mode, "size": filesize, "data": payload}


def _safe_relative(name):
    value = name.lstrip("/")
    if not value:
        raise ExtractionError("empty CPIO path")
    rel = Path(value)
    if rel.is_absolute() or ".." in rel.parts:
        raise ExtractionError(f"unsafe CPIO path: {name!r}")
    return rel


def extract_cpio(data, output, offset=0):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    extracted, skipped = [], []
    for entry in iter_cpio(data, offset):
        try:
            rel = _safe_relative(entry["name"])
        except ExtractionError:
            skipped.append(entry["name"])
            continue
        target = output / rel
        mode = entry["mode"]
        try:
            if stat.S_ISDIR(mode):
                target.mkdir(parents=True, exist_ok=True)
            elif stat.S_ISLNK(mode):
                target.parent.mkdir(parents=True, exist_ok=True)
                link = entry["data"].rstrip(b"\x00").decode("utf-8", "replace")
                if Path(link).is_absolute() or ".." in Path(link).parts:
                    skipped.append(entry["name"])
                    continue
                if target.exists() or target.is_symlink():
                    target.unlink()
                target.symlink_to(link)
                extracted.append({"path": str(rel), "type": "symlink", "target": link})
            elif stat.S_ISREG(mode):
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(entry["data"])
                os.chmod(target, stat.S_IMODE(mode) | 0o600)
                extracted.append({"path": str(rel), "type": "file", "size": entry["size"],
                                  "sha256": sha256(entry["data"])})
            else:
                skipped.append(entry["name"])
        except OSError as exc:
            skipped.append(entry["name"])
    return {"entries": len(extracted), "files": extracted, "skipped": skipped}


def _plausible_lzma_header(data, pos):
    if pos + 13 > len(data) or data[pos:pos + 1] != b"\x5d":
        return None
    dict_size = int.from_bytes(data[pos + 1:pos + 5], "little")
    unpacked = int.from_bytes(data[pos + 5:pos + 13], "little")
    if dict_size == 0 or dict_size > (1 << 26):
        return None
    # Python's lzma.compress(FORMAT_ALONE) and some firmware builders write
    # UINT64_MAX as the uncompressed size ("unknown"); accept that marker and
    # verify the real decoded size after decompression.
    if (unpacked == 0 or unpacked > (1 << 28)) and unpacked != (1 << 64) - 1:
        return None
    return {"offset": pos, "dict_size": dict_size, "unpacked_size": unpacked}


def find_embedded_lzma(data, max_candidates=32):
    """Yield (offset, uncompressed bytes) for standalone LZMA streams."""
    tried = 0
    pos = 0
    while tried < max_candidates:
        pos = data.find(b"\x5d", pos)
        if pos < 0:
            return
        info = _plausible_lzma_header(data, pos)
        pos += 1
        if info is None:
            continue
        tried += 1
        try:
            unpacked = lzma.decompress(data[info["offset"]:], format=lzma.FORMAT_ALONE)
        except Exception:
            continue
        if info["unpacked_size"] == (1 << 64) - 1 or len(unpacked) == info["unpacked_size"]:
            yield info["offset"], unpacked


def extract_firmware(image_path, out_dir, offset=None, unsquashfs=None, runner=None):
    image_path = Path(image_path)
    data = image_path.read_bytes()
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    manifest = {"schema": "mango-firmware-extract/1", "image": str(image_path),
                "image_size": len(data), "image_sha256": sha256(data), "steps": []}
    extracted_any = False
    vendor = detect_vendor_header(data)
    if vendor:
        manifest["steps"].append(vendor)
    # Direct CPIO input.
    if data[:6] in CPIO_MAGICS:
        result = extract_cpio(data, out / "rootfs", 0)
        manifest["steps"].append({"kind": "cpio", "offset": 0, "rootfs": "rootfs", **result})
        manifest["rootfs"] = str(out / "rootfs")
        extracted_any = True
    headers = list(iter_uimages(data))
    if offset is not None:
        headers = [h for h in headers if h["offset"] == int(offset)]
    for header in headers:
        try:
            kernel = extract_uimage_payload(data, header)
        except ExtractionError as exc:
            manifest["steps"].append({"kind": "uimage", "offset": header["offset"],
                                      "status": "error", "error": str(exc)})
            continue
        kernel_path = out / f"kernel-{header['offset']:x}.bin"
        kernel_path.write_bytes(kernel)
        manifest["steps"].append({"kind": "uimage", "offset": header["offset"],
                                  "compression": header["compression"],
                                  "payload_size": len(kernel), "payload_sha256": sha256(kernel),
                                  "payload_file": kernel_path.name})
        extracted_any = True
        # Direct CPIO inside the decompressed uImage payload.
        cpio_offsets = find_cpio_offsets(kernel)
        if cpio_offsets:
            archive = out / "rootfs.cpio"
            archive.write_bytes(kernel[cpio_offsets[0]:])
            result = extract_cpio(kernel, out / "rootfs", cpio_offsets[0])
            manifest["steps"].append({"kind": "cpio", "source": "uimage-payload",
                                      "offset": cpio_offsets[0], "archive": archive.name,
                                      "rootfs": "rootfs", **result})
            manifest["rootfs"] = str(out / "rootfs")
            break
        # Embedded LZMA initramfs inside the kernel image.
        for inner_offset, unpacked in find_embedded_lzma(kernel):
            inner_offsets = find_cpio_offsets(unpacked)
            if not inner_offsets:
                continue
            archive = out / "rootfs.cpio"
            archive.write_bytes(unpacked)
            result = extract_cpio(unpacked, out / "rootfs", inner_offsets[0])
            manifest["steps"].append({"kind": "embedded-lzma", "source": "uimage-payload",
                                      "offset": inner_offset, "unpacked_size": len(unpacked),
                                      "archive": archive.name, "rootfs": "rootfs", **result})
            manifest["rootfs"] = str(out / "rootfs")
            break
        if manifest.get("rootfs"):
            break
    # Prefix-wrapped images (for example a TP-Link header + kernel + SquashFS)
    # are not uImages; search the whole image for a valid SquashFS 4.0 superblock.
    if not manifest.get("rootfs"):
        squash_headers = find_squashfs_headers(data)
        if offset is not None:
            squash_headers = [h for h in squash_headers if h["offset"] == int(offset)]
        for header in squash_headers:
            rootfs = out / "rootfs"
            try:
                result = extract_squashfs(image_path, rootfs, header["offset"], header,
                                          tool=unsquashfs, runner=runner)
            except ExtractionError as exc:
                manifest["steps"].append({"kind": "squashfs", "offset": header["offset"],
                                          "status": "error", "error": str(exc)})
                continue
            manifest["steps"].append({"kind": "squashfs", "offset": header["offset"],
                                      "compression": header["compression_name"],
                                      "endianness": header["endianness"], "inodes": header["inodes"],
                                      "bytes_used": header["bytes_used"], "rootfs": "rootfs",
                                      **{key: value for key, value in result.items()
                                         if key not in {"compression", "endianness", "inodes",
                                                        "bytes_used"}}})
            manifest["rootfs"] = str(rootfs)
            extracted_any = True
            break
    if not extracted_any:
        raise ExtractionError("no supported uImage, LZMA, CPIO or SquashFS payload found")
    (out / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    parser.add_argument("--out", required=True)
    parser.add_argument("--offset", type=lambda value: int(value, 0))
    parser.add_argument("--unsquashfs", help="path to unsquashfs (default: PATH or $UNSQUASHFS)")
    args = parser.parse_args(argv)
    result = extract_firmware(args.image, args.out, offset=args.offset,
                              unsquashfs=args.unsquashfs)
    print(json.dumps({key: value for key, value in result.items() if key != "steps"},
                     ensure_ascii=False, indent=2))
    for step in result["steps"]:
        print(json.dumps({key: value for key, value in step.items() if key != "files"},
                         ensure_ascii=False))


if __name__ == "__main__":
    main()
