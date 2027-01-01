"""Generic firmware container extraction for U-Boot uImage / LZMA / CPIO.

Some camera firmware (for example D-Link DCS-930L 1.15.04) stores an LZMA
uImage kernel whose decompressed image contains a second LZMA-compressed
initramfs CPIO archive.  This module exposes a small, dependency-free
extractor for that pattern and keeps a manifest of every step.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import os
import stat
import struct
from pathlib import Path


UIMAGE_MAGIC = b"\x27\x05\x19\x56"  # big-endian 0x27051956
CPIO_MAGICS = (b"070701", b"070702")


class ExtractionError(RuntimeError):
    pass


def sha256(data):
    return hashlib.sha256(data).hexdigest()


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


def extract_firmware(image_path, out_dir, offset=None):
    image_path = Path(image_path)
    data = image_path.read_bytes()
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    manifest = {"schema": "mango-firmware-extract/1", "image": str(image_path),
                "image_size": len(data), "image_sha256": sha256(data), "steps": []}
    extracted_any = False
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
    if not extracted_any:
        raise ExtractionError("no supported uImage, LZMA or CPIO payload found")
    (out / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    parser.add_argument("--out", required=True)
    parser.add_argument("--offset", type=lambda value: int(value, 0))
    args = parser.parse_args(argv)
    result = extract_firmware(args.image, args.out, offset=args.offset)
    print(json.dumps({key: value for key, value in result.items() if key != "steps"},
                     ensure_ascii=False, indent=2))
    for step in result["steps"]:
        print(json.dumps({key: value for key, value in step.items() if key != "files"},
                         ensure_ascii=False))


if __name__ == "__main__":
    main()
