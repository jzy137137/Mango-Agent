"""Generic SquashFS extraction helper for firmware images (Windows/Python).

Usage:
    python tools/extract_squashfs.py firmware.bin --output rootfs-dir

If the image is a firmware container with a SquashFS payload, the payload is
located by the ``hsqs`` magic and cut using the SquashFS superblock
``bytes_used`` field. Requires the optional PySquashfsImage package:
    python -m pip install PySquashfsImage

This helper is generic; it does not hard-code any vendor or model.
"""
from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path


def find_squashfs(data):
    offset = data.find(b'hsqs')
    if offset < 0:
        raise ValueError('No SquashFS (hsqs) payload found')
    if offset + 48 > len(data):
        raise ValueError('SquashFS superblock is truncated')
    bytes_used = struct.unpack_from('<Q', data, offset + 40)[0]
    if bytes_used <= 0 or offset + bytes_used > len(data):
        raise ValueError(f'Invalid SquashFS bytes_used={bytes_used}')
    return offset, bytes_used


def extract(image_path, output_dir, offset=None):
    from PySquashfsImage import SquashFsImage

    image_path = Path(image_path)
    output_dir = Path(output_dir)
    data = image_path.read_bytes()
    if offset is None:
        offset, bytes_used = find_squashfs(data)
    else:
        bytes_used = struct.unpack_from('<Q', data, offset + 40)[0]
    sqfs_path = image_path.with_suffix(image_path.suffix + '.sqfs')
    sqfs_path.write_bytes(data[offset:offset + bytes_used])
    output_dir.mkdir(parents=True, exist_ok=True)
    files = 0
    dirs = 0
    symlinks = 0
    skipped = 0
    with SquashFsImage.from_file(sqfs_path) as image:
        for entry in image.root.riter():
            rel = entry.path.lstrip('/')
            if not rel:
                continue
            target = output_dir / rel
            if entry.is_dir:
                target.mkdir(parents=True, exist_ok=True)
                dirs += 1
            elif entry.is_file:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(entry.read_bytes())
                files += 1
            elif entry.is_symlink:
                target.parent.mkdir(parents=True, exist_ok=True)
                try:
                    link = entry.read_bytes().decode('utf-8', errors='replace')
                except Exception:
                    link = ''
                if target.exists() or target.is_symlink():
                    target.unlink()
                try:
                    target.symlink_to(link)
                    symlinks += 1
                except OSError:
                    skipped += 1
            else:
                skipped += 1
    return {'image': str(image_path), 'output': str(output_dir),
            'squashfs_offset': hex(offset), 'bytes_used': bytes_used,
            'files': files, 'dirs': dirs, 'symlinks': symlinks, 'skipped': skipped}


def main():
    parser = argparse.ArgumentParser(description='Extract SquashFS payload from a firmware image.')
    parser.add_argument('image')
    parser.add_argument('--output', required=True)
    parser.add_argument('--offset', help='SquashFS offset in hex; default: auto-detect hsqs')
    args = parser.parse_args()
    offset = int(args.offset, 16) if args.offset else None
    print(json.dumps(extract(args.image, args.output, offset), ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
