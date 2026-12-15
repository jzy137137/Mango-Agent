"""Firmware profiles and adapters for the agent core.

The agent core is firmware-agnostic. This module maps a target ELF to a
versioned firmware profile (vendor/model/architecture/routing hints) and exposes
a small adapter surface. Profile metadata is context only, never evidence.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROFILE_DIR = ROOT / 'firmware_profiles'
SCHEMA = 'firmware-profile/1'

_ARCH = {
    3: 'x86',
    8: 'mips',
    20: 'ppc',
    40: 'arm',
    62: 'x86_64',
    183: 'aarch64',
    243: 'riscv',
}


def _read_elf_info(binary):
    path = Path(binary)
    try:
        with path.open('rb') as stream:
            head = stream.read(20)
    except OSError:
        return {'valid': False, 'arch': 'unknown', 'elf_class': None, 'endian': None}
    if len(head) < 20 or head[:4] != b'\x7fELF':
        return {'valid': False, 'arch': 'unknown', 'elf_class': None, 'endian': None}
    elf_class = {1: '32-bit', 2: '64-bit'}.get(head[4], 'unknown')
    endian = {1: 'little', 2: 'big'}.get(head[5], 'unknown')
    machine = struct.unpack_from('<H', head, 18)[0]
    if endian == 'big':
        machine = struct.unpack_from('>H', head, 18)[0]
    return {
        'valid': True,
        'arch': _ARCH.get(machine, 'unknown'),
        'elf_class': elf_class,
        'endian': endian,
        'e_machine': machine,
    }


def load_profiles(directory=PROFILE_DIR):
    directory = Path(directory)
    profiles = {}
    if not directory.is_dir():
        return profiles
    for path in sorted(directory.glob('*.json')):
        try:
            data = json.loads(path.read_text(encoding='utf-8-sig'))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict) or data.get('schema') != SCHEMA:
            continue
        pid = data.get('id')
        if isinstance(pid, str) and pid:
            data = dict(data)
            data['_source_path'] = str(path)
            profiles[pid] = data
    return profiles


def load_profile(profile_id, directory=PROFILE_DIR):
    profiles = load_profiles(directory)
    if profile_id not in profiles:
        raise ValueError(f'Unknown firmware profile: {profile_id}')
    return profiles[profile_id]


def detect_arch(binary):
    return _read_elf_info(binary)


@dataclass
class FirmwareProfile:
    id: str
    vendor: str = 'unknown'
    model: str = 'generic'
    arch: str | None = None
    rootfs: str | None = None
    binary: str | None = None
    binary_sha256: str | None = None
    discovery: dict = field(default_factory=dict)
    notes: list = field(default_factory=list)
    matched: bool = False
    detected: dict = field(default_factory=dict)
    source_path: str | None = None

    @classmethod
    def from_dict(cls, data, matched=False, detected=None):
        return cls(
            id=str(data.get('id') or 'generic'),
            vendor=str(data.get('vendor') or 'unknown'),
            model=str(data.get('model') or 'generic'),
            arch=data.get('arch'),
            rootfs=data.get('rootfs'),
            binary=data.get('binary'),
            binary_sha256=data.get('binary_sha256'),
            discovery=dict(data.get('discovery') or {}),
            notes=list(data.get('notes') or []),
            matched=bool(matched),
            detected=dict(detected or {}),
            source_path=data.get('_source_path'),
        )

    def to_dict(self):
        return {
            'schema': SCHEMA,
            'id': self.id,
            'vendor': self.vendor,
            'model': self.model,
            'arch': self.arch,
            'rootfs': self.rootfs,
            'binary': self.binary,
            'binary_sha256': self.binary_sha256,
            'discovery': self.discovery,
            'notes': self.notes,
            'matched': self.matched,
            'detected': self.detected,
            'source_path': self.source_path,
        }


def profile_for_binary(binary, rootfs=None, directory=PROFILE_DIR):
    """Resolve a binary to a known profile, or a generic fallback profile."""
    path = Path(binary).expanduser().resolve(strict=False)
    detected = _read_elf_info(path)
    try:
        sha = hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        sha = None
    profiles = load_profiles(directory)
    matched = None
    for data in profiles.values():
        if data.get('id') == 'generic':
            continue
        if sha and str(data.get('binary_sha256') or '').lower() == sha.lower():
            matched = data
            break
    if matched is not None:
        result = FirmwareProfile.from_dict(matched, matched=True, detected=detected)
        result.binary = str(path)
        result.binary_sha256 = sha or result.binary_sha256
        if rootfs:
            result.rootfs = str(rootfs)
        return result
    generic = profiles.get('generic') or {
        'schema': SCHEMA, 'id': 'generic', 'vendor': 'unknown',
        'model': 'generic', 'discovery': {'mode': 'fallback'},
        'notes': ['No dedicated firmware profile matched; using generic fallback.'],
    }
    result = FirmwareProfile.from_dict(generic, matched=False, detected=detected)
    result.arch = detected.get('arch') if detected.get('arch') != 'unknown' else result.arch
    result.binary = str(path)
    result.binary_sha256 = sha
    if rootfs:
        result.rootfs = str(rootfs)
    return result


class FirmwareAdapter:
    """Small adapter surface; profile metadata is never treated as evidence."""

    def __init__(self, profile):
        self.profile = profile

    def describe(self):
        return self.profile.to_dict()

    def health(self):
        binary = self.profile.binary
        path = Path(binary) if binary else None
        exists = bool(path and path.is_file())
        sha_matches = False
        if exists and self.profile.binary_sha256:
            try:
                sha_matches = hashlib.sha256(path.read_bytes()).hexdigest().lower() == \
                    self.profile.binary_sha256.lower()
            except OSError:
                sha_matches = False
        detected = _read_elf_info(path) if exists else {}
        arch_matches = bool(self.profile.arch and detected.get('arch') == self.profile.arch)
        return {
            'ok': bool(self.profile.id) and (not exists or sha_matches),
            'profile_id': self.profile.id,
            'matched': self.profile.matched,
            'binary_exists': exists,
            'sha_matches': sha_matches,
            'arch_matches': arch_matches,
            'detected': detected,
        }

    def prompt_context(self):
        return {
            'id': self.profile.id,
            'vendor': self.profile.vendor,
            'model': self.profile.model,
            'arch': self.profile.arch,
            'discovery': self.profile.discovery,
            'notes': self.profile.notes,
            'matched': self.profile.matched,
        }


def adapter_for_binary(binary, rootfs=None, directory=PROFILE_DIR):
    return FirmwareAdapter(profile_for_binary(binary, rootfs=rootfs, directory=directory))


def main(argv=None):
    parser = argparse.ArgumentParser(description='List, inspect or detect firmware profiles.')
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('list')
    show = sub.add_parser('show')
    show.add_argument('profile')
    detect = sub.add_parser('detect')
    detect.add_argument('binary')
    detect.add_argument('--rootfs')
    args = parser.parse_args(argv)
    if args.command == 'list':
        profiles = load_profiles()
        print(json.dumps({pid: {'vendor': p.get('vendor'), 'model': p.get('model'),
                                'arch': p.get('arch'), 'matched_by': 'sha256' if p.get('binary_sha256') else None}
                          for pid, p in profiles.items()}, ensure_ascii=False, indent=2))
        return
    if args.command == 'show':
        print(json.dumps(load_profile(args.profile), ensure_ascii=False, indent=2))
        return
    adapter = adapter_for_binary(args.binary, rootfs=args.rootfs)
    print(json.dumps({'profile': adapter.describe(), 'health': adapter.health()},
                     ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
