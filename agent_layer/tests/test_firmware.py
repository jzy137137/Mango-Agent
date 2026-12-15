"""Synthetic tests for firmware profiles and adapters."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

import agent
from agent_layer import firmware
from agent_layer import analysis_tools


class TestFirmwareProfiles(unittest.TestCase):
    def test_builtin_profiles_have_expected_shape(self):
        profiles = firmware.load_profiles()
        self.assertIn('ac15', profiles)
        self.assertIn('ac20', profiles)
        self.assertIn('trendnet-tew818dru', profiles)
        self.assertIn('generic', profiles)
        self.assertEqual(profiles['ac15']['arch'], 'arm')
        self.assertEqual(profiles['ac20']['arch'], 'mips')
        self.assertEqual(profiles['trendnet-tew818dru']['arch'], 'arm')

    def test_detect_arch_from_synthetic_elf(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'synthetic.elf'
            head = b'\x7fELF\x01\x01\x01\x00' + b'\x00' * 10 + b'\x28\x00'
            path.write_bytes(head)
            self.assertEqual(firmware.detect_arch(path)['arch'], 'arm')
            self.assertEqual(firmware.detect_arch(path)['elf_class'], '32-bit')

    def test_profile_for_binary_matches_by_sha_and_falls_back(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            binary = folder / 'target.elf'
            binary.write_bytes(b'\x7fELF\x01\x01\x01\x00' + b'\x00' * 10 + b'\x28\x00')
            sha = hashlib.sha256(binary.read_bytes()).hexdigest()
            profiles = folder / 'profiles'
            profiles.mkdir()
            (profiles / 'fake.json').write_text(json.dumps({
                'schema': firmware.SCHEMA, 'id': 'fake', 'vendor': 'TestVendor',
                'model': 'T1', 'arch': 'arm', 'binary_sha256': sha,
                'discovery': {'mode': 'profile'}, 'notes': [],
            }), encoding='utf-8')
            (profiles / 'generic.json').write_text(json.dumps({
                'schema': firmware.SCHEMA, 'id': 'generic', 'vendor': 'unknown',
                'model': 'generic', 'discovery': {'mode': 'fallback'}, 'notes': [],
            }), encoding='utf-8')
            matched = firmware.profile_for_binary(binary, directory=profiles)
            self.assertTrue(matched.matched)
            self.assertEqual(matched.id, 'fake')
            self.assertEqual(matched.binary, str(binary.resolve()))
            other = folder / 'other.elf'
            other.write_bytes(b'\x7fELF\x01\x01\x01\x00' + b'\x00' * 10 + b'\x08\x00')
            fallback = firmware.profile_for_binary(other, directory=profiles)
            self.assertFalse(fallback.matched)
            self.assertEqual(fallback.id, 'generic')
            self.assertEqual(fallback.arch, 'mips')

    def test_adapter_health_reports_sha_and_arch(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            binary = folder / 'target.elf'
            binary.write_bytes(b'\x7fELF\x01\x01\x01\x00' + b'\x00' * 10 + b'\x28\x00')
            profiles = folder / 'profiles'
            profiles.mkdir()
            sha = hashlib.sha256(binary.read_bytes()).hexdigest()
            (profiles / 'fake.json').write_text(json.dumps({
                'schema': firmware.SCHEMA, 'id': 'fake', 'vendor': 'TestVendor',
                'model': 'T1', 'arch': 'arm', 'binary_sha256': sha,
                'discovery': {'mode': 'profile'}, 'notes': [],
            }), encoding='utf-8')
            adapter = firmware.adapter_for_binary(binary, directory=profiles)
            health = adapter.health()
            self.assertTrue(health['ok'])
            self.assertTrue(health['binary_exists'])
            self.assertTrue(health['sha_matches'])
            self.assertTrue(health['arch_matches'])

    def test_request_packet_includes_firmware_context(self):
        state = {
            'evidence': [], 'round': 0, 'tool_calls': 0,
            'binary_sha256': 'synthetic', 'status': 'pending_model',
            'analysis_kind': 'autonomous',
            'firmware_profile': {'id': 'fake', 'vendor': 'TestVendor',
                                 'model': 'T1', 'arch': 'arm'},
        }
        config = {'max_evidence_chars': 1000, 'max_rounds': 3,
                  'max_tool_calls': 5, 'agent_memory_hints': False}
        packet = agent.request_packet(state, config)
        self.assertEqual(packet['firmware_profile']['id'], 'fake')
        self.assertIn('Firmware profile hint', packet['instructions'])

    def test_firmware_profile_tool_returns_context_hint(self):
        class FakeIDA:
            firmware_profile = {'id': 'ac20', 'vendor': 'Tenda', 'model': 'AC20'}

        result = analysis_tools.execute(FakeIDA(), 'firmware_profile', {})
        self.assertEqual(result['profile']['id'], 'ac20')
        self.assertTrue(result['hint_only'])


if __name__ == '__main__':
    unittest.main()
