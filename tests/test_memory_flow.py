import unittest
from mango.analysis.flow_analysis import Extractor
from mango.core.memory_model import reference, scanf_fields, describe


def function(name, code, address):
    return {'name': name, 'code': code, 'address': address, 'evidence_id': 'E' + address[2:]}


class TestMemoryFlow(unittest.TestCase):
    def extract(self, helper):
        entry = function('entry', 'void entry(void *wp){ char out[80]; char dest[160]; char *s=websGetVar(wp,"v",""); helper(s,(int)out); strcpy(dest,out); }', '0x1000')
        engine = Extractor(lambda name: helper if name == 'helper' else None)
        engine.analyze(entry)
        return engine.result()

    def test_integer_typed_output_and_capacity_cross_function(self):
        helper = function('helper', 'void helper(char *input,int output){ sscanf(input,"%79s",output); }', '0x2000')
        result = self.extract(helper)
        copied = [c for c in result['chains'] if c['sink']['api'] == 'strcpy']
        self.assertTrue(copied)
        self.assertTrue(any(p['kind'] == 'call_output_write' for p in copied[0]['propagation']))
        scan = next(c for c in result['chains'] if c['sink']['api'] == 'sscanf')
        output = scan['memory_write']['outputs'][0]
        self.assertEqual(output['destination']['capacity_bytes'], 80)
        self.assertEqual(output['width'], 79)
        self.assertEqual(output['terminator_bytes'], 1)

    def test_parameter_reassignment_does_not_write_callers_buffer(self):
        helper = function('helper', 'void helper(char *input,int output){ char local[80]; output=(int)local; sscanf(input,"%79s",output); }', '0x2000')
        self.assertFalse(any(c['sink']['api'] == 'strcpy' for c in self.extract(helper)['chains']))

    def test_suppression_scanset_and_unknown_formats(self):
        fields = scanf_fields('"%*d;%63[^;];%s;%%"')
        self.assertEqual(len(fields), 2)
        self.assertEqual(fields[0]['width'], 63)
        self.assertTrue(fields[1]['unbounded_string'])
        self.assertIsNone(scanf_fields('runtime_format'))

    def test_offsets_keep_object_and_field_capacity_distinct(self):
        result = describe('sscanf', ['input', '"%s"', 'out + 64'],
                          {'out': {'capacity_bytes': 80, 'declaration': {'evidence_id': 'E1'}}})
        dest = result['outputs'][0]['destination']
        self.assertEqual(dest['capacity_bytes'], 16)
        self.assertEqual(dest['field_capacity_status'], 'unverified')
        self.assertIsNone(reference('out + variable'))
        self.assertIsNone(reference('out[4]'))
        self.assertEqual(reference('&out[4]'), ('out', 4))


    def test_write_direction_distinguishes_parameter_from_local_buffer(self):
        buffers = {'auStack_410': {'capacity_bytes': 1024, 'declaration': {'evidence_id': 'E1'}}}
        into_parameter = describe('strcpy', ['param_1', 'auStack_410'], buffers)
        self.assertEqual(into_parameter['direction'], 'local_to_parameter')
        into_local = describe('strcpy', ['local', 'source'],
                              {'local': {'capacity_bytes': 80, 'declaration': {'evidence_id': 'E2'}}})
        self.assertEqual(into_local['direction'], 'into_local_buffer')

    def test_getvalue_out_source_also_emits_an_out_param_sink(self):
        code = ('void formGetSysToolDDNS(void *wp) { '
                'char pwd[32]; '
                'GetValue("adv.ddns1.pwd", (int)pwd); '
                '}')
        entry = function('formGetSysToolDDNS', code, '0x1000')
        engine = Extractor(lambda name: None,
                           api_profile={'out_sinks': {'GetValue': 1},
                                        'configuration_writable_keys':
                                        {'GetValue': ['adv.ddns1.*']}})
        engine.analyze(entry)
        result = engine.result()
        out_sinks = [c for c in result['chains'] if c['sink']['api'] == 'GetValue']
        self.assertEqual(len(out_sinks), 1)
        chain = out_sinks[0]
        self.assertTrue(chain['sink']['out_param_sink'])
        self.assertEqual(chain['source']['api'], 'GetValue')
        self.assertEqual(chain['source']['kind'], 'external_input_candidate')
        self.assertEqual(chain['memory_write']['destination']['capacity_bytes'], 32)
        self.assertEqual(chain['memory_write']['destination']['capacity_status'],
                         'object_extent_only')

    def test_getvalue_out_sink_requires_firmware_profile(self):
        code = ('void formGetSysToolDDNS(void *wp) { '
                'char pwd[32]; GetValue("adv.ddns1.pwd", (int)pwd); }')
        entry = function('formGetSysToolDDNS', code, '0x1000')
        engine = Extractor(lambda name: None)
        engine.analyze(entry)
        self.assertFalse(any(c['sink']['api'] == 'GetValue'
                             for c in engine.result()['chains']))

    def test_profile_can_declare_an_out_param_sink(self):
        code = 'void handler(void *wp) { char out[16]; custom_get("key", (int)out); }'
        entry = function('formDemo', code, '0x1000')
        engine = Extractor(lambda name: None, api_profile={'out_sinks': {'custom_get': 1}})
        engine.analyze(entry)
        sinks = [c for c in engine.result()['chains'] if c['sink']['api'] == 'custom_get']
        self.assertEqual(len(sinks), 1)
        self.assertEqual(sinks[0]['memory_write']['destination']['capacity_bytes'], 16)

    def test_profile_writable_config_key_upgrades_only_listed_key(self):
        code = ('void formGetSysToolDDNS(void *wp) { '
                'char pwd[32]; char other[32]; '
                'GetValue("adv.ddns1.pwd", (int)pwd); '
                'GetValue("other.setting", (int)other); '
                '}')
        entry = function('formGetSysToolDDNS', code, '0x1000')
        profile = {'out_sinks': {'GetValue': 1},
                   'configuration_writable_keys': {'GetValue': ['adv.ddns1.*']}}
        engine = Extractor(lambda name: None, api_profile=profile)
        engine.analyze(entry)
        chains = [c for c in engine.result()['chains'] if c['sink']['api'] == 'GetValue']
        self.assertEqual(len(chains), 1)
        self.assertEqual(chains[0]['source']['kind'], 'external_input_candidate')


if __name__ == '__main__':
    unittest.main()
