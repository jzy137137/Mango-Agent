import unittest

from tools import build_ghidra_dump as b


class FakeMemory:
    def __init__(self):
        self.values = {0x4f269c: 0x1300, 0x4f26f4: 0x480000}
        self.functions = {0x478164: 'FUN_00478164'}

    def u32(self, addr):
        if addr not in self.values:
            raise ValueError('outside memory')
        return self.values[addr]

    def cstring(self, addr):
        if addr != 0x1300:
            raise ValueError('outside memory')
        return 'mac'

    def function_name(self, addr):
        return self.functions.get(addr)


class GhidraNormalizeTest(unittest.TestCase):
    def test_ptr_call_and_string_expression(self):
        code = ('uVar2 = (*(code *)PTR_websGetVar_004f221c)\n'
                '                  (param_1,"mac",\n'
                '                   PTR_s__tun6to4_localip_004dfffc_4_004f269c + -0x0);\n'
                'strcpy(puVar3 + 2,uVar2);')
        out = b.normalize_ghidra_code(code, FakeMemory())
        self.assertIn('uVar2 = websGetVar(param_1,"mac", "mac");', out)
        self.assertIn('strcpy(puVar3 + 2,uVar2);', out)

    def test_no_ptr_forms_unchanged_except_join(self):
        code = 'void f()\n{\n  sprintf(buf, "x=%d", 1);\n}'
        self.assertEqual(b.normalize_ghidra_code(code, FakeMemory()), code)

    def test_ptr_lab_indirect_call_resolution(self):
        code = ('iVar2 = (*(code *)(PTR_LAB_004f26f4 + -0x7e9c))\n'
                '                    (param_1);')
        out = b.normalize_ghidra_code(code, FakeMemory())
        self.assertEqual(out, 'iVar2 = FUN_00478164(param_1);')


if __name__ == '__main__':
    unittest.main()
