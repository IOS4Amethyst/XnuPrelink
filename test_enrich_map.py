"""Folding reviewed bindings into a matcher pairing: resolve by symbol, correct only on request."""
import contextlib
import io
import json
import struct
import tempfile
import unittest
from pathlib import Path

from tools import enrich_map

BASE, DATA = 0xfffffff007004000, 0xfffffff007008000
TEXT_VA = BASE + 0x40
SYMBOLS = {'_first': TEXT_VA, '_second': TEXT_VA + 8, '_global': DATA}


def section(name, segment, address, size):
    return struct.pack('<16s16sQQIIIIIIII', name, segment, address, size, 0, 0, 0, 0, 0, 0, 0, 0)


def segment(name, address, size, fileoff, sections):
    return struct.pack('<II16s4Q4I', 0x19, 72 + 80 * len(sections), name, address, size, fileoff,
                       size, 7, 5, len(sections), 0) + b''.join(sections)


def native_fixture():
    """MH_EXECUTE whose __text spans SYMBOLS' code and whose __data holds the global."""
    strings = b'\0' + b''.join(name.encode() + b'\0' for name in SYMBOLS)
    table = b''.join(struct.pack('<IBBHQ', strings.index(name.encode() + b'\0'), 0x0f, 1, 0, address)
                     for name, address in SYMBOLS.items())
    symtab = struct.pack('<IIIIII', 0x02, 24, 0x2000, len(SYMBOLS),
                         0x2000 + len(table), len(strings))
    commands = [segment(b'__TEXT', BASE, 0x4000, 0, [section(b'__text', b'__TEXT', TEXT_VA, 0x20)]),
                segment(b'__DATA', DATA, 0x1000, 0x4000, [section(b'__data', b'__DATA', DATA, 8)]),
                segment(b'__LINKEDIT', DATA + 0x1000, 0x1000, 0x2000, []),
                symtab]
    header = struct.pack('<8I', 0xfeedfacf, 0x0100000c, 0, 2, len(commands),
                         sum(len(c) for c in commands), 0, 0)
    image = bytearray(0x2000 + len(table) + len(strings))
    image[:len(header) + sum(len(c) for c in commands)] = header + b''.join(commands)
    image[0x2000:0x2000 + len(table)] = table
    image[0x2000 + len(table):] = strings
    return bytes(image)


def pairing():
    return {'functions': {'0xfffffff00a000000': {'native': '0xfffffff007004008', 'name': '_guess',
                                                 'addend': 0, 'how': 'string'}},
            'data': {}, 'stats': {'functions_matched': 1, 'data_matched': 0},
            'matcher_version': 8, 'matcher_signature': 'x',
            'inputs': {'kernelcache_sha256': 'a', 'native_sha256': 'b', 'entry': 'com.apple.kernel'}}


class EnrichMap(unittest.TestCase):
    def run_tool(self, bindings=None, overrides=None):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            (directory / 'native').write_bytes(native_fixture())
            (directory / 'map.json').write_text(json.dumps(pairing()))
            argv = ['--map', str(directory / 'map.json'), '--native', str(directory / 'native'),
                    '--out', str(directory / 'out.json')]
            for option, content, name in (('--bindings', bindings, 'bind.json'),
                                          ('--overrides', overrides, 'over.json')):
                if content:
                    (directory / name).write_text(json.dumps(content))
                    argv += [option, str(directory / name)]
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = enrich_map.main(argv)
            written = directory / 'out.json'
            return code, json.loads(written.read_text()) if written.exists() else None, out.getvalue()

    def test_inputs_and_matcher_identity_survive(self):
        code, result, _ = self.run_tool()
        self.assertEqual(code, 0)
        self.assertEqual(result['inputs'], pairing()['inputs'])
        self.assertEqual(result['matcher_version'], 8)

    def test_a_code_symbol_lands_in_functions(self):
        code, result, _ = self.run_tool({'0xfffffff00a000100': '_second'})
        self.assertEqual(code, 0)
        self.assertEqual(result['functions']['0xfffffff00a000100'],
                         {'native': hex(TEXT_VA + 8), 'name': '_second', 'addend': 0, 'how': 'reviewed'})

    def test_a_data_symbol_lands_in_data_even_without_a_distance_guess(self):
        _, result, _ = self.run_tool({'0xfffffff00a000200': '_global'})
        self.assertEqual(result['data']['0xfffffff00a000200']['native'], hex(DATA))
        self.assertNotIn('0xfffffff00a000200', result['functions'])

    def test_the_matcher_wins_unless_the_address_is_an_override(self):
        _, kept, _ = self.run_tool({'0xfffffff00a000000': '_first'})
        self.assertEqual(kept['functions']['0xfffffff00a000000']['name'], '_guess')
        _, fixed, log = self.run_tool({'0xfffffff00a000000': '_first'},
                                      {'0xfffffff00a000000': '_first'})
        self.assertEqual(fixed['functions']['0xfffffff00a000000']['name'], '_first')
        self.assertEqual(fixed['functions']['0xfffffff00a000000']['how'], 'reviewed-override')
        self.assertIn('corrected', log)

    def test_an_unresolvable_symbol_fails_without_writing(self):
        code, result, log = self.run_tool({'0xfffffff00a000300': '_absent'})
        self.assertEqual(code, 1)
        self.assertIn('refused', log)
        self.assertIn("refusing to write", log)


if __name__ == '__main__':
    unittest.main()
