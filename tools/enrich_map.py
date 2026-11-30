#!/usr/bin/env python3
"""Fold hand-verified original->native bindings into a fileset_match pairing.

The XnuPrelink matcher only knows what it can infer from shapes, strings and the call graph; the
bring-up has also reviewed a few hundred identities by hand (scripts/bringup-24A446/{bind,data,
got-override}.json). Those files list the ORIGINAL kernelcache address and the native SYMBOL, so they
survive a changed native kernel, but they are not in the matcher's output: re-emitting from a fresh
match map would silently drop them.

Inputs:  --map FILE            the matcher payload (kernel.map.json)
         --bindings F...       JSON files of {original_address: native_symbol}
         --overrides F...      JSON files whose addresses must take the binding even when the
                               matcher already paired them (hand-verified identity lists)
         --native FILE         the symbol-bearing native kernel (to resolve symbols to addresses)
         --out FILE            where to write the enriched payload

A symbol is only accepted when the native kernel defines it exactly once and the address lies in
exactly one of the native kernel's segments; otherwise the entry is reported and the run FAILS,
never guessed. An address already matched by the matcher is kept as it is, except for addresses
read from an overrides file: those are hand-verified identities that the matcher got wrong, and a
disagreement is listed so it can be read against the disassembly.

This tool only re-derives addresses from symbols; it does not verify that a symbol is the right
function. Only pass identities that a bring-up reviewer established from disassembly.
"""
import argparse, json, struct, sys
from collections import Counter

def read(path, mode='r'):
    with open(path, mode) as handle:
        return handle.read()

def native_layout(path):
    """(headers, segments, text_end): segments are (va, size, sections); text_end bounds code."""
    data = read(path,'rb')
    count, = struct.unpack_from('<I', data, 16)
    at = 32
    segments, text_end = [], None
    for _ in range(count):
        command, length = struct.unpack_from('<II', data, at)
        if command == 0x19:
            name, va, size, _, _ = struct.unpack_from('<16s4Q', data, at + 8)
            sections, = struct.unpack_from('<I', data, at + 64)
            section = at + 72
            executable = False
            for _ in range(sections):
                sect = data[section:section + 16].rstrip(b'\0')
                sect_size, = struct.unpack_from('<Q', data, section + 40)
                if sect_size and sect in (b'__text', b'__stubs', b'__auth_stubs'):
                    executable = True
                section += 80
            segments.append((va, size, executable))
            if executable:
                text_end = max(text_end or 0, va + size)
        at += length
    return data, segments, text_end

def symbols(path):
    """name -> [address] from the LC_SYMTAB section symbols (llvm-nm equivalent)."""
    data = read(path,'rb')
    count, = struct.unpack_from('<I', data, 16)
    at = 32
    found = None
    for _ in range(count):
        command, length = struct.unpack_from('<II', data, at)
        if command == 0x02:
            found = at
        at += length
    if found is None:
        raise SystemExit('native kernel has no LC_SYMTAB')
    symoff, nsyms, stroff, _ = struct.unpack_from('<4I', data, found + 8)
    table = {}
    for index in range(nsyms):
        strx, kind, _, _, value = struct.unpack_from('<IBBHQ', data, symoff + 16 * index)
        if kind & 0xe0 or kind & 0x0e != 0x0e:
            continue
        end = data.index(b'\0', stroff + strx)
        table.setdefault(data[stroff + strx:end].decode(), set()).add(value)
    return table

def unique_segment(segments, address):
    return sum(1 for va, size, _ in segments if va <= address < va + size) == 1

def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--map', required=True)
    parser.add_argument('--bindings', nargs='*', default=[])
    parser.add_argument('--overrides', nargs='*', default=[])
    parser.add_argument('--native', required=True)
    parser.add_argument('--out', required=True)
    args = parser.parse_args(argv)
    payload = json.loads(read(args.map))
    _, segments, text_end = native_layout(args.native)
    table = symbols(args.native)
    forced = {}
    for path in args.overrides:
        for original, name in json.loads(read(path)).items():
            forced[original] = (name, path)
    added, refused, kept, corrected = Counter(), [], [], []
    for path, forced_here in [(p, False) for p in args.bindings] + [(p, True) for p in args.overrides]:
        for original, name in json.loads(read(path)).items():
            if not isinstance(name, str):
                refused.append((path, original, name, 'not a symbol string')); continue
            addresses = table.get(name, ())
            if len(addresses) != 1:
                refused.append((path, original, name, f'{len(addresses)} definitions')); continue
            address = next(iter(addresses))
            if not unique_segment(segments, address):
                refused.append((path, original, name, 'address outside or spanning segments')); continue
            entry = {'native': hex(address), 'name': name, 'addend': 0,
                     'how': 'reviewed-override' if forced_here else 'reviewed'}
            held = payload['functions'].get(original) or payload['data'].get(original)
            if held is not None and not forced_here:
                kept.append((original, name, held)); continue
            if held is not None and held.get('native') != entry['native']:
                corrected.append((original, name, held))
            section = 'data' if address >= text_end else 'functions'
            other = 'data' if section == 'functions' else 'functions'
            payload[other].pop(original, None)
            payload[section][original] = entry
            added[section] += 1
    payload['stats']['functions_matched'] = len(payload['functions'])
    payload['stats']['data_matched'] = len(payload['data'])
    with open(args.out, 'w') as handle:
        json.dump(payload, handle, indent=0)
    print('added', dict(added))
    print('already matched and kept:', len(kept))
    for original, name, held in kept[:40]:
        print('  kept', original, name, '-- matcher had', held.get('name'), held.get('native'))
    print('matcher corrected by an override:', len(corrected))
    for original, name, held in corrected:
        print('  corrected', original, name, '-- matcher had', held.get('name'), held.get('native'))
    print('refused:', len(refused))
    for row in refused[:40]:
        print('  refused', row[0].rsplit('/', 1)[-1], row[1], row[2], '--', row[3])
    if refused:
        print('refusing to write a partial map; fix or drop the bindings above')
        return 1
    return 0

if __name__ == '__main__':
    sys.exit(main())
