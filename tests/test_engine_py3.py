"""Regression tests for the Python 3 port of the SUM engine.

Two kinds of tests live here:

* Pure unit tests (always run) covering the byte/str handling that broke
  under Python 3: section-name normalization, page validity over ``bytes``
  and the TLSH hash engine.

* Fixture-based integration tests covering the de-relocation methods. These
  need a memory-layout module dump as a fixture. Provide one via the
  ``SUM_TEST_MODULE`` environment variable or drop a ``*.dmp`` file into
  ``tests/fixtures/`` (see ``tests/README.md`` / ``generate_fixture.sh`` for
  how to produce one with Volatility 3). They are skipped when no fixture is
  available so the suite still runs in a clean checkout.

Run directly (no pytest needed):  ``python3 tests/test_engine_py3.py``
Or with pytest:                    ``pytest sum/tests``
"""

import glob
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ENGINE_DIR = os.path.dirname(HERE)
if ENGINE_DIR not in sys.path:
    sys.path.insert(0, ENGINE_DIR)

from sum import section_name
from hashengine import HashEngine, valid_page
from marked_pefile.marked_pefile import MarkedPE
from marked_pefile.pefile.pefile import PE
from derelocation import guided_derelocation, linear_sweep_derelocation


# --------------------------------------------------------------------------
# Pure unit tests (no fixture required)
# --------------------------------------------------------------------------

def test_section_name_normalizes_bytes_and_str():
    assert section_name(b'.text\x00\x00\x00') == '.text'
    assert section_name(b'.reloc') == '.reloc'
    assert section_name('PE') == 'PE'
    assert section_name('header') == 'header'


def test_valid_page_handles_bytes():
    # Iterating bytes yields ints in Python 3; an all-zero page is invalid.
    assert valid_page(b'\x00' * 4096) is False
    assert valid_page(b'\x00\x00\x01\x00') is True
    assert valid_page(bytearray(b'\x00\x00')) is False


def test_tlsh_is_deterministic_and_handles_tiny_input():
    eng = HashEngine('tlsh')
    blob = bytes((i * 7 + 3) & 0xFF for i in range(4096))
    # element [2] is per-page timing and is expected to vary; compare digests [3]
    num_pages, num_valid, _times, digests = eng.calculate(data=blob)
    assert eng.calculate(data=blob)[3] == digests, 'TLSH digests must be deterministic'
    assert num_pages == 1 and num_valid == 1 and len(digests) == 1
    # too-small / empty input degrades to the '-' sentinel rather than crashing
    _, _, _, tiny = eng.calculate(data=b'\x01\x02\x03')
    assert tiny[0] == '-'


def test_hashengine_marks_zero_pages_with_star():
    eng = HashEngine('tlsh')
    data = (b'\x00' * 4096) + bytes((i) & 0xFF for i in range(4096))
    num_pages, num_valid, _times, digests = eng.calculate(data=data)
    assert num_pages == 2
    assert digests[0] == '*'          # zero page -> not hashed
    assert digests[1] != '*'
    assert num_valid == 1


# --------------------------------------------------------------------------
# Fixture handling
# --------------------------------------------------------------------------

def _find_fixture():
    env = os.environ.get('SUM_TEST_MODULE')
    if env and os.path.isfile(env):
        return env
    candidates = sorted(glob.glob(os.path.join(HERE, 'fixtures', '*.dmp')))
    candidates = [c for c in candidates if os.path.getsize(c) > 0]
    return candidates[0] if candidates else None


def _base_from_name(path):
    # Vol3 dumps are named e.g. pid.632.ntdll.dll.<off>.<base>.dmp
    hexes = [p for p in os.path.basename(path).split('.') if all(c in '0123456789abcdefABCDEF' for c in p) and len(p) >= 5]
    return int(hexes[-1], 16) if hexes else 0x10000000


def _text_digests(data, base, dereloc=None, reloc=None):
    pe = MarkedPE(data=data, virtual_layout=True, base_address=base)
    pe.module_name = 'fixture'
    if dereloc == 'guide':
        guided_derelocation(pe, reloc)
    elif dereloc == 'linear':
        linear_sweep_derelocation(pe)
    eng = HashEngine('tlsh')
    for s in pe.sections:
        if section_name(s.Name) == '.text':
            return eng.calculate(data=s.get_data())[3], pe.__data__
    raise AssertionError('no .text section in fixture')


def _skip(msg):
    # unittest.SkipTest is recognized by pytest as a skip and is caught by the
    # plain __main__ runner below, so it works in both execution modes.
    import unittest
    raise unittest.SkipTest(msg)


def test_raw_and_linear_run_and_differ():
    fx = _find_fixture()
    if not fx:
        return _skip('no module fixture (set SUM_TEST_MODULE or add tests/fixtures/*.dmp)')
    data = open(fx, 'rb').read()
    base = _base_from_name(fx)
    raw, _ = _text_digests(data, base, dereloc=None)
    lin, _ = _text_digests(data, base, dereloc='linear')
    assert len(raw) == len(lin) and len(raw) > 0
    # linear sweep zeroes relocated operands, so at least some pages must change
    assert any(a != b for a, b in zip(raw, lin)), 'linear sweep changed nothing'


def test_guided_is_relocation_invariant():
    """Plant the same absolute address at two different image bases; after
    guided de-relocation the bytes (and per-page digests) must be identical."""
    fx = _find_fixture()
    if not fx:
        return _skip('no module fixture (set SUM_TEST_MODULE or add tests/fixtures/*.dmp)')
    base_data = bytearray(open(fx, 'rb').read())
    p = PE(data=bytes(base_data), fast_load=True)
    text = [s for s in p.sections if section_name(s.Name) == '.text'][0]
    O = text.VirtualAddress + 0x100
    page, off = O & ~0xFFF, O & 0xFFF
    reloc = struct.pack('<II', page, 10) + struct.pack('<H', (3 << 12) | off)

    def at(base):
        d = bytearray(base_data)
        d[O:O + 4] = struct.pack('<I', base + 0x1234)
        digs, data = _text_digests(bytes(d), base, dereloc='guide', reloc=reloc)
        return digs, bytes(data[O:O + 4])

    d0, b0 = at(0x7c900000)
    d1, b1 = at(0x10000000)
    assert b0 == b1, 'planted relocation not de-relocated identically: %r vs %r' % (b0, b1)
    assert sum(1 for a, b in zip(d0, d1) if a != b) == 0, 'guided digests differ across bases'


if __name__ == '__main__':
    import unittest
    tests = [v for k, v in sorted(globals().items()) if k.startswith('test_') and callable(v)]
    failed = skipped = 0
    for t in tests:
        try:
            t()
            print('PASS', t.__name__)
        except unittest.SkipTest as e:
            skipped += 1
            print('SKIP', t.__name__, '-', e)
        except AssertionError as e:
            failed += 1
            print('FAIL', t.__name__, '-', e)
        except Exception as e:  # noqa
            failed += 1
            print('ERROR', t.__name__, '-', repr(e))
    print('\n%d passed, %d skipped, %d failed (of %d)' % (
        len(tests) - failed - skipped, skipped, failed, len(tests)))
    sys.exit(1 if failed else 0)
