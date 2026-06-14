# SUM engine regression tests

Tests covering the Python 3 port of the de-relocation engine
(`sum.py`, `hashengine.py`, `derelocation.py`, `marked_pefile`).

## Running

```bash
# from the engine root (the directory containing sum.py)
python3 tests/test_engine_py3.py      # plain runner, no dependencies
pytest tests                          # if pytest is installed
```

The **unit tests** (section-name normalization, page validity over `bytes`,
the TLSH engine) always run.

The **de-relocation tests** (`test_raw_and_linear_run_and_differ`,
`test_guided_is_relocation_invariant`) need a memory-layout module dump as a
fixture. They are skipped when none is available.

## Providing a fixture

Either point the suite at a dump:

```bash
export SUM_TEST_MODULE=/path/to/pid.632.ntdll.dll.<off>.<base>.dmp
```

or drop one into `tests/fixtures/` (git-ignored). To produce one from a
Windows image with Volatility 3:

```bash
./tests/generate_fixture.sh ~/volatility3/vol.py ~/volcados/zeus.vmem 632
```

Fixtures are intentionally **not** committed: module dumps are large and the
binaries (e.g. `ntdll.dll`) are third-party/copyrighted.

## What `test_guided_is_relocation_invariant` checks

It plants the same absolute address (`base + 0x1234`) into `.text` for two
different image bases, runs Guided de-relocation against a one-entry `.reloc`
block (type 3), and asserts the de-relocated bytes — and every resulting
per-page TLSH digest — are identical. This is the core invariant the whole
tool relies on: the same module loaded at different bases must yield the same
digests after de-relocation.
