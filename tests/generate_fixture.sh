#!/usr/bin/env bash
# Generate a memory-layout module dump to use as a test fixture for the
# de-relocation regression tests. Requires a Volatility 3 checkout and a
# Windows memory image.
#
# Usage:
#   ./generate_fixture.sh <vol.py> <memory-image> [pid]
#
# Example:
#   ./generate_fixture.sh ~/volatility3/vol.py ~/volcados/zeus.vmem 632
#
# The resulting *.dmp is written into tests/fixtures/ and picked up
# automatically by test_engine_py3.py.
set -euo pipefail

VOL=${1:?path to vol.py required}
IMAGE=${2:?path to memory image required}
PID=${3:-}

DEST="$(cd "$(dirname "$0")" && pwd)/fixtures"
mkdir -p "$DEST"

ARGS=(-q -f "$IMAGE" -o "$DEST" windows.dlllist --dump)
if [[ -n "$PID" ]]; then
  ARGS=(-q -f "$IMAGE" -o "$DEST" windows.dlllist --pid "$PID" --dump)
fi

echo "Dumping modules into $DEST ..."
python3 "$VOL" "${ARGS[@]}" >/dev/null

# keep only a non-empty module that has a .text section (ntdll preferred)
ls -S "$DEST"/*ntdll*.dmp "$DEST"/*.dmp 2>/dev/null | while read -r f; do
  [[ -s "$f" ]] && { echo "Fixture ready: $f"; break; }
done
