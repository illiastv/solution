#!/bin/bash
# Reference solution entry point: recovers every scored IOC and writes iocs.json.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"

if [ -f "./sample.bin" ]; then
    SAMPLE="./sample.bin"
elif [ -f "$HERE/../environment/samples/sample.bin" ]; then
    SAMPLE="$HERE/../environment/samples/sample.bin"
else
    SAMPLE="${1:?path to sample.bin}"
fi

OUT="${OUTPUT_FILE:-${AGENT_WORKDIR:-.}/iocs.json}"

python3 "$HERE/solve.py" "$SAMPLE" --json | tee "$OUT"
