#!/bin/sh
# runs the example and compares it with the stored report
cd "$(dirname "$0")/.." || exit 2
( export TOKEN_SECRET=demo-key-demo-key-demo-key-demo-key; t=$(python3 logintoken.py sign --sub user42 --ttl 15m); python3 logintoken.py verify "$t"; TOKEN_SECRET=another-key-another-key-another-key python3 logintoken.py verify "$t"
) 2>&1 | diff - tests/expected.txt && echo ok
