#!/usr/bin/env python3
"""Keep the Jetour state and routing contract identical in packaged test resources."""
import argparse
from pathlib import Path

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument('--check', action='store_true')
args = parser.parse_args()
source = (root / 'protocol/jetour_stsp_vectors.json').read_bytes()
targets = [root / 'apple/Tests/CheryVehicleSDKTests/jetour_stsp_vectors.json',
           root / 'android/src/test/resources/jetour_stsp_vectors.json']
for target in targets:
    if args.check:
        if target.read_bytes() != source:
            raise SystemExit(f'Outdated Jetour vectors: {target.relative_to(root)}')
    else:
        target.write_bytes(source)
print('PASS: Jetour STSP shared vectors synchronized')
