#!/bin/sh
# Rebuild the model index, the target list and the generated families from research-sources/.
# Run from the engine repo root: sh tools/research/rebuild.sh
set -e
cd research-sources
mkdir -p synology/x && [ -f synology/Synology_MIB_File.zip ] && unzip -o -q synology/Synology_MIB_File.zip -d synology/x || true
ROOTS="netdisco-mibs mibs-chenweil/vendors synology/x=synology"
[ -d maker-mibs ] && ROOTS="$ROOTS maker-mibs"
python -I ../tools/research/oid_index.py out/oids.csv $ROOTS
python -I - <<'PY'
import csv
rows = list(csv.DictReader(open('out/oids.csv', encoding='utf-8')))
seen = {}
for r in rows:
    if r['product'] == '1' and r['oid'] not in seen: seen[r['oid']] = r
with open('out/products.csv', 'w', newline='', encoding='utf-8') as f:
    w = csv.writer(f); w.writerow(['vendor', 'name', 'sysObjectID', 'description', 'module'])
    for r in sorted(seen.values(), key=lambda r: (r['vendor'], [int(x) for x in r['oid'].split('.')])):
        w.writerow([r['vendor'], r['name'], r['oid'], r['description'], r['module']])
print('product OIDs', len(seen))
PY
cd ..
python -I tools/research/cisco_models.py research-sources data-intake
python -I tools/research/targets.py research-sources data-intake "../Network Suite — Device Target List.md" "../Network Suite — Device Target List.csv"
