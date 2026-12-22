"""Index every OBJECT IDENTIFIER / OBJECT-IDENTITY in netdisco-mibs and list product models.

Usage: python -I oid_index.py <out.csv> <mib root> [<mib root> ...]
   a root is a folder of vendor folders, or path=vendor for a folder that is all one vendor
Writes vendor, module, name, oid, description (first line of DESCRIPTION or the comment above).
Only entries under a vendor's enterprise subtree (1.3.6.1.4.1.N) that look like product registrations
(parent name contains 'product', 'Products', 'Models', 'registration', 'hardware' etc.) are flagged product=1.
"""
import os, re, sys, csv
out, roots = sys.argv[1], sys.argv[2:]
targets = []
for r in roots:
    if '=' in r:
        path, v = r.split('=', 1); targets.append((v, path))
    else:
        targets += [(v, os.path.join(r, v)) for v in sorted(os.listdir(r)) if os.path.isdir(os.path.join(r, v)) and not v.startswith('.')]
assign = re.compile(r'^\s*([a-zA-Z][\w-]*)\s+(?:OBJECT IDENTIFIER|OBJECT-IDENTITY|MODULE-IDENTITY|OBJECT-TYPE|NOTIFICATION-TYPE|OBJECT-GROUP|MODULE-COMPLIANCE|NOTIFICATION-GROUP|AGENT-CAPABILITIES)\b(?!\s*,)(.*?)::=\s*\{\s*([a-zA-Z][\w-]*)((?:\s+[\w-]+(?:\(\d+\))?)*?)\s+(\d+)\s*\}', re.S | re.M)
vdefs = {}
defs = {}   # name -> (parent, num, vendor, module, desc, kind)
base = {'iso': '1', 'org': '1.3', 'dod': '1.3.6', 'internet': '1.3.6.1', 'private': '1.3.6.1.4', 'enterprises': '1.3.6.1.4.1',
        'mib-2': '1.3.6.1.2.1', 'mgmt': '1.3.6.1.2', 'experimental': '1.3.6.1.3', 'snmpV2': '1.3.6.1.6', 'zeroDotZero': '0.0'}
for vendor, vd in targets:
    vendor = vendor.lower()
    for dp, _, files in os.walk(vd):
        for fn in files:
            try: text = open(os.path.join(dp, fn), encoding='latin-1').read()
            except Exception: continue
            if 'DEFINITIONS' not in text: continue
            mod = fn
            trail = {}
            for line in text.splitlines():
                mm = re.match(r'\s*([a-zA-Z][\w-]*)\s+OBJECT IDENTIFIER\s*::=.*?\}\s*--\s*(.+)$', line)
                if mm: trail[mm.group(1)] = mm.group(2).strip()[:200]
            strings = []
            def keep(m):
                strings.append(' '.join(m.group(0)[1:-1].split())); return 'Q%d' % (len(strings) - 1)
            clean = re.sub(r'"[^"]*"', keep, text)
            clean = re.sub(r'--[^\n]*', '', clean)
            for m in assign.finditer(clean):
                name, body, parent, mid, num = m.groups()
                if mid.strip() or name in ('IMPORTS', 'FROM', 'EXPORTS'):
                    continue
                d = re.search(r'DESCRIPTION\s+Q(\d+)', body)
                desc = trail.get(name) or (strings[int(d.group(1))][:200] if d else '')
                head = m.group(0)[:120]
                kind = 'OID' if ('OBJECT IDENTIFIER' in head or 'OBJECT-IDENTITY' in head) else 'other'
                key = (vendor, name)
                if key in vdefs and vdefs[key][5] == 'OID' and kind != 'OID': continue
                vdefs[key] = (parent, num, vendor, mod, desc, kind)
                defs.setdefault(name, vdefs[key])
cache = {}
def resolve(vendor, n, depth=0):
    if n in base: return base[n]
    k = (vendor, n)
    if k in cache: return cache[k]
    d = vdefs.get(k) or defs.get(n)
    if d is None or depth > 80: return None
    p = resolve(vendor, d[0], depth + 1)
    if p is None and d[2] != vendor: p = resolve(d[2], d[0], depth + 1)
    if p is None: return None
    cache[k] = p + '.' + d[1]; return cache[k]
prodparent = re.compile(r'(?i)product|models?$|registration|hardware|sysoid|chassis|platform|devices?$|boxes|oids$')
noise = re.compile(r'(?i)notif|trap|conformance|compliance|groups?$|objects?$|mib$|tables?$|entry$|events?$|info$|stats|config')
# leaves (no children) of product-registration modules count too, whatever their branch is called
children = set()
for (v0, name), d in vdefs.items(): children.add((d[2], d[0]))
part = re.compile(r'(?i)slot|module|\bfans?\b|fantray|psu|powersupply|power-supply|\bpic|pic[A-Z\d]|^jnxPic|fpc|midplane|backplane|sensor|transceiver|xcvr|sfp|routingengine|^jnx(chassis|slot|module|media|backplane|container|fru|pic|fpc)|component|daughter|linecard|sub-?slot|\btray|psm|\bpem')
regmod = re.compile(r'(?i)product|regist|-smi|smi\.|defines|-oid|oids|models|timetra-global|chassis|sysobj')
rows = 0
with open(out, 'w', newline='', encoding='utf-8') as f:
    w = csv.writer(f); w.writerow(['vendor', 'module', 'name', 'oid', 'parent', 'product', 'description'])
    for (v0, name), (parent, num, vendor, mod, desc, kind) in vdefs.items():
        if kind != 'OID': continue
        oid = resolve(vendor, name)
        if not oid or not oid.startswith('1.3.6.1.4.1.'): continue
        leaf = (vendor, name) not in children
        isprod = 1 if not noise.search(name) and not part.search(name) and (prodparent.search(parent) or (leaf and regmod.search(mod) and not part.search(parent))) else 0
        w.writerow([vendor, mod, name, oid, parent, isprod, desc]); rows += 1
print('defs', len(vdefs), 'enterprise OIDs', rows)
