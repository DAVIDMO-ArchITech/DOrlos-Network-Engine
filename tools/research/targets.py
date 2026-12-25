"""Build the device target list and repo-derived device families.

Usage: python -I targets.py <research-sources dir> <engine data-intake dir> <target list .md> <target list .csv>

Inputs (all under research-sources):
  out/appendix-b.json         brands from the research brief (group, name, enterprise numbers)
  out/products.csv            every product model + sysObjectID from the makers' MIB files (oid_index.py)
  out/enterprise-numbers.txt  IANA Private Enterprise Numbers
  librenms-definitions/resources/definitions/os_detection/*.yaml
      LibreNMS is GPL: only facts are taken from it (family name, category, sysObjectID prefixes).
      Its sysDescr regexes and other expressions are NOT copied.
Outputs:
  <data-intake>/G01-repo-families/devices.jsonl + sources.md
  the target list (.md for people and agents, .csv for tools)
"""
import csv, glob, json, os, re, sys
from collections import defaultdict

src, intake, out_md, out_csv = sys.argv[1:5]
brands = json.load(open(os.path.join(src, 'out/appendix-b.json'), encoding='utf-8'))
ENT_OID = re.compile(r'1\.3\.6\.1\.4\.1(\.\d+)+$')
models_by_oid = {}   # oid -> {name, desc, vendor, category, sources:set}
def add_model(oid, src_name, name='', desc='', vendor='', category=''):
    oid = oid.strip().lstrip('.')
    if not ENT_OID.match(oid): return
    m = models_by_oid.setdefault(oid, {'oid': oid, 'name': '', 'desc': '', 'vendor': '', 'category': '', 'sources': set()})
    m['sources'].add(src_name)
    for k, v in (('name', name), ('desc', desc), ('vendor', vendor), ('category', category)):
        if v and not m[k]: m[k] = v.strip()
for r in csv.DictReader(open(os.path.join(src, 'out/products.csv'), encoding='utf-8')):
    add_model(r['sysObjectID'], 'mib', r['name'], r['description'], r['vendor'], '')
sysoid = os.path.join(src, 'snmp-sysobjectid/src/sysObjectIDs.json')
if os.path.exists(sysoid):     # MIT licence
    for oid, v in json.load(open(sysoid, encoding='utf-8')).items():
        add_model(oid, 'sysobjectid-list', v.get('model', ''), v.get('model', ''), v.get('vendor', ''), v.get('category', ''))
fusion = os.path.join(src, 'fusioninventory-sysobject-ids/sysobject.ids')
if os.path.exists(fusion):     # GPL: corroboration only, names are facts
    for l in open(fusion, encoding='utf-8', errors='ignore'):
        if not l[:1].isdigit(): continue
        parts = l.rstrip('\n').split('\t')
        if len(parts) >= 4 and parts[3].strip():
            add_model('1.3.6.1.4.1.' + parts[0].strip(), 'fusioninventory', parts[3], parts[3], parts[1], parts[2].title())
def model_label(m):
    if m['desc'] and len(m['desc']) <= 60 and 'mib' in m['sources']: return m['desc']
    return m['name'] or m['desc'] or m['oid']
SOURCE_URL = {'mib': 'makers\' MIB files (netdisco-mibs, mibs-chenweil)', 'sysobjectid-list': 'https://github.com/...snmp-sysobjectid (MIT)',
              'fusioninventory': 'https://github.com/fusioninventory/sysobject.ids (GPL)'}

# IANA enterprise number -> organization
iana = {}
lines = open(os.path.join(src, 'out/enterprise-numbers.txt'), encoding='utf-8', errors='ignore').read().splitlines()
for i, l in enumerate(lines):
    if l.strip().isdigit() and i + 1 < len(lines):
        iana[int(l.strip())] = lines[i + 1].strip()

def norm(s): return re.sub(r'[^a-z0-9]', '', s.lower())
def clean_org(s):
    s = re.sub(r'(?i)[,.]?\s*\b(inc|incorporated|ltd|limited|llc|l\.l\.c|corp|corporation|co|company|gmbh|ag|s\.a|sa|b\.v|bv|plc|oy|ab|as|srl|s\.r\.l|pty|kk|k\.k)\b\.?', '', s)
    return re.sub(r'\s+', ' ', s).strip(' ,.-')

# existing brand labels (enterprise -> label) so families join the brands already in the DB
labels = {}
engine = os.path.dirname(intake.rstrip('/\\'))
for l in open(os.path.join(engine, 'src/Engine/Data/brands.jsonl'), encoding='utf-8'):
    if l.strip():
        b = json.loads(l)
        if 'enterprise' in b: labels[b['enterprise']] = b.get('brand') or b.get('label')

# existing device ids, so we never collide
existing = set()
for f in glob.glob(os.path.join(intake, '**/devices.jsonl'), recursive=True):
    if 'G01-repo-families' in f: continue
    for l in open(f, encoding='utf-8'):
        if l.strip(): existing.add(json.loads(l)['id'])

TYPE = {'network': 'NetworkEquipment', 'firewall': 'Firewall', 'security': 'Firewall', 'wireless': 'NetworkEquipment',
        'power': 'Ups', 'environment': 'Hvac', 'storage': 'Nas', 'server': 'Server', 'management': 'ServerManagement',
        'printer': 'Printer', 'optical': 'NetworkEquipment', 'voice': 'IpPhone', 'audiovisual': 'AvConference',
        'loadbalancer': 'NetworkEquipment', 'collaboration': 'AvConference', 'surveillance': 'SecurityCamera',
        'timing': 'NetworkEquipment', 'iot': 'Industrial', 'workstation': 'PC'}
GENERIC = {8072, 311, 2021, 99999, 4413}     # net-snmp, Microsoft, UCD, Broadcom FASTPATH: shared by many unrelated products
SKIP_ENT = {9, 29671}                        # Cisco and Meraki: handled by the hand-built Cisco batches

import yaml
oses = []
for f in sorted(glob.glob(os.path.join(src, 'librenms-definitions/resources/definitions/os_detection/*.yaml'))):
    try: y = yaml.safe_load(open(f, encoding='utf-8'))
    except Exception: continue
    prefixes = []
    for d in (y.get('discovery') or []):
        if not isinstance(d, dict): continue
        v = d.get('sysObjectID') or []
        for p in ([v] if isinstance(v, str) else v):
            p = str(p).strip().lstrip('.')
            if re.fullmatch(r'1\.3\.6\.1\.4\.1(\.\d+)+', p): prefixes.append(p)
    ents = sorted({int(p.split('.')[6]) for p in prefixes})
    oses.append({'os': y['os'], 'text': str(y.get('text', y['os'])), 'type': y.get('type', 'network'),
                 'icon': str(y.get('icon') or ''), 'mib_dir': str(y.get('mib_dir') or ''),
                 'nvd': str((y.get('nvd') or {}).get('vendor', '')), 'prefixes': sorted(set(prefixes)), 'ents': ents})

KCAT = {'access_point': 'wireless', 'firewall': 'firewall', 'nas': 'storage', 'printer': 'printer', 'server': 'server', 'switch': 'network', 'ups': 'power', 'generic': 'network'}
lib_prefixes = [p for o in oses for p in o['prefixes']]
def under_lib(oid): return any(oid == p or oid.startswith(p + '.') for p in lib_prefixes)
for f in sorted(glob.glob(os.path.join(src, 'kaleidoscope-snmp-profiles/profiles/**/*.yaml'), recursive=True)):
    try: y = yaml.safe_load(open(f, encoding='utf-8'))
    except Exception: continue
    if not isinstance(y, dict) or not y.get('slug'): continue
    pre = []
    for mp in (y.get('matchPatterns') or []):
        if isinstance(mp, dict) and str(mp.get('field', '')).lower() == 'sysobjectid':
            lit = re.match(r'[\d.]+', str(mp.get('pattern', '')).lstrip('.'))
            if lit and ENT_OID.match(lit.group(0).rstrip('.')): pre.append(lit.group(0).rstrip('.'))
    pre = sorted(set(pre))
    if not pre or all(under_lib(p) for p in pre): continue
    oses.append({'os': 'k-' + y['slug'], 'text': str(y.get('name', y['slug'])), 'type': KCAT.get(y.get('deviceCategory'), 'network'),
                 'icon': '', 'mib_dir': '', 'nvd': str(y.get('vendor', '')), 'prefixes': pre, 'ents': sorted({int(p.split('.')[6]) for p in pre}),
                 'via': 'kaleidoscope'})
LCAT = lambda c: ('firewall' if re.search('firewall', c, re.I) else 'wireless' if re.search('access point|wireless', c, re.I) else
                  'printer' if re.search('printer', c, re.I) else 'storage' if re.search('nas|storage|tape', c, re.I) else
                  'power' if re.search('ups|power', c, re.I) else 'server' if re.search('server|computer|blade', c, re.I) else
                  'voice' if re.search('phone', c, re.I) else 'management' if re.search('management', c, re.I) else 'network')
all_prefixes = [p for o in oses for p in o['prefixes']]
groups_l = defaultdict(list)
for oid, m in models_by_oid.items():
    if m['sources'] == {'mib'} or not m['vendor']: continue
    if int(oid.split('.')[6]) in GENERIC: continue
    if any(oid == p or oid.startswith(p + '.') for p in all_prefixes): continue
    groups_l[(m['vendor'], LCAT(m['category']))].append(oid)
for (vendor, cat), oids in groups_l.items():
    ents = sorted({int(o.split('.')[6]) for o in oids})
    oses.append({'os': 'l-' + norm(vendor)[:24] + '-' + cat, 'text': f'{vendor} {cat} devices', 'type': cat, 'icon': '', 'mib_dir': '',
                 'nvd': vendor, 'prefixes': [], 'ents': ents, 'exact': sorted(oids), 'via': 'lists'})

# brand matching keys
STOP = {'the', 'and', 'of', 'formerly', 'including', 'older', 'new', 'smart', 'home', 'network', 'networks', 'systems'}
def keys(name):
    first = re.split(r'\s*/\s*|,', name)[0]
    words = [w for w in re.findall(r'[A-Za-z0-9][A-Za-z0-9&+-]*', first)]
    k = set()
    if words:
        if len(words) >= 2: k.add(norm(words[0] + words[1]))
        if len(norm(words[0])) >= 4 and norm(words[0]) not in STOP: k.add(norm(words[0]))
    return k

def os_fields(o):
    f = {norm(o['icon']), norm(o['mib_dir']), norm(o['nvd']), norm(o['os'].split('-')[0].split('_')[0]), norm(o['text'].split()[0]) if o['text'] else ''}
    for e in o['ents']:
        if e in GENERIC: continue
        org = clean_org(iana.get(e, ''))
        if org: f.add(norm(org.split()[0])); f.add(norm(' '.join(org.split()[:2])))
    f.discard('')
    return f

def words(s): return {w for w in re.findall(r'[a-z0-9]{3,}', s.lower()) if w not in STOP}
matches = defaultdict(list)   # brand index -> os list (each OS goes to its single best brand entry)
company = defaultdict(set)    # brand index -> brand indexes that matched the same OS (same company)
# LibreNMS definitions whose prefixes span unrelated makers, so the brand match picks the wrong company.
# microsemitime: Symmetricom/Microsemi time servers (9070.1.2) plus one Hikvision prefix (39165.1.6). It became a
# Hikvision "SyncServer" family and branded TimeProvider and SyncServer units as Hikvision. Without it, 9070 IDs
# fall back to their IANA maker.
SKIP_OS = {'microsemitime'}
for o in oses:
    if o['os'] in SKIP_OS: continue
    fields = os_fields(o)
    real = set(o['ents']) - GENERIC
    cands = []
    for i, b in enumerate(brands):
        ent = bool(set(b['ent']) & real)
        key = bool(keys(b['name']) & fields)
        if not (ent or key): continue
        if not real and not key: continue
        if set(b['ent']) and set(b['ent']) <= GENERIC and not (set(b['ent']) & set(o['ents'])): continue
        score = 3 * ent + 2 * key + len(words(b['name']) & (words(o['text']) | words(o['os'].replace('-', ' '))))
        cands.append((score, -i, i))
    if not cands: continue
    cands.sort(reverse=True)
    best = cands[0][2]
    matches[best].append(o)
    for _, _, i in cands:
        if i != best: company[i].add(best)

# conflicts: the sources name a different maker, or model names with nothing in common
src_names = defaultdict(dict)   # oid -> source -> (vendor, model)
def note_src(oid, srcn, vendor, model):
    oid = oid.strip().lstrip('.')
    if ENT_OID.match(oid): src_names[oid][srcn] = (vendor or '', model or '')
for r in csv.DictReader(open(os.path.join(src, 'out/products.csv'), encoding='utf-8')): note_src(r['sysObjectID'], 'mib', r['vendor'], r['description'] or r['name'])
if os.path.exists(sysoid):
    for oid, v in json.load(open(sysoid, encoding='utf-8')).items(): note_src(oid, 'sysobjectid-list', v.get('vendor', ''), v.get('model', ''))
if os.path.exists(fusion):
    for l in open(fusion, encoding='utf-8', errors='ignore'):
        parts = l.rstrip('\n').split('\t')
        if l[:1].isdigit() and len(parts) >= 4: note_src('1.3.6.1.4.1.' + parts[0].strip(), 'fusioninventory', parts[1], parts[3])
def toks(s): return {t for t in re.findall(r'[a-z0-9]{2,}', re.sub(r'(?<=[a-z])(?=[A-Z0-9])', ' ', s).lower()) if not t.isalpha() or len(t) > 3}
def conflict(oid):
    # The enterprise number fixes the maker, so different maker names are old or new company names, not conflicts.
    # A maker MIB settles any disagreement. Only two ID lists naming unrelated models is a conflict.
    n = src_names.get(oid, {})
    if 'mib' in n: return ''
    a, b = n.get('sysobjectid-list', ('', ''))[1], n.get('fusioninventory', ('', ''))[1]
    if not a or not b: return ''
    na, nb = norm(a), norm(b)
    if na in nb or nb in na: return ''
    if toks(a) & toks(b): return ''
    return f'model differs: {a} / {b}'
claimed = set()
def models_under(prefixes):
    out = []
    for oid, m in models_by_oid.items():
        if any(oid == p or oid.startswith(p + '.') for p in prefixes): out.append(m)
    return sorted(out, key=lambda m: [int(x) for x in m['oid'].split('.')])
def verified(m):
    n = len(m['sources']) + (1 if under_lib(m["oid"]) else 0)
    return 'mib' in m['sources'] or n >= 3

def brand_label(o, b):
    for e in o['ents']:
        if e in labels: return labels[e]
    for e in o['ents']:
        if e in iana and e not in GENERIC: return clean_org(iana[e])
    return re.split(r'\s*/\s*|,|\(', b['name'])[0].strip()

# ---- families
rows, used, target = [], set(), []
for i, b in enumerate(brands):
    for o in matches.get(i, []):
        specific = [p for p in o['prefixes'] if int(p.split('.')[6]) not in GENERIC]
        ent_ok = [e for e in o['ents'] if e not in GENERIC]
        models = models_under(specific) if specific else [models_by_oid[x] for x in o.get('exact', [])]
        target.append((b, o, specific, models))
        if not (specific or models) or set(ent_ok) & SKIP_ENT or o['os'] in used: continue
        used.add(o['os'])
        vendor = brand_label(o, b)
        fid = re.sub(r'[^a-z0-9]+', '-', (norm(vendor)[:20] + '-' + o['os']).lower()).strip('-')
        if fid in existing: continue
        nver = sum(1 for m in models if verified(m))
        documented = nver > 0 and nver >= len(models) / 2
        mibv = next((m['vendor'] for m in models if 'mib' in m['sources']), '')
        via = o.get('via', 'librenms')
        src_url = (f'https://github.com/netdisco/netdisco-mibs/tree/master/{mibv}' if mibv else
                   f'https://github.com/librenms/librenms/blob/master/resources/definitions/os_detection/{o["os"]}.yaml' if via == 'librenms' else
                   'https://github.com/kaleidoscope-snmp/kaleidoscope-snmp-profiles' if via == 'kaleidoscope' else
                   'https://github.com/fusioninventory/sysobject.ids')
        row = {
            'id': fid, 'type': TYPE.get(o['type'], 'NetworkEquipment'), 'vendor': vendor, 'family': o['text'],
            'description': (f"{vendor} devices running {o['text']}, recognised by their SNMP object ID." if via != 'lists'
                            else f"{vendor} {o['type']} models, recognised by their exact SNMP object IDs."),
            'snmp_enterprise': ent_ok, 'snmp_objectid': specific,
            'ports_udp': [161],
            'manage': 'SNMP; see the vendor documentation for web and CLI management.',
            'confidence': 'documented' if documented else 'community',
            'source': src_url,
            'talk': [{'via': 'snmp', 'port': 161, 'proto': 'udp', 'access': 'read-only', 'gives': ['model', 'firmware', 'uptime', 'interfaces'],
                      'where': 'SNMPv2-MIB sysObjectID and sysDescr; ENTITY-MIB; IF-MIB'}],
            'special': ['Recognised through SNMP: the agent (UDP 161) must be enabled and allow this scanner.'],
            'notes': (f'{nver} of {len(models)} models verified (maker MIB, or 3+ sources agree). ' if models else
                      f'Object ID prefix from {via}; needs the maker\'s MIB or 3 sources to count as verified. ')
                     + 'Ports beyond SNMP, and current/legacy status, still to research.',
        }
        if not specific: del row['snmp_objectid']
        if models:
            row['models'] = [{'model': model_label(m)[:80], 'oid': m['oid'],
                              **({'description': m['desc'][:200]} if m['desc'] and m['desc'] != model_label(m) else {})} for m in models]
        rows.append(row)

os.makedirs(os.path.join(intake, 'G01-repo-families'), exist_ok=True)
with open(os.path.join(intake, 'G01-repo-families/devices.jsonl'), 'w', encoding='utf-8', newline='\n') as f:
    for r in rows: f.write(json.dumps(r, ensure_ascii=False) + '\n')
with open(os.path.join(intake, 'G01-repo-families/sources.md'), 'w', encoding='utf-8', newline='\n') as f:
    f.write('# Families generated from repository data\n\nMade by `tools/research/targets.py`.\n\n'
            '- Models and sysObjectIDs: makers\' MIB files as mirrored in https://github.com/netdisco/netdisco-mibs (counts as manufacturer documentation).\n'
            '- Family names, categories and sysObjectID prefixes: facts read from LibreNMS OS detection (https://github.com/librenms/librenms, GPL; no expressions copied).\n'
            '- Brand names: IANA Private Enterprise Numbers, https://www.iana.org/assignments/enterprise-numbers.txt\n')

# ---- target list
with open(out_csv, 'w', newline='', encoding='utf-8') as f:
    w = csv.writer(f)
    w.writerow(['group', 'brand', 'family', 'category', 'sysObjectID_prefixes', 'model', 'model_sysObjectID', 'model_description', 'sources', 'verified', 'conflict', 'status'])
    for b, o, specific, models in target:
        if not models:
            w.writerow([b['group'], b['name'], o['text'], o['type'], ' '.join(specific), '', '', '', o.get('via', 'librenms'), '', 'look up'])
        for m in models:
            w.writerow([b['group'], b['name'], o['text'], o['type'], ' '.join(specific), model_label(m), m['oid'], m['desc'],
                        ' '.join(sorted(m['sources'])), 'yes' if verified(m) else 'no', conflict(m['oid']), 'look up'])

by_brand = defaultdict(list)
for b, o, specific, models in target: by_brand[(b['group'], b['name'])].append((o, specific, models))
groups = []
for b in brands:
    if b['group'] not in groups: groups.append(b['group'])
with open(out_md, 'w', encoding='utf-8', newline='\n') as f:
    nb = sum(1 for b in brands if (b['group'], b['name']) in by_brand)
    nc = sum(1 for i, b in enumerate(brands) if (b['group'], b['name']) not in by_brand and company.get(i))
    f.write('# Network Suite — Device Target List\n\n'
            'Generated by `DOrlos-Network-Engine/tools/research/targets.py` from downloaded repository data. Rebuild it rather than editing by hand.\n\n'
            f'- **{len(brands)} brands** from Appendix B of the research brief: **{nb}** have families in the repository data, **{nc}** are covered under another entry for the same company, and **{len(brands) - nb - nc}** need research from scratch (listed per group).\n'
            f'- **{len(rows)} families** are already loaded as device rows in `data-intake/G01-repo-families/` (Cisco and Meraki are in the B02–B06 batches).\n'
            f'- **{sum(len(t[3]) for t in target)} models** with exact sysObjectIDs; **{sum(1 for t in target for m in t[3] if verified(m))}** already verified (maker MIB, or 3+ sources agree).\n'
            '- Sources: makers\' MIB files (netdisco-mibs, mibs-chenweil, Synology), snmp-sysobjectid (MIT), FusionInventory sysobject.ids (GPL, corroboration), LibreNMS and Kaleidoscope family definitions.\n'
            '- Every model with its exact sysObjectID is in the companion CSV: `Network Suite — Device Target List.csv` (same folder).\n\n'
            '## What to research for each family\n\n'
            '1. **Status:** is the family (or each model) currently supported, end-of-sale or end-of-support? Current products first; legacy after every brand is done.\n'
            '2. **Ports:** the listening ports beyond SNMP (web UI, SSH, APIs, discovery), marking optional ones.\n'
            '3. **Other signals:** web page title, TLS certificate names, mDNS/UPnP, DHCP vendor class, CDP/LLDP model strings.\n'
            '4. **Brands marked "research from scratch":** find their product families first, then do 1–3.\n\n'
            + (f'- **Cisco:** its {sum(1 for _ in open(os.path.join(src, "out/cisco-unassigned.csv"), encoding="utf-8")) - 1} remaining MIB models (mostly older lines) are in `DOrlos-Network-Engine/research-sources/out/cisco-unassigned.csv`; the rest are already attached to the B02–B06 Cisco rows.\n\n'
               if os.path.exists(os.path.join(src, 'out/cisco-unassigned.csv')) else '') +
            '5. **Get the maker\'s MIB files** for every brand in the last section ("Get the maker\'s MIB files"): their models are unverified or the sources disagree. Download the MIBs from the maker\'s support site into `DOrlos-Network-Engine/research-sources/maker-mibs/<brand>/` and the list is rebuilt from them.\n\n'
            'Verified means the maker\'s own documentation (including MIB files) or three or more different URLs that agree.\n\n')
    for g in groups:
        f.write(f'## {g}\n\n')
        missing, covered = [], []
        for b in [x for x in brands if x['group'] == g]:
            fams = by_brand.get((g, b['name']))
            if not fams:
                idx = brands.index(b)
                if company.get(idx): covered.append(f"{b['name']} (see {brands[min(company[idx])]['name']})")
                else: missing.append(b['name'])
                continue
            f.write(f'### {b["name"]}\n\n| Family | Category | sysObjectID prefix | Models | Verified |\n|---|---|---|---|---|\n')
            for o, specific, models in sorted(fams, key=lambda t: t[0]['text'].lower()):
                pre = ", ".join(specific[:3]) + (" …" if len(specific) > 3 else "") or ("(exact IDs per model)" if models else "(sysDescr only)")
                f.write(f'| {o["text"]} | {o["type"]} | {pre} | {len(models)} | {sum(1 for m in models if verified(m))} |\n')
            f.write('\n')
        if covered:
            f.write('**Covered under another entry for the same company:** ' + ' · '.join(covered) + '\n\n')
        if missing:
            f.write('**Research from scratch:** ' + ' · '.join(missing) + '\n\n')
    # brands whose models need the maker's MIB files
    need = []
    for (g, bn), fams in by_brand.items():
        ms = [m for _, _, models in fams for m in models]
        unv = sum(1 for m in ms if not verified(m)); con = [m for m in ms if conflict(m['oid'])]
        if unv or con: need.append((g, bn, len(ms), unv, len(con), con[:3]))
    f.write("## Get the maker's MIB files\n\n"
            "These brands have models that are unverified (fewer than three sources and no maker MIB) or where the sources disagree. "
            "Get the brand's MIB files (look for a products, SMI, registration or chassis MIB) from the maker's support site and save them under "
            "`DOrlos-Network-Engine/research-sources/maker-mibs/<brand>/`.\n\n"
            "| Group | Brand | Models | Unverified | Conflicts | Example conflicts |\n|---|---|---|---|---|---|\n")
    for g, bn, n, unv, nc_, ex in sorted(need, key=lambda t: (-t[4], -t[3])):
        f.write(f"| {g.split()[0]} | {bn} | {n} | {unv} | {nc_} | {'; '.join(m['oid'] + ' ' + conflict(m['oid'])[:70] for m in ex)} |\n")
    f.write('\n')
print('need-mib brands', len(need), 'conflicts', sum(t[4] for t in need))
print('covered-by-company', sum(1 for i in range(len(brands)) if company.get(i) and not matches.get(i)))
print('brands', len(brands), 'matched', sum(1 for b in brands if (b['group'], b['name']) in by_brand), 'families', len(rows),
      'documented', sum(1 for r in rows if r['confidence'] == 'documented'), 'models', sum(len(r.get('models', [])) for r in rows))
