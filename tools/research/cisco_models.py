"""Attach Cisco models (CISCO-PRODUCTS-MIB, via netdisco-mibs) to the hand-built Cisco families.
Usage: python -I cisco_models.py <research-sources> <data-intake>
First matching rule wins, so specific rules come first. Unmatched models are written to
research-sources/out/cisco-unassigned.csv for the target list."""
import csv, glob, json, re, sys
src, intake = sys.argv[1:3]
P = [r for r in csv.DictReader(open(src + '/out/products.csv', encoding='utf-8'))
     if r['vendor'] == 'cisco' and r['sysObjectID'].startswith('1.3.6.1.4.1.9.')]
RULES = [  # (family id, regex over "mibname description")
 ('cisco-wlc-9800-cl', r'C9800-?CL'), ('cisco-wlc-9800-l', r'C9800-?L\b|C9800L|CW9800L'),
 ('cisco-wlc-9800-40-80', r'C9800-?(40|80)|CW9800[MH]|AIR-CT9880'),
 ('cisco-wlc-2100', r'Wlc21\d\d|WLC ?21\d\d|AIR-WLC21'), ('cisco-wlc-4400', r'Wlc44\d\d|AIR-WLC44|4400 Series Wireless'),
 ('cisco-wlc-wism2', r'WiSM2|WISM2'), ('cisco-wlc-2500', r'2504|2500 [Ss]eries Wireless'), ('cisco-wlc-3500', r'3504'),
 ('cisco-wlc-5500', r'55(08|20)Wlc|5500 series Wireless|5500Wlc|AIR-CT55|5520Wlc'), ('cisco-wlc-7500-flex', r'Flex ?7500|7510|ct7500|AIR-CT75'),
 ('cisco-wlc-8500', r'85(10|40)|8500 [Ss]eries Wireless|AIR-CT85'), ('cisco-wlc-virtual', r'[Vv]irtual Wireless|vWLC|AIR-CTVM'),
 ('cisco-firepower-9300-chassis', r'Fpr9\d{3}|FirePOWER 9\d{3}'), ('cisco-firepower-4100-chassis', r'Fpr41\d\d|FirePOWER 41\d\d'),
 ('cisco-firepower-3100-4200', r'Fpr(31|42)\d\d|FirePOWER (31|42)\d\d|Secure Firewall (31|42)\d\d'),
 ('cisco-firepower-2100-ftd', r'Fpr21\d\d|FirePOWER 21\d\d'), ('cisco-firepower-1000', r'Fpr10\d\d|FirePOWER 10\d\d|Secure Firewall 12\d\d|CSF12\d\d'),
 ('cisco-secure-firewall-200-6100', r'Secure Firewall (2\d\d|61\d\d)\b|CSF-?(2\d\d|61\d\d)'),
 ('cisco-fmc', r'FirePOWER Management Center|Firewall Management Center|FMC\d'), ('cisco-isa-3000', r'ISA ?3000|1783SA'),
 ('cisco-asa-5500x-firepower', r'ASA55\d\dX.*(SFR|Firepower)|5500-X with FirePOWER'),
 ('cisco-asa-5500x', r'ASA ?55\d\d-?X|asa55\d\dx|ASA5506|ASA5508|ASA5516|ASA5525|ASA5545|ASA5555|ASA5585'),
 ('cisco-asa-legacy-pix', r'ASA55(05|10|20|40|50|80)s[cy]|PIX|ASA ?55(05|10|20|40|50|80)\b|asa55(05|10|20|40|50|80)'),
 ('cisco-catalyst-smart', r'C9(350|550|610)'), ('cisco-wlc-9800-embedded-switch', r'^$'),
 ('cisco-catalyst-9000-switch', r'Cat9[2-6]\d\d|C9[2-6]00[\w-]*|Catalyst 9[2-6]00'),
 ('cisco-ie9300-ie3x00', r'IE9[1-3]\d\d|IE3[1-5]\d\d|Catalyst IE9300|Catalyst IE3[1-5]00'),
 ('cisco-industrial-ethernet', r'RAIE|Stratix|IE-?(1000|2000|3000|3010|4000|4010|5000)|\bIE[1-5]0\d\d|ciscoIe[1-5]0'),
 ('cisco-cgs-me', r'CGS-?2520|ME-?34\d\dE?|ME 34'),
 ('cisco-catalyst-compact', r'(2960|3560)C[XG]?-|WS-C(2960|3560)C|C2960C|C3560C|29608TCS|3560CX'),
 ('cisco-catalyst-micro-building', r'CDB-|CMICR'),
 ('cisco-catalyst-1000-1200', r'C1[023]00-|Catalyst 1[023]00|ciscoC1[023]00'),
 ('cisco-catalyst-2960', r'2960'), ('cisco-catalyst-3650-3850', r'3[68]50'),
 ('cisco-catalyst-legacy-access', r'29[05]0|35[56]0|3750|WS-C3[57]'),
 ('cisco-catalyst-4900', r'49[24]8|Cat49\d\d|WS-C49'), ('cisco-catalyst-4500', r'45\d\d|Cat4[05]\d\d|cat4k'),
 ('cisco-catalyst-6500-6800', r'C65\d\d|C68\d\d|6500|6800|Cat6k|Catalyst 6000'),
 ('cisco-nexus-2000-fex', r'N2K|Nexus ?2\d{3}'), ('cisco-nexus-5000-6000', r'N[56]K|Nexus ?[56]\d{3}'),
 ('cisco-nexus-3550', r'3550-?[FHT]|Nexus 3550'), ('cisco-mds', r'MDS|DS-C9'),
 ('cisco-nexus', r'N[379]K|Nexus ?[379]\d{3}|Nexus'),
 ('cisco-catalyst-pon', r'CGP-'),
 ('cisco-cbs-sg-smb-switch', r'CBS(25|35)0|Cbs(25|35)0|SG3[05]0|SG550X|SF3[05]0'), ('cisco-sg-older', r'S[GF](200|300|500)'),
 ('cisco-business-110-220', r'CBS220|Cbs220'),
 ('cisco-secure-router-8000', r'8[1-6]00 Series Secure Router|C8[1-6]\d\d-G2|Secure Routers'),
 ('cisco-catalyst-8000-edge', r'C8[235]00|Catalyst 8[235]00|C8000V|8000V Edge|C8[235]\d\d'),
 ('cisco-isr-4000', r'ISR ?4\d{3}|isr4\d{3}'), ('cisco-isr-1000', r'C11\d\d|ISR ?11\d\d|ISR1100'),
 ('cisco-isr-900', r'C9[23]\d-|ciscoC9[23]\d'), ('cisco-isr-800', r'\b(cisco|C)8[1-9]\d[A-Z]|8[1-9]\d router'),
 ('cisco-isr-g2', r'(19|29|39)[0-9]{2}(?!\d)'), ('cisco-asr-1000', r'ASR ?1\d{3}|asr1\d{3}'),
 ('cisco-asr-900', r'ASR ?9(0\d|20)\b|asr9(0\d|20)'), ('cisco-ios-xr-sp', r'ASR ?9\d{3}|NCS|asr9k|ciscoNcs|8[0-9]{3}-'),
 ('cisco-industrial-routers', r'\bIR ?(8\d\d|1[01]\d\d|18\d\d|8[13]\d\d)|ciscoIR|ciscoIr'), ('cisco-cgr', r'CGR'),
 ('cisco-cellular-gateway', r'CG(418|522|113)'), ('cisco-vedge', r'vEdge|Viptela'),
 ('cisco-ucs-fabric-interconnect', r'UCS-?IOM|ucsIom|Fabric Interconnect|UCS-FI|6[2-5]\d\dFI|ucsFi|FI-6'),
 ('cisco-ucs-cimc', r'CIMC|Integrated Management Controller|UCSC|ucsC\d'), ('cisco-ucs-b-series', r'UCS ?B|ucsB'),
 ('cisco-ucs-s-mini', r'UCS ?S3260|UCSS3260|UCS Mini|ucsMini'),
 ('cisco-hyperflex', r'HyperFlex|\bHX\d'), ('cisco-ise', r'\bISE\b|ciscoIse|SNS-?3[4-7]\d\d|Identity Services'),
 ('cisco-esa-wsa', r'IronPort|\bESA\b|\bWSA\b|ciscoEsa|ciscoWsa|Email Security|Web Security'), ('cisco-sma', r'\bSMA\b|ciscoSma|Security Management Appliance'),
 ('cisco-secure-network-analytics', r'Stealthwatch|Network Analytics'), ('cisco-waas-ucs-e', r'\bWAE|ciscoWae|WAAS|UCS-?E\d'),
 ('cisco-industrial-wireless', r'IW\d{4}|URWB'), ('cisco-wireless-917x', r'CW917\d'),
 ('cisco-catalyst-9100-ap', r'C91[0-6]\d|CW916[246]'), ('cisco-catalyst-outdoor-ap', r'C9124|CW916[23]|CW9177'),
 ('cisco-aironet-outdoor', r'AIR-?[CL]?AP15|Aironet ?15|ap15[4-7]0'),
 ('cisco-aironet-3700-lightweight', r'AP37\d\d|ap37'), ('cisco-aironet-3800-lightweight', r'AP38\d\d|ap38'),
 ('cisco-aironet-2800-lightweight', r'AP28\d\d|ap28'), ('cisco-aironet-2700-lightweight', r'AP27\d\d|ap27'),
 ('cisco-aironet-1700-lightweight', r'AP17\d\d|ap17'), ('cisco-aironet-1830-lightweight', r'AP183|ap183'),
 ('cisco-aironet-1850-lightweight', r'AP185|ap185'), ('cisco-aironet-1810-1815-4800', r'AP181[05]|AP48\d\d|ap181|ap48'),
 ('cisco-aironet-1840-1800s', r'AP1840|1800S'), ('cisco-mobility-express', r'Mobility Express'),
 ('cisco-ip-phone-7800-8800', r'CP-?(78|88)\d\d|IP ?Phone ?(78|88)\d\d'), ('cisco-ip-phone-9800', r'DP-?98\d\d'),
 ('cisco-ata', r'ATA ?19\d'), ('cisco-webex-devices', r'Webex|Room ?Kit|Codec ?(Plus|Pro|EQ)'),
 ('cisco-telepresence-legacy', r'TelePresence|SX\d\d|MX\d00'),
]
STATUS = {'End of sale': 'end-of-sale', 'End of support': 'end-of-support', 'End of life': 'end-of-support'}
fams = {}
for f in glob.glob(intake + '/*/devices.jsonl'):
    rows = [json.loads(l) for l in open(f, encoding='utf-8') if l.strip()]
    for r in rows:
        if r['vendor'] == 'Cisco': fams[r['id']] = (f, r)
assigned, unassigned = {}, []
for m in P:
    text = m['name'] + ' ' + m['description']
    for fid, rx in RULES:
        if fid in fams and re.search(rx, text, re.I):
            assigned.setdefault(fid, []).append(m); break
    else: unassigned.append(m)
files = {}
for fid, (f, r) in fams.items():
    st = next((STATUS[k] for s in r.get('special', []) for k in STATUS if s == f'Cisco status: {k}.'), None)
    ms = assigned.get(fid, [])
    r['models'] = [{'model': (m['description'] if 0 < len(m['description']) <= 60 else m['name']), 'oid': m['sysObjectID'],
                    **({'description': m['description'][:200]} if len(m['description']) > 60 else {}),
                    **({'status': st} if st else {})} for m in ms]
    if not r['models']: del r['models']
    files.setdefault(f, [])
for f in files:
    rows = [json.loads(l) for l in open(f, encoding='utf-8') if l.strip()]
    rows = [fams[r['id']][1] if r['id'] in fams else r for r in rows]
    open(f, 'w', encoding='utf-8', newline='\n').write(''.join(json.dumps(r, ensure_ascii=False) + '\n' for r in rows))
with open(src + '/out/cisco-unassigned.csv', 'w', newline='', encoding='utf-8') as f:
    w = csv.writer(f); w.writerow(['name', 'sysObjectID', 'description'])
    for m in unassigned: w.writerow([m['name'], m['sysObjectID'], m['description']])
print('cisco models', len(P), 'assigned', sum(map(len, assigned.values())), 'unassigned', len(unassigned))
print('families with models', len(assigned), 'of', len(fams))
print('no models:', sorted(set(fams) - set(assigned)))
