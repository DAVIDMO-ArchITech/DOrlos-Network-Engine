# Changelog

Versions of D.Orlo's Network Engine. The engine has its own version, separate from the apps built on it: a fix that only touches the engine bumps only this one.

## 0.52.0 (2026-12-28)

The MAC database's third source is now runZero's mac-tracker, in place of maclookup.app.

- **runZero mac-tracker replaces maclookup.app.** It's MIT-licensed, synced with IEEE twice a day, and holds every IEEE add, change and delete since about 1998. Blocks IEEE has withdrawn keep the last owner they had. 59,850 blocks from 34,308 makers (was 59,678).
- **Checked against Nmap's list and Ringmast4r's OUI-Master-Database.** Neither has a block we don't. We hold 81 that Ringmast4r doesn't (79 registered since its last build, plus 2 current IEEE blocks it drops), and 4 owner names IEEE changed on Dec 21–24 are already current here.
- **Virtual machine NICs are named.** QEMU / KVM (52:54:00, used by Proxmox and libvirt), Bochs, PearPC and Cooperative Linux never registered a block, so no registry lists them. They're built in now, typed as Virtual Machine.
- **A KVM guest is no longer called a phone with a private address.** 52:54:00 has the locally administered bit set, like a randomized Wi-Fi MAC. A MAC now counts as randomized only when no maker matches it (`SharedScan`).
- **Blocks IEEE lists more than once keep every owner.** 08:00:30 reads "Network Research Corporation / Royal Melbourne Inst of Tech / CERN", not just the last row.

## 0.51.1 (2026-12-26)

Quiet wrong answers found in a review. None of them crashed anything.

- **A lost UDP packet no longer hides a device's SNMP, NetBIOS name or Bonjour name.** Each was one packet and one wait. If the question or the answer got lost, the device looked as if it had no SNMP (no model, printer serial, supplies or switch port) or no name, and the result changed from scan to scan. Now the question goes out again halfway through the timeout when nothing has come back (`UdpAsk`). The total wait stays the same, so scans take no longer.
- **A late SNMP answer to an earlier request is skipped** instead of ending the request. Before, the right answer arriving a moment later was thrown away.
- **A web page that never finishes no longer holds the scan of that address.** HttpClient's timeout stops once the headers arrive when it reads them first, so a device that trickled its page out kept that address busy until the scan was stopped. One deadline now covers the whole page.
- **Wi-Fi devices get a switch port, behind their access point.** An access point announces "bridge" and "WLAN access point" over LLDP. It was taken for a switch, so its port counted as an uplink and the devices behind it were never placed. It now counts as an edge device, like a phone.
- Removed old code nothing used: the first SNMP reader (`Snmp.GetSystemAsync` with a community string, `BuildGet`, `ParseResponse`). `SnmpClient` replaced it.
- Removed `docs/ROADMAP.md` (out of date; the [project board](https://github.com/users/DAVIDMO-ArchITech/projects/3) is the plan) and a research hand-off script.
- 6 new tests (149 in all).

## 0.51.0 (2026-12-26)

- **The device classifier is in the engine** (`DeviceClassifier`). It was the Multi-Net Scanner's: every clue a scan collected (UPnP, SNMP and the device database, discovery answers, web pages, names, ports, MAC maker, TTL, greetings) votes for a type with a weight, and the strongest total wins. It keeps every vote and its reason, so apps can still show "Why we think so" and a close second. Services a computer runs still count for almost nothing. Apps pass a `DeviceClues` and get a `DeviceVerdict` back (type, confidence, reason, votes, OS guess).
  - The move changes no answer. Old and new were run side by side on the demo network and on 20,000 generated devices: type, confidence, reason, every vote, the OS guess and the evidence all matched.
  - The text rules gain the maker words IT.Show recognizes devices by: FortiOS, SonicOS, GlobalProtect, Gaia Portal, SmartConsole, Fireware, Firebox, Cyberoam, ZyWALL, USG FLEX, Zyxel ATP, ASDM, Firepower and Netgate (firewall); Arista, PowerSwitch and J-Web (network equipment); WebFig and AsusWRT (router); vSphere (hypervisor); HP Embedded Web Server (printer).
- **The evidence list is in the engine** (`EvidenceBuilder`): every fact known about a device, with its source, time and confidence (1 to 100). The Scanner shows it in reports and saves it in .mnscan v2.
- **Any app can read .mnscan files** (`SharedScan`). Version 2 keeps the saved votes and evidence. Version 1 files get both worked out again from the facts they do have. A file from a newer format is refused with a message that says so.
- Fixes found in a real scan:
  - A Bonjour name plus TTL 64 no longer reads "Apple / Linux" when the MAC maker is known and isn't Apple (a Roku said "Apple / Linux").
  - Google Cast no longer fills in "Google" as the maker when the device doesn't name one (a Vizio TV with Cast built in read "Google").
  - AirPlay answers that put a device UUID where the serial number goes (Roku) no longer give a serial.
  - A discovery answer with no model gives the reason "answers Google Cast" instead of "Google Cast: media".
  - `ScannedDevice.Name` skips a Bonjour name that is only the serial number (Rokus advertise themselves that way).
- 29 new tests (143 in all).

## 0.50.6 (2026-12-25)

- **Listening needs Windows 10 2004 or later, and now says so.** Packet Monitor (pktmon) is in Windows 10 from version 1809, but converting its captures to pcapng (`pktmon etl2pcap`) and its real-time view arrived in version 2004 (build 19041). On 1809 to 1909, `PktMonListener` started, captured, and then heard nothing, because no round could be converted. `PktMonListener.IsAvailable` is now false before build 19041 (new `MinimumBuild`), and `Start` says what's needed. Sources: Microsoft's `pktmon etl2pcap` and Packet Monitor pages (in-box from build 19041), SANS ISC diary 26186 (pktmon in the October 2018 update; pcapng conversion added in the May 2020 update). Found while making the Multi-Net Scanner 3.0 video.

## 0.50.5 (2026-12-25)

- **VLAN IDs from tagged frames.** The frame parser already stepped past 802.1Q and QinQ tags to decode tagged ARP, LLDP and CDP; it now keeps each tag's VLAN ID too (`TagVlans` on `ArpSeen` and `NeighborAnnouncement`, outer tag first, priority bits removed). Together with the port VLAN that LLDP and CDP announce (`Vlan`), the engine can tell which VLAN a frame travelled on. Apps decide what to show; the trunk view builds on this.
- New test (QinQ outer + inner tag, untagged frame). Found while making the Multi-Net Scanner 3.0 video.

## 0.50.4 (2026-12-25)

- **The engine holds the port knowledge; apps only decide how to use it.** Port lists that lived in code (the engine's own and the Multi-Net Scanner's) are now in `src/Engine/Data/port-lists.json`, merged so nothing any app had is lost:
  - `probe-http` (web pages worth reading) gains the Scanner's 8081, 3000, 5000, 9000 and 7547; `probe-https` gains its 5001 and 4433.
  - `probe-greeting` is now the full set of services that greet in plain text (21, 22, 23, 25, 110, 143, 587, 3306, 5900, 5901), which `Banners.Ports` reads. TLS and binary ports (465, 993, 995, 1883) were in the old code list but never gave a greeting.
  - New lists: `probe-device` (where devices keep their own services; `DeviceProbes.Ports` reads it), `knock` (ports that devices ignoring ping still answer) and `probe-retry` (ports worth a second, gentle try on a device with flood protection).
  - New `PortLists` accessors: `WebPages`, `SecureWebPages`, `Greeting`, `DeviceServices`, `Knock`, `Retry`.
- IT.Show reads `probe-http`, `probe-https` and `probe-greeting`, so when it identifies a device it now also knocks on the merged-in ports. That's more coverage, at the cost of a few more knocks per device.
- New test: every list keeps every port its old copies had. Found while making the Multi-Net Scanner 3.0 video (smoke-test finding #5).

## 0.50.3 (2026-12-25)

- **Real meanings for ports that only had an unrelated IANA name.** New research batch `data-intake/S01-smoke-test-fixes`, each entry cited (see its `sources.md`):
  - TCP 1443 is **Sonos** secure control (Sonos's own firewall article). It read "ies-lm".
  - TCP 4070 is the **HID VertX / Edge** door-controller host connection (LenelS2, Senstar, AxxonSoft), then **Spotify Connect** on Sonos speakers (Sonos). UDP 4070 is HID's controller discovery service (SecurityWeek, Security Affairs, Genetec). It read "TrIPE". With 0.50.2's device-aware names, a door controller shows "HID VertX" and a Sonos shows "Spotify Connect".
  - The official IANA names stay, ranked after ours.
- **The FortiGate family's usual ports** grow from 443 to 443, 22, 80, 541, 8013 and 703, from Fortinet's FortiOS 7.4 incoming-ports table, so the smart second pass checks a FortiGate's management, Security Fabric and HA ports.
- The reference database is rebuilt: **347 known port services** (was 343); 393 port/protocol pairs now carry more than one meaning.
- New test. Found while making the Multi-Net Scanner 3.0 video (smoke-test finding #7).

## 0.50.2 (2026-12-25)

- **Port names can follow what the device told us.** New `PortDatabase.BestFor`, plus `Short` and `Describe` overloads that take the device's type and maker. A port with several meanings now gets the one that fits the device: first a service named for its maker, then one linked to its device type, then the usual ranking. A Hikvision camera's 8000 reads "Hikvision", not "HTTP-alt"; a router's 8080 reads "RouterOS proxy". Makers shorter than four letters ("HP") never match by name. The old overloads are unchanged.
- New test. Found while making the Multi-Net Scanner 3.0 video (smoke-test finding #6).

## 0.50.1 (2026-12-25)

- **Time servers are no longer filed under Hikvision.** A LibreNMS definition (`microsemitime`) lists Symmetricom/Microsemi time server IDs (enterprise 9070) beside one Hikvision prefix (39165), so the family builder made it a Hikvision "SyncServer" family. Four models (S350, TimeProvider 5000, SyncServer S600, TimeProvider 4100) showed as Hikvision. The family is removed and the builder (`tools/research/targets.py`) now skips that definition, so those IDs name their own IANA maker, Symmetricom. Hikvision's own enterprise still names Hikvision.
- The device database is rebuilt: **694 families, 14,513 exact models** (was 695 and 14,517). The rebuild also picked up one new IANA service name.
- New tests for both cases. Found while making the Multi-Net Scanner 3.0 video (smoke-test finding #2).

## 0.1.0

The first version, shipped inside Multi-Net Scanner 2.0.0.
