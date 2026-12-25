# Engine play list

**Rule:** anything more than one app uses lives in the engine: scanning, discovery, parsing, catalogs and the device database. Each app keeps only its own screens, storage, scheduling and alerts.

Apps: **Scanner** (Multi-Net Scanner), **Monitor** (IT.Show: later an installer, a service EXE and a small DB), **Mapper** (planning only).

Status words: **done**, **next**, **planned**, **spike** (prove it works before building on it).

---

## Track 1 · Catalogs and the device database

| # | Item | What it is | Status |
|---|---|---|---|
| 1.1 | MAC makers | `oui.db`, OuiDatabase, OuiBuilder, maker → device type | **done** |
| 1.2 | Device catalog | **Massive, like the port database.** Gathering it is handed off using `C:\projects\Network Suite — Port and Device Database Research Brief.md`; batches arrive in `data-intake/`. A large categorized database of device types. Each entry has a category, a description, how we recognize it (maker, ports, banners, mDNS services, UPnP device type, SNMP sysObjectID, HTTP title, DHCP vendor class), its **likely open ports**, and how to manage it (web UI, SSH, app). Merges Scanner's `DeviceClassifier` with IT.Show's classifier. | **next** |
| 1.3 | Port database | **Built** (SQLite reference DB; IANA + our 135 known rows; both apps read it). Awaiting research rows. **Massive: every port, 0–65535, TCP and UDP separately.** Each port has its **best-known service** plus every **alternative service** seen on the same number (for example 8080: HTTP proxy, then Tomcat, Jenkins, UniFi controller...). Compiled into a compressed `ports.db`, the same way as `oui.db`, by a builder tool. Merges Scanner's `PortCatalog`. See *Port database* below. | **next** |
| 1.4 | Server port list | **Built** (`port-lists.json`, with the presets and IT.Show's probe lists). **Our** fixed list, which we edit as we go: a built-in default plus a user file that overrides it. Seeded from today's *Standard* preset. | **next** |
| 1.5 | Smart second pass | After the first pass guesses a type, scan that type's likely ports (for example a camera gets 554, 8000, 37777 and 34567). Servers stay on the server list. | planned |
| 1.6 | SNMP vendor IDs | IANA Private Enterprise Numbers (public): sysObjectID → maker. Exact sysObjectID matching (`snmp_objectid` signal) and the `device_model` table: 15,229 models in 502 families. | **done** |
| 1.7 | Device signals beyond SNMP | Many common US devices have no SNMP: home mesh Wi-Fi (**ASUS ZenWiFi**, eero, Nest Wifi), ISP gateways, cloud cameras, desk phones. Recognize them by MAC maker, web title, mDNS/UPnP names, TLS names and SIP banners. Desk phones (Yealink and others) don't need SNMP monitoring; identify them, and monitor the phone system instead. | planned |

**Look into later (deeper searches, may need human help):**
- **3CX and FreePBX:** how to identify and monitor them (web UI, SIP, APIs, any SNMP from the host).
- **AMI MegaRAC:** branded MIB set, or a MIB said to work with it (BMC in many white-box and Supermicro-style servers). Do last if it's the only holdout.
- **Hanwha, Avigilon, Sierra Wireless, Yealink:** MIB only from the device or a sign-in portal.
- **Mitel and HPE Aruba CX:** maker MIBs are marked confidential; find another route.
- MIB gathering record: `C:\projects\Network Suite — MIB Download Progress.md`.

Categories to start with:
- **Network:** router, switch, access point, firewall, modem/ONT
- **Server:** Windows, Linux, NAS, hypervisor, VM
- **Endpoint:** PC, laptop, phone, tablet
- **Media/IoT:** camera, NVR/DVR, printer, TV/streamer, speaker, smart home hub, plug, thermostat
- **Power:** UPS, PDU
- **VoIP:** desk phone, ATA
- **Industrial:** PLC, BACnet/Modbus controller
- **Gaming:** console

**Licensing:** don't copy Nmap's `nmap-services` or its fingerprint files. Their license isn't MIT-compatible. Use IANA registries and our own entries, and record where each entry came from.

### Port database

Layers, merged by the builder (later layers add alternatives; ours choose the best-known one):
1. **IANA Service Name and Port Number Registry** (official CSV, free to use). This is the backbone: every assigned port, often several services per number, TCP/UDP marked.
2. **IANA ranges** for every port with no assignment: *system* (0–1023), *registered/unassigned* (1024–49151), *dynamic/private* (49152–65535). So every one of the 65,536 numbers gets an answer.
3. **Our real-world list** (`ports-known.json`, hand-kept): services that really use a port though IANA says otherwise or nothing. Examples are 37777 Dahua, 34567 XMeye DVR, 8291 Winbox, 62078 iPhone sync, and game, IoT and malware/backdoor ports. This layer also says which service is the **best-known** one when IANA lists several.

Each record holds: port, protocol, best-known service, alternatives (name, description, source), category (web, remote access, file, mail, database, camera, printer, VoIP, industrial, gaming, IoT, malware...), the device types it points to (links to the device catalog), and a risk note (for example Telnet, SMBv1 and open Docker 2375).

Not used: Nmap's `nmap-services` (license) and Wikipedia's port list (CC BY-SA, which doesn't fit MIT code). We may read them to find gaps we then check ourselves, but we don't copy them.

## Track 2 · Shared scan core

| # | Item | Status |
|---|---|---|
| 2.1 | Move the Scanner's scan core into the engine: ping from a chosen source (IcmpSendEcho2Ex), SendARP from a source, TCP connect with source binding, `ScanSource`, `SharedScanLimits` | next |
| 2.2 | Move SNMP system info (both apps have it) | next |
| 2.3 | Move banners, HTTP title and TLS certificate readers (both apps have them) | next |
| 2.4 | **Evidence model:** every fact records its source, time and confidence; identity matching (MAC, name, serial) | planned, before Track 4 |
| 2.5 | `.mnscan` v2 built on evidence; still reads v1; Monitor imports it | planned |

The evidence model comes before the new discovery sources. Otherwise every new protocol adds its own loose fields that we'd have to untangle later.

## Track 3 · Windows built-ins (no admin, no install)

Call the Windows APIs directly rather than parsing command output. They're faster, and the output format doesn't change between languages and versions.

| # | Item | Same as | What we get |
|---|---|---|---|
| 3.1 | **Done:** neighbor table (`GetIpNetTable2`, `NeighborTable.Read`) | `arp -a`, `Get-NetNeighbor` | IPv4 **and IPv6** neighbors with MAC and state, at no cost, before any packet is sent |
| 3.2 | Adapters (`GetAdaptersAddresses`) | `ipconfig /all` | Subnets, gateways, DNS servers, DHCP server, link speed |
| 3.3 | Routes (`GetIpForwardTable2`) | `route print` | Which networks sit behind which gateway (for the Mapper) |
| 3.4 | DNS client cache | `ipconfig /displaydns` | Names this PC has already resolved |
| 3.5 | IPv6 all-nodes ping (ff02::1), then read the neighbor table | — | Every IPv6 device on the link in one shot, including ones that hide from IPv4 ping |
| 3.6 | WMI/CIM and WinRM (Monitor already has them) | `Get-CimInstance` | Windows machine details when we have credentials |

## Track 4 · Active discovery (ask the network; no capture needed)

| # | Protocol | Port | Finds | Today |
|---|---|---|---|---|
| 4.1 | UPnP / SSDP + device description XML | UDP 1900 | Routers, TVs, NAS, media, printers: model and serial | both apps → merge |
| 4.2 | mDNS / DNS-SD (Bonjour) | UDP 5353 | Apple, printers, Chromecast, HomeKit, Sonos, ESPHome | Scanner → merge |
| 4.3 | WS-Discovery (+ ONVIF for cameras) | UDP 3702 | Windows PCs, printers, IP cameras | Monitor → merge |
| 4.4 | NetBIOS node status | UDP 137 | Windows name, workgroup, MAC | both apps → merge |
| 4.5 | LLMNR | UDP 5355 | Windows names when DNS has none | new |
| 4.6 | MikroTik MNDP | UDP 5678 | MikroTik model, version, identity | new |
| 4.7 | Ubiquiti discovery | UDP 10001 | UniFi APs and switches: model, firmware, name | new |
| 4.8 | Device-specific probes | various | Cast `/setup/eureka_info` (8008), AirPlay `/info` (7000), Roku ECP (8060), IPP printer attributes (631), SSH banner, SMB/RDP host name | some exist → merge, the rest new |
| 4.9 | Industrial, **read-only** | UDP 47808, TCP 502 | BACnet Who-Is, Modbus device ID | new, opt-in only |

## Track 5 · SNMP neighbors (switch tables over SNMP; no capture)

This gets us LLDP and CDP data from the switches themselves, no admin rights or capture driver needed. It's the backbone for the Mapper.

| # | MIB | What we get |
|---|---|---|
| 5.1 | LLDP-MIB | Each switch's neighbors: which device is on which port |
| 5.2 | CISCO-CDP-MIB | The same for Cisco gear |
| 5.3 | BRIDGE-MIB / Q-BRIDGE-MIB | The MAC table: **which switch port every device is plugged into**, and its VLAN |
| 5.4 | IF-MIB, ENTITY-MIB | Port names, speeds, errors; model and serial |
| 5.5 | Router ARP table (IP-MIB) | IP ↔ MAC across subnets where our own ARP can't reach |

## Track 6 · Packet capture: reading frames as they arrive (admin)

**Why capture?** Windows raw sockets only see IP traffic. ARP, LLDP, CDP and STP are layer-2 frames, so reading them in full needs a capture driver:
- **PktMon:** built into Windows 10 1809 and later; pcapng conversion (`etl2pcap`) and real-time mode from Windows 10 2004 (build 19041), which listening needs. Needs admin. Filters by EtherType or MAC. **First choice.**
- **Npcap:** optional. The user installs it themselves, because the free license doesn't allow us to bundle it.

| # | Item | Status |
|---|---|---|
| 6.1 | **Spike result:** the PktMon streaming API (`PktMonApi.dll`) has no published header or reference pages, so we don't call it. Instead `PktMonListener` runs the documented `pktmon` command elevated (one Windows prompt; the app stays non-admin), capturing in 15-second rounds to pcapng files the engine reads. | **done** |
| 6.2 | Capture backend: PktMon (`PktMonListener`). Npcap if installed: later. Works on wired and Wi-Fi adapters (see *Wired, Wi-Fi and other adapters* below). | **done** (PktMon) |
| 6.3 | Frame parsers: ARP (request, reply, probe, announcement), LLDP (incl. LLDP-MED model and 802.1 VLAN), CDP, VLAN tags; pcapng reader. Unit-tested with hand-built frames. | **done** |
| 6.4 | "Listen" in the Scanner: Tools → Find devices (with an optional visible pktmon window, and a separate Live view console). Alongside a scan, and continuous in the Monitor service: later. | **done** (Tools) |
| 6.5 | VLANs on a trunk: the frame parser walks 802.1Q/QinQ tags, keeps each tag's VLAN ID (0.50.5) and reads the port's native VLAN from LLDP/CDP. Left to do: show the VLANs on the trunk and the devices on each, warn when the adapter driver strips tags. Switches on after testing. Scanner issue #51. | engine ready, UI next |
| 6.6 | New Listen detection rules, read-only: QinQ on an access port, a VLAN the switch doesn't list for the port, unrequested ARP replies at a high rate, a device on a new VLAN. Scanner issue #51. | planned |

What full ARP capture adds over `SendARP` (which only returns one MAC):
- **Passive discovery:** devices that block ping still use ARP, so we see everything that talks.
- **New device joining:** ARP probes (sender 0.0.0.0) and gratuitous ARP when a device comes up or changes IP.
- **IP conflicts:** two MACs claim the same IP.
- **Spoofing alert:** the gateway's MAC changes, or one MAC answers for many IPs it shouldn't.
- **Proxy ARP / routers:** one MAC serves many IPs, which marks a router or firewall.
- **Gateway redundancy:** VRRP (00:00:5E:00:01:xx) and HSRP (00:00:0C:07:AC:xx) virtual MACs.
- **Who talks to whom:** request patterns give the Mapper a rough traffic map.
- **Private (random) MACs:** the locally administered bit marks phones hiding their real maker.

Other frames to parse once capture works:
- **LLDP** (0x88CC): switch name, port, VLAN, management IP, capabilities, PoE
- **CDP** (Cisco): device ID, port, native VLAN, platform, VTP domain
- **EDP / FDP:** Extreme and Foundry/Brocade versions of the same
- **STP BPDUs:** root bridge, which reveals managed switches even when they're silent
- **DHCP** (passive): host name (option 12), vendor class (option 60), parameter list (option 55), which is a good OS fingerprint
- **IPv6 NDP:** router advertisements and every IPv6 neighbor
- **IGMP / MLD:** multicast groups (casting, IPTV, Sonos)
- **mDNS / SSDP / NetBIOS announcements:** heard passively, with no query sent
- **EAPOL:** shows the port uses 802.1X

### Wired, Wi-Fi and other adapters

- **Wired Ethernet (including USB adapters):** hears ARP broadcasts on the whole VLAN, plus LLDP/CDP from the one switch this PC is plugged into (they never cross a switch). A switch doesn't copy other devices' unicast traffic to us, so only broadcasts and our own conversations are heard.
- **Wi-Fi:** PktMon supports Wi-Fi adapters, but Windows has no monitor mode, so we hear only what the access point forwards to us: ARP broadcasts (fewer where the AP has broadcast or ARP suppression, and none from other clients on guest networks with client isolation). LLDP/CDP don't cross Wi-Fi, so expect none.
- **VPN and cellular adapters:** IP only, no Ethernet frames, so no ARP or LLDP/CDP.
- **ARP sweep and the neighbor table** work on wired and Wi-Fi alike (tested on Wi-Fi: 14 devices from a /24 in about 13 s).

## Play order

1. **Done:** MAC makers into the engine; both apps switched over.
2. **Port database, device catalog and the server port list** (1.2–1.4). **Database and port side done; device catalog tables ready, filling from research.**
3. **Move the shared scan core,** SNMP system info and banners into the engine (Track 2.1–2.3).
4. **Done:** Evidence model + `.mnscan` v2 (2.4–2.5).
5. **Done:** Windows built-ins (Track 3): adapters, routes, DNS cache, IPv6 neighbors.
6. **Done:** Active discovery pack (Track 4): WS-Discovery/ONVIF, MNDP, Ubiquiti, LLMNR, Cast, AirPlay, Roku, IPP.
7. **Done:** Smart second pass (1.5).
8. **PktMon spike** (6.1). Run it early, alongside step 5, because it decides how much of Track 6 is practical.
9. **Done (switch tables):** SNMP neighbors (Track 5). SNMP v1/v2c/v3 client, Q-BRIDGE/BRIDGE/Cisco per-VLAN MAC tables, switch port per device. Untested on a real switch.
10. **Done:** Capture backend + ARP/LLDP/CDP parsers + Listen mode (6.2–6.4), also during a scan. `ArpWatch` flags IP conflicts and a second claim on the router's address. Real capture still to test with admin.
10a. **Done:** IANA enterprise registry (about 68,000 organizations) in the reference DB, so any SNMP device names its maker.
11. **Mapper** consumes Tracks 3, 5 and 6 once both apps pass the engine's contract tests.
