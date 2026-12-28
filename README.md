<div align="center">

<img src="docs/images/banner.svg" alt="D.Orlo's Network Engine: offline network know-how for Windows apps" width="100%">

[![Latest release](https://img.shields.io/github/v/release/DAVIDMO-ArchITech/DOrlos-Network-Engine?color=7C3AED)](https://github.com/DAVIDMO-ArchITech/DOrlos-Network-Engine/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-6A717B)](LICENSE)
![.NET 11](https://img.shields.io/badge/.NET-11-512BD4)
![Windows 10 | 11](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4)
![MAC database](https://img.shields.io/badge/MAC%20blocks-59%2C678-F59E0B)
![Device database](https://img.shields.io/badge/exact%20models-14%2C513-22C55E)
![Port database](https://img.shields.io/badge/port%20names-12%2C002-F43F5E)

**[Used by D.Orlo's Multi-Net Scanner](https://github.com/DAVIDMO-ArchITech/DOrlos-Multi-Net-Scanner) · [Track development](https://github.com/users/DAVIDMO-ArchITech/projects/3) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)**

</div>

---

The shared code behind **[D.Orlo's Multi-Net Scanner](https://github.com/DAVIDMO-ArchITech/DOrlos-Multi-Net-Scanner)** and **IT.Show**: one copy of the network know-how both apps need, so a fix or a new device rule lands in both at once.

**The engine holds the knowledge. The apps decide how to use it.** No app keeps its own list of ports, makers or device rules: they read them from here.

## At a glance

| | |
|---|---|
| 🏷️ **Who made it** | 59,850 IEEE blocks from 34,308 makers in 706 KB. Longest prefix wins, about 0.2 µs a lookup. Private (randomized) MACs are spotted, never guessed. |
| 🔎 **Exactly what it is** | 14,513 exact models from 255 makers, matched on the SNMP sysObjectID, plus all ~68,000 IANA enterprise numbers behind them. |
| 🔌 **What each port means** | 12,002 port names. The device's maker decides first: 8000 on a Hikvision is "Hikvision", not "HTTP-alt". Every port list the apps scan lives here too. |
| 📡 **Ask without a login** | 18 discovery protocols, from UPnP, mDNS and NetBIOS to Roku, Shelly, QNAP, iLO and Redfish, plus ping, ARP sweeps, TCP greetings, web titles and certificates. |
| 👂 **Listen with nothing installed** | Windows Packet Monitor, no driver and no SPAN port: ARP, LLDP and CDP, 802.1Q/QinQ VLAN tags, and IP conflicts (two MACs, one address). |
| 🧭 **Which port it's plugged into** | Read-only SNMP walks of switch MAC address tables: switch, port and VLAN for every device. |
| 🖨️ **Toner without a login** | The standard Printer MIB, any brand: model, serial, page count, every toner and drum. |
| 🔐 **SNMP v1, v2c and v3** | MD5/SHA/SHA-256 and DES/AES-128, get and walk. Read-only, always. |
| 🧾 **Shows its work** | Every fact keeps its source and confidence, so an app can say *why it thinks so*. |
| 📴 **Offline, MIT** | Every database is built in. Nothing leaves the PC. |

<details open>
<summary><b>Also in the box</b></summary>
<br>

<table>
<tr>
<td width="33%" valign="top">

**Names, when DNS has none**
- NetBIOS: computer name, workgroup, logged-on user and MAC from Windows, Samba and most NAS boxes
- LLMNR and reverse mDNS
- TLS certificate names (often the model)
- IPP printer make, model and firmware; AirPlay, Cast and Roku model endpoints

</td>
<td width="33%" valign="top">

**Scans that behave**
- Ping and TCP from a chosen adapter's own address
- One socket cap across every agent, so Windows never runs out of local ports
- Knock ports for devices that ignore ping, and a gentle retry for devices with flood protection
- A smart second pass: each device family's likely ports

</td>
<td width="33%" valign="top">

**Knowledge, not just lookups**
- Product status: current, end-of-sale or end-of-support, and how each family is managed
- Every port from 0 to 65535 answers, down to its IANA range
- Three MAC sources merged into one: IEEE, Wireshark's manuf and runZero's mac-tracker (the history of every IEEE assignment since about 1998)
- Weighted type votes, each with its reason

</td>
</tr>
<tr>
<td valign="top">

**This PC, from Windows itself**
- Adapters as `ipconfig /all` shows them, routes as `route print` does
- The DNS cache and the neighbor table, before a packet is sent
- Suggested scan ranges per adapter; huge subnets trimmed to the /24 around the PC

</td>
<td valign="top">

**Devices that tell you more**
- Hue, Shelly, QNAP, HPE iLO, Redfish, UniFi and VMware name themselves without a login
- NUT servers give each UPS's maker, model, serial, status and charge
- Shared folders, with hidden admin shares skipped

</td>
<td valign="top">

**On the way** ([board](https://github.com/users/DAVIDMO-ArchITech/projects/3))
- VLANs seen on a trunk port
- IT.Show opening Scanner scans and using the shared device-type rules

</td>
</tr>
</table>

</details>

<img src="docs/images/architecture.svg" alt="Apps on top (Multi-Net Scanner, IT.Show, your project); the engine in the middle (discovery, probes, listening, SNMP); three databases underneath (MAC, device, port)" width="100%">

## What it answers

<img src="docs/images/identify.svg" alt="A MAC address becomes Hikvision Digital Technology; an SNMP sysObjectID becomes Cisco Catalyst 9300; port 8000 on a Hikvision becomes 8000 (Hikvision); an LLDP frame becomes this PC's switch port and VLAN" width="100%">

## In the apps

What it looks like when an app is built on it. These screens are from [D.Orlo's Multi-Net Scanner](https://github.com/DAVIDMO-ArchITech/DOrlos-Multi-Net-Scanner).

<table>
<tr>
<td width="50%"><img src="docs/images/apps/scan.png" alt="The Multi-Net Scanner scan page"><br><sub><b>Every device named and typed</b> as the scan runs: maker from <code>OuiDatabase</code>, exact model from <code>DeviceDatabase</code>, port names from <code>PortDatabase</code>.</sub></td>
<td width="50%"><img src="docs/images/apps/app-id.png" alt="App Intelligence Detection tags and Why we think so"><br><sub><b>Why we think so:</b> every clue keeps its source, so the app can list the reasons behind a device type. The CONFLICT tag comes from <code>ArpWatch</code>: two MACs claimed one address.</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/images/apps/find-devices.png" alt="Find devices: neighbor table, ARP sweep and listening"><br><sub><b>Listening with nothing installed:</b> <code>PktMonListener</code> and <code>Frames</code> hear ARP, LLDP and CDP through Windows Packet Monitor, and <code>NeighborTable</code> reads what Windows already knows.</sub></td>
<td width="50%"><img src="docs/images/apps/switchport-vlan.png" alt="Switch port and VLAN in the details panel"><br><sub><b>Which port is it on?</b> <code>SwitchTables</code> reads switch MAC address tables over read-only SNMP: switch, port and VLAN for every device.</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/images/apps/printer-supplies.png" alt="Printer supplies in the details panel"><br><sub><b>Printers of any brand:</b> <code>PrinterMib</code> reads model, serial, page count and every toner and drum level from the standard Printer MIB.</sub></td>
<td width="50%"><img src="docs/images/apps/lookup.png" alt="MAC lookup"><br><sub><b>MAC lookup:</b> any format, any number at once, with the maker's country and the device type the maker implies.</sub></td>
</tr>
</table>

IT.Show screenshots will follow.

## What's in it today

| Area | Types | What it does |
|---|---|---|
| MAC makers | `OuiDatabase`, `OuiInfo`, `OuiBlock`, `MacAddress` | Offline maker lookup from the built-in `oui.db` (IEEE MA-L, MA-M, MA-S, IAB and CID blocks; the longest matching prefix wins). Can load a newer copy from `OuiDatabase.UserDbPath`. |
| Database builder | `OuiBuilder` | Downloads the public lists and builds `oui.db` (the compressed `DMNSOUI1` format). |
| Device types | `DeviceType`, `VendorRules`, `DeviceClassifier`, `DeviceClues` | 29 device types (plus Unknown). Every clue a scan collected votes for a type with a weight and a reason; the strongest total wins, and the votes explain the answer ("Why we think so"). |
| Evidence | `Evidence`, `EvidenceBuilder`, `Facts` | Every fact about a device with its source, time and confidence, for explaining answers, merging scans and matching a device across scans. |
| Saved scans | `SharedScan`, `ScannedDevice` | Reads `.mnscan` files from the Scanner: version 2 with its votes and evidence, and version 1 with both worked out again. |
| Reference database | `ReferenceDb`, `PortDatabase`, `PortLists` | Shared SQLite store: every port with its best-known service and alternatives (IANA registry + our list), IANA service names (for mDNS), port presets, server and probe lists, brands with SNMP enterprise numbers, and device families. See [docs/REFERENCE-DB.md](docs/REFERENCE-DB.md). |
| Device database | `DeviceDatabase`, `DeviceIdentity` | Names the maker, family and often the exact model from an SNMP object ID or description, built from maker MIBs and the public sources listed beside each batch in `data-intake/`. |
| SNMP | `Snmp`, `SnmpClient`, `SnmpCredential` | v1, v2c and v3 get, walk and system info. |
| Printers | `PrinterMib` | Model, serial, page count, status and supply levels. |
| Switches | `SwitchTables` | Read-only MAC address tables, VLANs and LLDP/CDP neighbors, so a device can be placed on a switch port. |
| Discovery | `DeviceProbes`, `DiscoveryListener`, `OpenInfo` | UPnP, mDNS, NetBIOS, IPP, AirPlay, Cast, Roku, WS-Discovery, MikroTik and Ubiquiti discovery, plus Philips Hue, Shelly, QNAP, HPE iLO, Redfish, UniFi, VMware and NUT. |
| Probes | `Pinger`, `PortScanner`, `Banners`, `WebProbe`, `SmbShares`, `Ssdp` | Ping, TCP ports, service greetings, web titles and certificates, shared folders. |
| Local network | `LocalNetworks`, `NeighborTable`, `Arp`, `WindowsNetInfo` | This PC's networks, the Windows neighbor table, ARP sweeps, adapters and routes. |
| Listening | `PktMonListener`, `Frames`, `ArpWatch` | ARP, LLDP and CDP through Windows Packet Monitor (Windows 10 2004 or later), 802.1Q/QinQ VLAN tags, and IP conflicts. |

Planned next: VLANs on trunk ports, and IT.Show on the shared classifier and scan files. See the [board](https://github.com/users/DAVIDMO-ArchITech/projects/3).

## Using it from an app

Clone this repo next to the app, then reference the project:

```
C:\projects\DOrlos-Network-Engine
C:\projects\DOrlos-Multi-Net-Scanner
```

```xml
<ProjectReference Include="..\..\..\DOrlos-Network-Engine\src\Engine\DOrlos.Network.Engine.csproj" />
```

```csharp
using DOrlos.Network;

var mac = OuiDatabase.Shared.Lookup("44:19:B6:3C:90:01");
// Hangzhou Hikvision Digital Technology Co.,Ltd. · China · Type = SecurityCamera

var id = DeviceDatabase.Shared.Identify("1.3.6.1.4.1.9.1.2436");
// id.DisplayName: Cisco Catalyst 9200 / 9300 / 9400 / 9500 / 9600 switches · Catalyst 9300 24-port PoE+ switch

PortDatabase.Shared.Describe(8000);                                         // 8000 (HTTP-alt)
PortDatabase.Shared.Describe(8000, DeviceType.SecurityCamera, "Hikvision"); // 8000 (Hikvision)
```

To keep downloaded MAC database updates, set `OuiDatabase.UserDbPath` to a file in your app's data folder. Left `null`, only the built-in copy is used and updating is turned off.

## Building and testing

Needs the [.NET 11 SDK](https://dotnet.microsoft.com/download).

```powershell
dotnet build
dotnet test tests/Engine.Tests
dotnet run --project tools/OuiBuilder         # rebuild src/Engine/Data/oui.db from the latest public lists
dotnet run --project tools/ReferenceBuilder   # rebuild the reference database (ports, lists, brands, devices)
```

## Contributing

Wrong maker, wrong model, a device the engine doesn't know, or a port with the wrong name? Those reports help the most: [open a device data report](https://github.com/DAVIDMO-ArchITech/DOrlos-Network-Engine/issues/new?template=device_data.yml). Code is welcome too: see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE) and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
