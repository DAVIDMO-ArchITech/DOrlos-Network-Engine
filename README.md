# D.Orlo's Network Engine

The shared code behind **[D.Orlo's Multi-Net Scanner](https://github.com/DAVIDMO-ArchITech/DOrlos-Multi-Net-Scanner)** and **IT.Show**: one copy of the network know-how both apps need, so a fix or a new device rule lands in both at once.

## What's in it today

| Area | Types | What it does |
|---|---|---|
| MAC makers | `OuiDatabase`, `OuiInfo`, `OuiBlock`, `MacAddress` | Offline maker lookup from the built-in `oui.db` (IEEE MA-L, MA-M, MA-S, IAB and CID blocks; the longest matching prefix wins). Can load a newer copy from `OuiDatabase.UserDbPath`. |
| Database builder | `OuiBuilder` | Downloads the public lists and builds `oui.db` (the compressed `DMNSOUI1` format). |
| Device types | `DeviceType`, `VendorRules` | Guesses a device type (camera, printer, UPS, VM, ...) from the maker name. |
| Reference database | `ReferenceDb`, `PortDatabase`, `PortLists` | Shared SQLite store: every port with its best-known service and alternatives (IANA registry + our list), IANA service names (for mDNS), our port presets, server list and probe lists, brands with SNMP enterprise numbers, and device families. See [docs/REFERENCE-DB.md](docs/REFERENCE-DB.md). |
| Device database | `DeviceDatabase`, `Evidence` | Names the maker, family and often the exact model from an SNMP object ID or description: 695 families from 297 makers, built from maker MIBs and public sources listed beside each batch in `data-intake/`. |
| SNMP | `Snmp`, `SnmpClient`, `SnmpCredential` | v1, v2c and v3 (MD5/SHA/SHA-256, DES/AES-128) get, walk and system info. |
| Printers | `PrinterMib` | Model, serial, page count, status and supply levels from the standard Printer MIB. |
| Switches | `SwitchTables` | Read-only MAC address tables, VLANs and LLDP/CDP neighbors, so a device can be placed on a switch port. |
| Discovery | `DeviceProbes`, `DiscoveryListener`, `OpenInfo` | Asks devices what they are the ways they answer without a login: UPnP, mDNS, NetBIOS, IPP, AirPlay, Cast, Roku, WS-Discovery, MikroTik and Ubiquiti discovery, plus Philips Hue, Shelly, QNAP, HPE iLO, Redfish, UniFi, VMware and NUT. |
| Probes | `Pinger`, `PortScanner`, `Banners`, `WebProbe`, `SmbShares`, `Ssdp` | Ping, TCP ports, service greetings, web titles and certificates, shared folders. |
| Local network | `LocalNetworks`, `NeighborTable`, `Arp`, `WindowsNetInfo` | This PC's networks, the Windows neighbor table, ARP sweeps, adapters and routes. |
| Listening | `PktMonListener`, `Frames`, `ArpWatch` | Hears ARP, LLDP and CDP through Windows Packet Monitor, and flags IP conflicts (two MACs for one address). |

Planned next: version 2 of the `.mnscan` file so the apps can open each other's scans.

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

OuiDatabase.UserDbPath = Path.Combine(myAppDataFolder, "DOrlos_MAC_Database_2026.12.22.db"); // optional: where updates are kept
var info = OuiDatabase.Shared.Lookup("00:50:56:12:34:56"); // VMware, Inc.
```

If `UserDbPath` is left `null`, only the built-in copy is used and updating is turned off.

## Building and testing

Needs the [.NET 11 SDK](https://dotnet.microsoft.com/download).

```powershell
dotnet build
dotnet test tests/Engine.Tests
dotnet run --project tools/OuiBuilder         # rebuild src/Engine/Data/oui.db from the latest public lists
dotnet run --project tools/ReferenceBuilder   # rebuild the reference database (ports, lists, brands, devices)
```

## License

MIT. See [LICENSE](LICENSE) and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
