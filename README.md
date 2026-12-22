# D.Orlo's Network Engine

The shared code behind **D.Orlo's Multi-Net Scanner** and **IT.Show**: one copy of the network know-how both apps need, so a fix or a new device rule lands in both at once.

## What's in it today

| Area | Types | What it does |
|---|---|---|
| MAC makers | `OuiDatabase`, `OuiInfo`, `OuiBlock`, `MacAddress` | Offline maker lookup from the built-in `oui.db` (IEEE MA-L, MA-M, MA-S, IAB and CID blocks; the longest matching prefix wins). Can load a newer copy from `OuiDatabase.UserDbPath`. |
| Database builder | `OuiBuilder` | Downloads the public lists and builds `oui.db` (the compressed `DMNSOUI1` format). |
| Device types | `DeviceType`, `VendorRules` | Guesses a device type (camera, printer, UPS, VM, ...) from the maker name. |
| Reference database | `ReferenceDb`, `PortDatabase`, `PortLists` | Shared SQLite store: every port with its best-known service and alternatives (IANA registry + our list), IANA service names (for mDNS), our port presets, server list and probe lists, brands with SNMP enterprise numbers, and device families. See [docs/REFERENCE-DB.md](docs/REFERENCE-DB.md). |

Planned next, in this order: the device classifier (ports, SNMP, names), SNMP system info, the port catalog, a shared device evidence and identity model, and version 2 of the `.mnscan` file so the apps can open each other's scans.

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

OuiDatabase.UserDbPath = Path.Combine(myAppDataFolder, "oui.db"); // optional: where updates are kept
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
