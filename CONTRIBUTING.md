# Contributing

Thanks for helping. The engine is the shared network know-how behind [D.Orlo's Multi-Net Scanner](https://github.com/DAVIDMO-ArchITech/DOrlos-Multi-Net-Scanner) and IT.Show, so one fix here reaches every app built on it.

## The most useful help: device data

A wrong maker, a wrong model, a device type that's off, or a port with the wrong name. [Open a device data report](https://github.com/DAVIDMO-ArchITech/DOrlos-Network-Engine/issues/new?template=device_data.yml) with what the device gives away (MAC prefix, SNMP sysObjectID and sysDescr, open ports) and, if you can, a source that confirms it.

## The rule: the engine holds the knowledge, apps hold the logic

- Lists of ports, makers, device families and rules live in the engine's data files (`src/Engine/Data/`, `data-intake/`), never hard-coded in an app.
- Apps decide what to do with them: what to scan, what to show, what to warn about.
- Anything two apps use belongs here.

## Data rules

- **Every entry needs a source.** New device or port data goes in a batch under `data-intake/`, with a `sources.md` that lists where each fact came from: maker documentation, MIB files or public pages.
- **Licenses must fit MIT.** We don't copy Nmap's `nmap-services` or fingerprint files, or Wikipedia's port list. IANA registries and maker documents are fine.
- **No real scan data.** Tests and examples use made-up networks (the demo office uses 10.20.0.0/24 and `example.lan`).

## Code changes

1. Fork, then branch from `main`.
2. Build and test with the [.NET 11 SDK](https://dotnet.microsoft.com/download):
   ```powershell
   dotnet build
   dotnet test tests/Engine.Tests
   ```
3. If you changed data, rebuild the databases (`tools/OuiBuilder`, `tools/ReferenceBuilder`) and add a test that proves the fix.
4. Add a `CHANGELOG.md` entry. The engine has its own version: a change that only touches the engine bumps only the engine.
5. Open a pull request. The template has a short checklist.

## Style

- Read-only on the network, always: SNMP gets and walks, no sets; probes that only ask.
- Prefer Windows APIs over parsing command output (output changes between languages and versions).
- Plain, short comments that say why.

By taking part you agree to the [code of conduct](CODE_OF_CONDUCT.md).
