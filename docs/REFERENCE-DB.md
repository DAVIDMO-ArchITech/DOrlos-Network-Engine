# Reference database

`reference.db` is the shared, read-only store of facts every app looks up: ports, IANA service names, our port lists, brands and device families. Apps never keep their own copies of this kind of data. They read it through the engine.

- **Schema:** [src/Engine/Data/reference-schema.sql](../src/Engine/Data/reference-schema.sql) (SQLite, schema version in `meta`).
- **Shipped as:** `src/Engine/Data/reference.db.br` (Brotli), embedded in the engine. It's unpacked once to `%LOCALAPPDATA%\DOrlos\NetworkEngine\reference-<hash>.db` and opened read-only.
- **Read with:** `PortDatabase.Shared`, `PortLists`, or `ReferenceDb.Open()` for any SQL query.

## Rebuilding

```powershell
dotnet run --project tools/ReferenceBuilder                  # downloads the IANA registry, then builds
dotnet run --project tools/ReferenceBuilder -- <iana.csv>    # uses a saved copy of the registry
dotnet run --project tools/ReferenceBuilder -- --check       # validates everything, writes nothing
```

Every row is checked first: valid JSON, known category, protocol, device type and confidence values, a source on every row, exactly one rank 1 per port + protocol, no duplicate services, and unique device ids. Any error stops the build and lists the file and line.

## Where each table comes from

| Input | Tables |
|---|---|
| IANA Service Name and Port Number Registry (CSV) | `port_service` (origin `iana`), `service_name`, `source` |
| `Data/ports-known.jsonl`, plus `data-intake/**/ports-known.jsonl` | `port_service` (origin `known`), `port_service_device`, `port_service_suggest`, `source` |
| `Data/port-lists.json` | `port_list`, `port_list_entry` |
| `Data/brands.jsonl` | `brand`, `brand_enterprise` |
| `Data/devices.jsonl`, plus `data-intake/**/devices.jsonl` | `device_family`, `brand`, `device_signal`, `device_port`, `device_special`, `device_talk`, `device_talk_gives`, `source` |
| The engine's `DeviceType` enum | `device_type` |

## Research brief field → column

| `ports-known.jsonl` | Column |
|---|---|
| `port`, `port_end`, `proto`, `rank` | `port_service.port`, `port_end`, `proto`, `rank` |
| `service`, `short`, `category`, `risk`, `confidence`, `notes` | same names in `port_service` |
| `source` | `port_service.source_id` → `source.url` |
| `devices` | `port_service_device` |
| `suggest` | `port_service_suggest` |
| `iana` (optional: the IANA service name this row stands for) | `port_service.iana_name`, `official = 1` |

| `devices.jsonl` | Column |
|---|---|
| `id`, `type`, `family`, `description`, `manage`, `fragile`, `confidence`, `notes` | `device_family` |
| `vendor` | `device_family.brand_id` → `brand.name` (created if new) |
| `oui_vendors`, `mdns`, `upnp`, `snmp_enterprise`, `snmp_sysdescr`, `http`, `tls`, `ssh`, `dhcp_vendor_class`, `hostname`, `discovery`, `snmp_objectid` (dotted sysObjectID prefix) | `device_signal(kind, pattern)`, one row per value |
| `models`: `[{"model","oid","description","status"}]` (status: current, end-of-sale, end-of-support) | `device_model(family_id, sys_object_id, model, description, status)` |
| `ports_tcp`, `ports_udp` | `device_port` (in the order given) |
| `special` | `device_special` |
| `talk[]` (`via`, `port`, `proto`, `access`, `where`, `source`, `notes`) | `device_talk` |
| `talk[].gives` | `device_talk_gives` |

## How the port layers merge

For each port + protocol:
1. Our known rows come first, in their rank order. A known row that has the same name as the IANA assignment (or names it in `iana`) absorbs that IANA row and is marked `official`.
2. The remaining IANA rows follow as alternatives.
3. A research batch that covers a port + protocol replaces the seed rows for it.
4. Ports nobody uses still get their IANA range: system (0–1023), registered (1024–49151) or dynamic (49152–65535).
