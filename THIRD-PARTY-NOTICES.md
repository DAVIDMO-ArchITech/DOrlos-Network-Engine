# Third-party notices

D.Orlo's Network Engine is MIT-licensed (see [LICENSE](LICENSE)). It includes or uses the following.

## MAC address data

The built-in MAC vendor database (`src/Engine/Data/oui.db`) is compiled from these public lists. Vendor names, prefixes and countries are factual registry data. The device-type labels, name clean-up and file format are this project's own.

**IEEE Registration Authority.** Public listings of MA-L, MA-M, MA-S, IAB and CID assignments.
https://standards.ieee.org/products-programs/regauth/

**mac-tracker** by runZero, Inc. (`data/macs.json`): the history of every IEEE MAC assignment since about 1998, used for blocks IEEE has since withdrawn.
https://github.com/runZeroInc/mac-tracker · MIT License, Copyright (c) 2017-2026 runZero, Inc., Copyright (c) 2015-2016 HD Moore, Copyright (c) 2014 dutchcoders.

**Wireshark `manuf`.** The Wireshark project's manufacturer list.
https://www.wireshark.org/tools/oui-lookup.html · Wireshark is distributed under GPL-2.0-or-later. Only factual prefix-to-name data is used from it, and no Wireshark code is included.

`OuiBuilder.UpdateUserDatabaseAsync` and `tools/OuiBuilder` download these same lists directly from their publishers.

## Port and service data

The reference database (`src/Engine/Data/reference.db.br`) includes the **IANA Service Name and Transport Protocol Port Number Registry**.
https://www.iana.org/assignments/service-names-port-numbers/
Our own port list, port lists, brand and device data are this project's own, with a source recorded for every row.

## Software

**Microsoft.Data.Sqlite** (.NET Foundation and contributors), MIT License, and **SQLite** (public domain), via SQLitePCLRaw (Apache License 2.0).
https://github.com/dotnet/efcore · https://sqlite.org · https://github.com/ericsink/SQLitePCL.raw

**xUnit** (.NET Foundation and contributors), Apache License 2.0. Used by the tests only, not shipped.
https://github.com/xunit/xunit
