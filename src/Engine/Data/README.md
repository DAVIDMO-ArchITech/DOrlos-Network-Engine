# oui.db: the built-in MAC vendor database

`oui.db` is embedded in `DOrlos.Network.Engine` and loaded by `OuiDatabase`, so every app using the engine (Multi-Net Scanner, IT.Show) shares one copy. Rebuild it with:

```
dotnet run --project tools/OuiBuilder                 # downloads the latest sources
dotnet run --project tools/OuiBuilder -- <folder>     # uses files already in <folder>
```

The folder form expects `ieee_oui.csv`, `ieee_mam.csv`, `ieee_oui36.csv`, `ieee_iab.csv`, `ieee_cid.csv`, `manuf.gz` and `macs.json` (from mac-tracker). Any can be missing except `ieee_oui.csv`.

## How the sources are merged

1. Every block from every source is keyed by (prefix length, prefix): 24-bit MA-L, 28-bit MA-M, 36-bit MA-S/IAB.
2. **Name:** the IEEE spelling, or for a block IEEE has withdrawn, the last owner mac-tracker recorded,, fixed when it's ALL CAPS (`TP-LINK TECHNOLOGIES CO.,LTD.` → `TP-Link Technologies Co.,Ltd.`). Wireshark's long name is used only for blocks no other source has.
3. **Short name:** legal suffixes and leading place names are removed, leaving at most 4 words (`Hangzhou Hikvision Digital Technology Co.,Ltd.` → `Hikvision Digital Technology`).
4. **Country:** taken from the end of the IEEE address. Only real ISO codes count, and a trailing US state code means the US.
5. **Device type:** from `VendorRules`. A *strong* match means the maker only makes that kind of device (Hikvision → camera). A *weak* match means it usually does (Hon Hai → PC).

## File format

Brotli-compressed:

```
"DMNSOUI1"  magic
int64       build time (UTC ticks)
string      sources
int32       string count, then strings (BinaryWriter format)
then three sections, for 24-, 28- and 36-bit blocks, each sorted by prefix:
  int32     entry count, then entries:
    uint64 prefix, int32 long, int32 short, int32 country (string indexes), byte type, byte flags
```

Flags: bit 0 = private listing, bit 1 = strong type, bits 2–4 = block kind.
At load time, entries go into three hash tables (24/28/36 bits) and the longest match wins.
