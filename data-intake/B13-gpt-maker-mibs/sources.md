# B13: maker MIBs gathered by GPT (2026-12-22)

GPT downloaded the MIB files into `research-sources/maker-mibs/<brand>/`, each with a `sources.md` that records the download link and SHA-256. Claude checked every file against its recorded hash (47 of 47 match), scanned them for confidential or proprietary notices (none restrict use), resolved the OIDs and wrote these families.

| Family | MIB files | Where from |
|---|---|---|
| hpe-hpn-* (4) | HPN-ICF-PRODUCT-ID-MIB (Hewlett-Packard header) | netdisco-mibs mirror |
| avocent-pm-pdu, cyclades-alterpath | PM-MIB, ACS-MIB, CYCLADES-* (maker headers) | LibreNMS mirror; model names cross-checked with snmp-sysobjectid (MIT) |
| canon-production-oce | OCE-GLOBAL-REG, OCE billing counter MIBs | Canon download supportfiles.cpp.canon; model names from snmp-sysobjectid |
| websense-appliance, astaro-utm, apple-airport, ncr-retail-platform, aten-pe-pdu | maker-written MIBs | mibs.snmplabs.com mirror |
| yeastar-p-series | YEASTAR-P-SERIES-V1 | help.yeastar.com |
| bose-videobar | VB1-MIB, Appendix A of the maker's SNMP guide | boseprofessional.com |

Not turned into families: NVIDIA Cumulus, Nomadix, Perle, Avocent ACS 6000 and ATEN SN (already covered), and Toshiba's Printer-MIB variant (the standard Printer-MIB the engine already reads, plus one alert code).
