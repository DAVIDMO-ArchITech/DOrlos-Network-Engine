# Cisco Firepower research in progress

These are provisional records, not a completed 50-family batch. They are nested
outside the builder's active intake. The 2100 Threat Defense sysDescr pattern
is shared by other devices and must not be used alone as a 2100 identifier.
Remaining Cisco families and the complete documentation set have not yet been
researched. Port rankings require reconciliation with other data before use.

## cisco-firepower-2100-ftd

Sources read 2026-12-22:

- [Cisco Firepower 2100 Series Data Sheet, updated July 28, 2021](https://www.cisco.com/c/en/us/products/collateral/security/firepower-2100-series/datasheet-c78-742473.html) — 2110, 2120, 2130 and 2140; ASA and Threat Defense software options.
- [Communication Ports and Internet Access, Firewall Management Center 7.6](https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/management-center/admin/760/management-center-admin-76/reference-ports.html) — distinguishes management-center and managed-device inbound and outbound traffic.
- [Configure SNMP on Firepower NGFW Appliances](https://www.cisco.com/c/en/us/support/docs/ip/simple-network-management-protocol-snmp/213971-configure-snmp-on-firepower-ngfw-applian.html) — FPR2100 management interface, FXOS/FTD SNMP, version differences and example sysDescr; the example is not a family-specific fingerprint.
- [Cisco Firepower 2100 FXOS MIB Reference: About Cisco FXOS MIB Files](https://www.cisco.com/c/en/us/td/docs/security/firepower/2100/mib/b_FXOS_2100_MIBRef/about_cisco_fxos_mib_files.html) — fault table and notification names, access, and software-version limitations.
- [Verify Updates Version on Firepower CLI](https://www.cisco.com/c/en/us/support/docs/security/secure-firewall-threat-defense/221035-verify-updates-version-on-firepower-comm.html) — read-only `show version` output.
- [Firepower Management Center Configuration Guide 6.2.1: SNMP for Firepower 2100](https://www.cisco.com/c/en/us/td/docs/security/firepower/621/configuration/guide/fpmc-config-guide-v621/snmp-for-the-firepower-2100.html) — older-release chassis SNMP support and configuration.

## cisco-firepower-2100-asa-platform

Sources read 2026-12-22:

- [Introduction to FXOS for Firepower 2100 ASA Platform Mode](https://www.cisco.com/c/en/us/td/docs/security/asa/fxos/config/asa-2100-fxos-config/intro.html) — separate ASA and FXOS management in platform mode.
- [Firewall Chassis Manager Settings](https://www.cisco.com/c/en/us/td/docs/security/asa/fxos/config/asa-2100-fxos-config/fcm.html) — default chassis naming and configurable management access.
- [ASA Platform Mode Deployment with ASDM and Firewall Chassis Manager](https://www.cisco.com/c/en/us/td/docs/security/firepower/quick_start/fp2100/firepower-2100-gsg/asa-platform.html) — deployment modes and optional remote FXOS ports, including the port rows above.
- [Firepower 2100 FXOS MIB Reference](https://www.cisco.com/c/en/us/td/docs/security/firepower/2100/mib/b_FXOS_2100_MIBRef/about_cisco_fxos_mib_files.html) — fault table and notifications.

## cisco-firepower-4100-chassis and cisco-firepower-9300-chassis

Sources read 2026-12-22:

- [Firepower 4100 Chassis Initial Configuration](https://www.cisco.com/c/en/us/td/docs/security/firepower/quick_start/fp4100/firepower-4100-gsg/chassis_setup.html) — chassis architecture and DHCP vendor class.
- [Firepower 4100/9300 FXOS CLI Guide: Getting Started](https://www.cisco.com/c/en/us/td/docs/security/firepower/fxos/2111/cli-guide/b_CLI_ConfigGuide_FXOS_2111/getting_started.html) — both chassis DHCP vendor classes and management.
- [Firepower 4100/9300 FXOS MIB Reference](https://www.cisco.com/c/en/us/td/docs/security/firepower/fxos/mib/b_FXOS_4100_9300_MIBRef/about_cisco_fxos_mib_files.html) — chassis fault polling and notifications.
- [Configure SNMP on Firepower NGFW Appliances](https://www.cisco.com/c/en/us/support/docs/ip/simple-network-management-protocol-snmp/213971-configure-snmp-on-firepower-ngfw-applian.html) — separation and version-dependent unification of chassis and application SNMP.
