# Firewall device research

## netgate-pfsense

Sources read 2026-12-22:

- [Netgate 8300 initial configuration](https://docs.netgate.com/pfsense/en/latest/solutions/netgate-8300/initial-configuration.html) — default hostname is pfsense and can be changed.
- [pfSense admin access](https://docs.netgate.com/pfsense/en/latest/config/advanced-admin.html) — default HTTPS 443 and HTTP 80 redirect; both are configurable.
- [Getting the pfSense version with SNMP](https://forum.netgate.com/topic/155345/getting-the-pfsense-version-with-snmp) — community example of a sysDescr beginning with pfSense on version 2.4.5; not a guarantee for every installation.
- [pfSense SNMP](https://docs.netgate.com/pfsense/en/latest/services/snmp.html) — SNMP monitoring and configurable UDP port; modules and configuration determine available data.
