# Cisco wireless research in progress

These are provisional records, not a completed 50-family batch. They are nested
outside the builder's active intake. SSH is optional and is disabled by default
in the cited controller guide, but Mobility Express can enable it on a joined
capable AP. The records do not establish an always-open listener. Validate
applicability by firmware and deployment. They should not yet be counted toward
the brief's 50-family batch requirement, which asks for ports usually open.

## Aironet lightweight families

Sources read 2026-12-22:

- [Configure DHCP Option 43 for Lightweight Access Points](https://www.cisco.com/c/en/us/support/docs/wireless-mobility/wireless-lan-wlan/97066-dhcp-option-43-00.html) — family-specific DHCP option 60 strings and software exceptions.
- [Cisco Wireless Controller 8.5: AP Connectivity to Controller](https://www.cisco.com/c/en/us/td/docs/wireless/controller/8-5/config-guide/b_cg85/ap_connectivity_to_cisco_wlc.html) — CAPWAP control and data ports and controller discovery.
- [Cisco Wireless Controller 8.7: Debugging on Cisco Access Points](https://www.cisco.com/c/en/us/td/docs/wireless/controller/8-7/config-guide/b_cg87/m-debugging-on-ap.html) — optional AP SSH, disabled by default.
- [Finding the current firmware version on Cisco Aironet](https://community.cisco.com/t5/networking-knowledge-base/finding-the-current-version-of-firmware-running-on-the-cisco/ta-p/3107922) — `show version` for Cisco IOS access points; applicability can depend on image.
- [Aironet 2800 Getting Started Guide](https://www.cisco.com/c/en/us/td/docs/wireless/access_point/2800/quick/guide/ap2800iegetstart.html) — 2800 family and controller discovery.
- [Aironet 3800 Getting Started Guide](https://www.cisco.com/c/en/us/td/docs/wireless/access_point/3800/quick/guide/ap3800iepgetstart.html) — 3800 family and controller-facing CAPWAP ports.
- [Cisco Wireless Release 8.5 Product Bulletin](https://www.cisco.com/c/en/us/products/collateral/wireless/8500-series-wireless-controllers/bulletin-c25-739409.pdf) — supported lightweight AP families.
- [Cisco Mobility Express 8.3 Guide: Concepts and FAQs](https://www.cisco.com/c/en/us/td/docs/wireless/access_point/mob_exp/83/user_guide/b_ME_User_Guide_83/appendix.html) — controller can enable SSH on Mobility Express capable APs.
- [Cisco Mobility Express 8.7 Overview](https://www.cisco.com/c/en/us/td/docs/wireless/controller/technotes/8-7/b_cisco_mobility_express_8_7/b_cisco_mobility_express_8_7_chapter_00.html) — 1830, 1850, 2800 and 3800 Mobility Express support.
- [Cisco Mobility Express 8.5 Deployment](https://www.cisco.com/c/en/us/td/docs/wireless/controller/technotes/8-5/b_cisco_mobility_express_8_5/b_cisco_mobility_express_8_5_chapter_01.html) — `show version` on the 1830, 1850, 2800 and 3800 AP CLI; AP CLI can be accessed via console or SSH.
