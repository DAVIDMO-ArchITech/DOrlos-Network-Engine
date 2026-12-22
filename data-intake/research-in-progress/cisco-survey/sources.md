# Cisco documentation survey in progress

These are research notes, not a finished device batch. The linked pages or
searchable excerpts were examined for the claims below; this does not mean all
chapters of each guide were read. Read date: 2026-12-22.

## Switches

- **Catalyst 3650:** [IOS XE 16.12 SNMP configuration](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst3650/software/release/16-12/configuration_guide/nmgmt/b_1612_nmgmt_3650_cg/configuring_simple_network_management_protocol.html)
  documents configurable SNMP and entity notifications. An
  [observed 3650 example](https://bugs.racktables.org/view.php?id=1627)
  has a generic Catalyst software sysDescr but a WS-C3650 model in the entity
  table. The sysDescr alone is not a family-specific identifier.
- **Catalyst 9300:** [IOS XE 17.16 SNMP configuration](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-16/configuration_guide/nmgmt/b_1716_nmgmt_9300_cg/configuring_simple_network_management_protocol.html)
  describes the ENTITY-MIB physical entities and says it is not supported for
  the Ethernet management port. This does not establish that the entire MIB
  is inaccessible through that port.
- **Catalyst 2960-X:** [IOS 15.2(2)E SNMP configuration](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960x/software/15-2_2_e/consolidated_guide/configuration_guide/b_1522e_consolidated_2960x_cg/m_nm_snmp_2960_cg.html)
  documents SNMP and [SSH configuration](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst2960x/software/15-2_2_e/consolidated_guide/configuration_guide/b_1522e_consolidated_2960x_cg/m_sec_sshell_cg.html)
  describes enabling the SSH server. Do not treat either configured service
  as proof that it is enabled on a particular switch.
- Cisco enterprise number 9 alone identifies the vendor, not these individual
  families. No switch-family JSONL records have yet been established here.

## Routers

- **ISR 4000:** [MIB guide: using MIBs](https://www.cisco.com/c/en/us/td/docs/routers/access/4400/technical_references/4400_mib_guide/isr4400_MIB/4400mib_05.html)
  describes ENTITY-MIB product identification and serial numbers and includes
  an ISR4451/K9 example. [MIB support setup](https://www.cisco.com/c/en/us/td/docs/routers/access/4400/technical_references/4400_mib_guide/isr4400_MIB/4400mib_02.html)
  documents configuring SNMP on an ISR 4451-X.
- **ASR 1000:** [MIB guide: using MIBs](https://www.cisco.com/c/en/us/td/docs/routers/asr1000/mib/guide/asr1kmib/asr1appa.html)
  describes ENTITY-MIB product identification and serial numbers;
  [MIB setup](https://www.cisco.com/c/en/us/td/docs/routers/asr1000/mib/guide/asr1kmib/asr1mib2.html)
  covers SNMP configuration.
- Entity table values identify individual physical components, not necessarily
  the chassis: match the relevant physical class and containment. Authentication,
  configuration, access controls and firmware affect availability.

## Unified communications

- **IP Phone 8800 multiplatform firmware:** [Provisioning guide](https://www.cisco.com/c/en/us/td/docs/voice_ip_comm/cuipph/MPP/8800/english/provisioning/p881_b_mpp-8800-provisioning-guide/p881_b_mpp-8800-provisioning-guide_chapter_00.html)
  describes EDOS, DHCP and manually configured provisioning and downloading
  configuration over TFTP, HTTP or HTTPS. Its 69/80/443 defaults are
  provisioning-server destinations, not evidence that these ports listen on
  the phone. [Sample profile](https://www.cisco.com/c/en/us/td/docs/voice_ip_comm/cuipph/MPP/8800/english/provisioning/p881_b_mpp-8800-provisioning-guide/p881_b_mpp-8800-provisioning-guide_appendix_0101.html)
  shows configurable DHCP option choices and a web-server port; a sample is not
  proof of factory defaults across every firmware version.
- **IP Phone 7800 Unified CM firmware:** [Administration guide changes](https://www.cisco.com/c/en/us/td/docs/voice_ip_comm/cuipph/7800-series/english/admin-guide/pa2d_b_7800-series-admin-guide-cucm/pa2d_b_7800-series-admin-guide-cucm_chapter_01.html)
  discusses web access and TLS settings. More model-specific identification
  and listener documentation is needed before writing a family record.
- **IP Phone 8800, Unified CM firmware:** [Monitoring Phone Systems](https://www.cisco.com/c/en/us/td/docs/voice_ip_comm/cuipph/8800-series/english/adminguide/P881_BK_C136782F_00_cisco-ip-phone-8800_series/P881_BK_C136782F_00_cisco-ip-phone-8811-8841_chapter_01101.html)
  documents a device-information web page with model and serial information.
  [Cisco's SIP software advisory](https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-phone-write-g3kcC5Df)
  says web access is disabled by default; a disabled page cannot be used as a
  universal identification method.
- **IP Phone 8800, multiplatform firmware:** [Security guide](https://www.cisco.com/c/en/us/td/docs/voice_ip_comm/cuipph/MPP/8800/english/AG/p881_b_8800-mpp-ag_new/p881_b_8800-mpp-ag_new_chapter_01011.html)
  says the configurable phone web server defaults to TCP 80 when enabled; the
  phone also accepts connections on TCP 4051 and 6970 when both upgrade and
  peer firmware sharing are enabled. These conditional services differ from
  server-side provisioning destinations. The [technical details](https://www.cisco.com/c/en/us/td/docs/voice_ip_comm/cuipph/MPP/8800/english/AG/p881_b_8800-mpp-ag_new/p881_b_8800-mpp-ag_appendix_01000.html)
  describe LLDP-MED and CDP voice-VLAN discovery.
- The [8800 multiplatform provisioning guide](https://www.cisco.com/c/en/us/td/docs/voice_ip_comm/cuipph/MPP/8800/english/provisioning/p881_b_mpp-8800-provisioning-guide/p881_b_mpp-8800-provisioning-guide_chapter_010.html)
  gives a model-specific User-Agent example in requests the phone sends to its
  provisioning server. That is an outgoing request header, not evidence that
  the phone returns this string as an HTTP server banner.
- **IP Phone 7800 multiplatform firmware:** [Access-control documentation](https://www.cisco.com/c/en/us/td/docs/voice_ip_comm/cuipph/MPP/7800/english/AG/pa2d_b_7800_mpp_ag_new/pa2d_b_7800_mpp_ag_new_chapter_01100.html)
  states that its web-server enable setting defaults to Yes for the documented
  release. Do not apply the Unified CM firmware default to this separate image.
- Searches did not establish a sufficiently precise DHCP option 60 string for
  these phone families. No phone-family JSONL row has been added on that basis.

## Other security products

- **Identity Services Engine 3.2:** [Port reference](https://www.cisco.com/c/en/us/td/docs/security/ise/3-2/install_guide/b_ise_installationGuide32/b_ise_InstallationGuide32_chapter_7.html)
  lists administrator HTTPS TCP 443 and SSH TCP 22, and notes that active
  services determine enabled ports and management access is restricted to
  Gigabit Ethernet 0. ISE is software deployable on different platforms;
  avoid treating the application as a unique hardware family.
