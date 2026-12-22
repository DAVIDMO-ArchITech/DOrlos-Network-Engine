# Port research in progress

This is not a deliverable batch. It does not yet cover Appendix A, the required
alternative services, or Appendix B. Rank 1 is
provisional until other uses and existing data have been compared. This nested
folder is deliberately outside the ReferenceBuilder's active intake search.
Do not merge these records without checking their ranks and reconciling duplicates.

For UDP 123, TCP 587, TCP 993 and UDP 3478, the existing root intake
already supplies the matching rank 1 service. The duplicate draft primaries
were removed; UniFi STUN remains as a rank 2 alternative on UDP 3478.
Validate ranks with the root intake included, not this draft in isolation.

The UniFi source covers several applications on a console, not necessarily
listening services on the managed device. Deployment, configuration, and
network direction affect whether a port is reachable.

Sources read 2026-12-22:

- [IBM Build Forge management console on an alternate port](https://www.ibm.com/docs/en/rational-build-forge/8.0.0?topic=console-configuring-management-use-alternate-port) — example HTTP port 81.
- [Confluent Schema Registry integration](https://docs.confluent.io/platform/current/schema-registry/connect.html) — HTTP port 8081 examples.
- [SonarQube Server setup](https://docs.sonarsource.com/sonarqube-server/2025.4/try-out-sonarqube) — HTTP port 9000 example.
- [Cockpit TLS usage](https://cockpit-project.org/guide/195/https.html) — web port 9090; HTTP and HTTPS behavior.
- [Arista NG Firewall service ports](https://support.edge.arista.com/hc/en-us/articles/360056200914-What-happens-when-I-change-my-service-ports) — HTTPS on a configured port 4433.
- [IANA service names and port numbers: 4433](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml?search=4433) — TCP 4433 is assigned to Versile Object Protocol; HTTPS is an alternative use.
- [Windows default dynamic port range](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/default-dynamic-port-range-tcpip-chang) — Windows default range begins at 49152.
- [Kestrel endpoints](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/servers/kestrel/endpoints?view=aspnetcore-10.0) — HTTPS on TCP 5001 in configuration examples, in addition to Synology's documented use.
- [Microsoft Sentinel syslog troubleshooting](https://learn.microsoft.com/en-us/azure/sentinel/cef-syslog-ama-troubleshooting) — examples of syslog listeners on TCP and UDP 514.
- [IANA service names and port numbers: 514](https://www.iana.org/assignments/service-names-port-numbers?search=514) — TCP 514 is assigned to the legacy shell service.
- [NetApp ONTAP port usage](https://docs.netapp.com/us-en/ontap/networking/ontap_port_usage_on_a_storage_system_overview.html) — NDMP backup uses TCP 10000.
- [Oracle Secure Backup installation](https://docs.oracle.com/en/database/oracle/secure-backup/19/obins/inst_win.html) — NDMP normally uses port 10000 and can be configured differently.
- [Service overview and network port requirements - Windows Server](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/service-overview-and-network-port-requirements)
- [Ports used for connections - Configuration Manager](https://learn.microsoft.com/en-us/intune/configmgr/core/plan-design/hierarchy/ports)
- [Required Ports Reference - Ubiquiti](https://help.ui.com/hc/en-us/articles/218506997-Required-Ports-Reference)
- [TCP and UDP ports used by Apple software products](https://support.apple.com/en-us/103229)
- [Network ports for clients and mail flow in Exchange](https://learn.microsoft.com/en-us/exchange/plan-and-deploy/deployment-ref/network-ports)
- [Configure Windows Firewall for Database Engine Access](https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/configure-a-windows-firewall-for-database-engine-access?view=sql-server-ver17)
- [Oracle Net Listener overview](https://docs.oracle.com/en/database/oracle/oracle-database/23/netag/overview-oracle-net-listener.html)
- [Port requirements for VMware vSphere ESXi](https://knowledge.broadcom.com/external/article/318895/port-requirements-for-vmware-vsphere-esx.html)
- [Synology service network ports](https://kb.synology.com/DSM/tutorial/What_network_ports_are_used_by_Synology_services)
- [FortiGate open ports, FortiOS 6.4](https://docs.fortinet.com/document/fortigate/6.4.0/ports-and-protocols/303168/fortigate-open-ports)
- [Hikvision recorder port configuration](https://enpinfo.hikvision.com/hkwsen/unzip/20230410194813_20373_doc/GUID-E852C255-D9BD-4288-959E-584EC975B407.html)
- [Network requirements for cast moderator](https://support.google.com/chrome/a/answer/12256492?hl=en)
- [Configure remote access for Docker daemon](https://docs.docker.com/engine/daemon/remote-access/)
- [Kubernetes ports and protocols](https://kubernetes.io/docs/reference/networking/ports-and-protocols/)
- [InfluxDB 1 OSS ports](https://docs.influxdata.com/influxdb/v1/administration/ports/)
- [Home Assistant Companion App Networking](https://companion.home-assistant.io/docs/troubleshooting/networking/)
- [Redis installation and security](https://redis.io/docs/latest/operate/oss_and_stack/install/archive/install-redis/)
- [Red Hat Ansible Automation Platform network ports](https://docs.redhat.com/en/documentation/red_hat_ansible_automation_platform/2.4/html/red_hat_ansible_automation_platform_planning_guide/ref-network-ports-protocols_planning)
- [ADB over Wi-Fi and Ethernet](https://developers.google.com/chromeos/app-development/develop/adb-over-wifi-and-ethernet)
- [MikroTik RouterOS service ports](https://manual.mikrotik.com/docs/system-information-and-utilities/services/)
- [DNP3 SCADAPack IP parameters](https://tprojects.schneider-electric.com/GeoSCADAHelp/Geo%20SCADA%202021/Content/DNP3SCADAPackDriverGuide/ConfigureDNPIPParameters.htm)
- [Default MongoDB Port](https://www.mongodb.com/docs/v8.3/reference/default-mongodb-port/)
- [Plex Media Server network ports](https://support.plex.tv/articles/201543147-what-network-ports-do-i-need-to-allow-through-my-firewall/)
- [Siemens S7 network communication](https://support.industry.siemens.com/cs/mdm/110002279?c=180387019659&dl=en)
- [Oracle NFS connectivity and RPC port mapping](https://docs.oracle.com/pt-br/iaas/Content/File/Troubleshooting/check-mt-network-rpcinfo.htm)
- [Oracle Linux NFS services](https://docs.oracle.com/en/operating-systems/oracle-linux/9/nfs/about-nfs-services_concept.html)
- [Modbus application protocol specification](https://modbus.org/file/secure/modbusprotocolspecification.pdf)
- [Telegraf syslog input](https://docs.influxdata.com/telegraf/v1/input-plugins/syslog/)
- [Microsoft FTP over SSL](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/sites/site/ftpserver/security/ssl)
- [OpenVPN Access Server daemon ports](https://openvpn.net/as-docs/v3/tutorials/tutorial--openvpn-daemons-interface-and-ports/)
- [Eclipse Mosquitto public test service](https://test.mosquitto.org/)
- [Cisco Skinny Client Control Protocol firewall support](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/sec-vpn/b-security-vpn/m_sec-data-sccp.pdf)
- [ODVA EtherNet/IP Quick Start for Vendors Handbook](https://jp.odva.org/wp-content/uploads/2020/05/PUB00213R0_EtherNetIP_Developers_Guide.pdf)
- [Xbox network ports](https://support.xbox.com/en-GE/help/hardware-network/connect-network/network-ports-used-xbox-live)
- [MySQL Port Reference Tables](https://docs.oracle.com/en/database/mysql/port-reference/mysql-port-reference-tables.html)
- [Microsoft Teams call flows](https://learn.microsoft.com/en-us/microsoftteams/microsoft-teams-online-call-flows)
- [Radmin installation guide](https://helpdesk.radmin.com/kb/faq.php?id=289)
- [Cisco Meraki upstream firewall rules](https://documentation.meraki.com/Platform_Management/Dashboard_Administration/Design_and_Configure/Configuration_Guides/Routing_and_Firewall/Upstream_Firewall_Rules_for_Cloud_Connectivity)
- [Prometheus getting started](https://prometheus.io/docs/prometheus/latest/getting_started/)
- [Elasticsearch networking settings](https://www.elastic.co/docs/reference/elasticsearch/configuration-reference/networking-settings)
- [PlayStation Remote Play for PS4 and Vita](https://www.playstation.com/en-si/support/games/ps4-vita-remote-play-second-screen/)
- [Webmin Configuration](https://webmin.com/docs/modules/webmin-configuration/)
- [Memcached configuration](https://docs.memcached.org/serverguide/configuring/)
- [Dahua mobile network video recorder manual](https://www.dahuasecurity.com/asset/upload/uploads/soft/20190508/Mobile-Network-Video-Recorder-Users-Manual_V1.0.01.pdf)
- [Siemens BACnet firewall settings](https://sid.siemens.com/r/A6V13813955/22089691147__6.2_en-US_22492740235)
- [HPE iLO 5 ports](https://cdn.support.hpe.com/hpesc/public/docDisplay?docId=a00105236en_us&page=GUID-D7147C7F-2016-0901-0930-0000000004B9.html&docLocale=en_US)
- [rsync on NT](https://rsync.samba.org/nt.html)
- [Cisco Firewall Management Center ports](https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/management-center/admin/760/management-center-admin-76/reference-ports.html)
- [HCL Domino TCP and TLS ports](https://help.hcl-software.com/domino/14.5.0/admin/conf_changingatcporsslportnumber_t.html)
- [FortiAuthenticator ports, FortiOS 6.4](https://docs.fortinet.com/document/fortigate/6.4.0/ports-and-protocols/603986/fortiauthenticator-open-ports)
- [FortiManager ports, FortiOS 6.4](https://docs.fortinet.com/document/fortigate/6.4.0/ports-and-protocols/277122/fortimanager-open-ports)
- [FortiAnalyzer ports, FortiOS 6.4](https://docs.fortinet.com/document/fortigate/6.4.0/ports-and-protocols/766616/fortianalyzer-open-ports)
- [FortiAP-S ports, FortiOS 6.4](https://docs.fortinet.com/document/fortigate/6.4.0/ports-and-protocols/609283/fortiap-s-open-ports)
- [Grafana first dashboards](https://grafana.com/docs/grafana/latest/fundamentals/getting-started/first-dashboards.md)
- [Oracle session border controller SIP ports](https://docs.oracle.com/en/industries/communications/enterprise-session-border-controller/8.1.0/configuration/configuring-sip-ports.html)
- [Microsoft Exchange SIP listening port](https://learn.microsoft.com/en-us/exchange/configure-listening-port-exchange-2013-help)
- [RealVNC viewer manual](https://help.realvnc.com/hc/en-us/articles/360002310477-vncviewer-man-page)
- [Cisco Broadband Access Center CWMP service](https://www.cisco.com/c/en/us/td/docs/net_mgmt/broadband_access_center/3-9/administration/guide/Cisco_BAC39_Admin_Guide/Chap_12.pdf)
- [Nginx Proxy Manager setup](https://nginxproxymanager.com/setup/)
- [SonicWall SSL VPN server settings](https://www.sonicwall.com/support/technical-documentation/docs/sonicos-7-3-ssl_vpn/Content/ssl-vpn-configuring-server.htm)
- [UltraVNC server configuration](https://uvnc.com/docs/ultravnc-server/49-ultravnc-server-configuration.html)
- [Oracle guide to Domino web server setup](https://docs.oracle.com/cd/E52734_01/oam/AIAAG/GUID-316CB8A8-E8D3-44BD-B2C6-64AD31BE345A.htm)
- [MinIO AIStor HTTP endpoints](https://docs.min.io/aistor/reference/aistor-server/http-endpoints/)
- [Synology service network ports, regional page](https://kb.synology.com/en-nz/DSM/tutorial/What_network_ports_are_used_by_Synology_services)
- [FortiGuard Dropbox LAN sync discovery](https://fortiguard.fortinet.com/appcontrol/36313)
- [FortiGuard Dropbox application](https://fortiguard.fortinet.com/appcontrol/17459)
- [Android TV Remote client implementation, Apache-2.0](https://github.com/tronikos/androidtvremote2/blob/main/src/androidtvremote2/androidtv_remote.py)
- [Metz MQF81 series port usage](https://metzblue.com/fileadmin/Support/Download/Port_usage_information/2026/MQF81_series_products_port_usage.pdf)
- [Techage XMEye and iCSee camera TCP port](https://www.techage.com/blogs/news/how-to-fix-a-blacklisted-ip-address-on-techage-cameras)

Each port record names its source URL. No device rows are included.
