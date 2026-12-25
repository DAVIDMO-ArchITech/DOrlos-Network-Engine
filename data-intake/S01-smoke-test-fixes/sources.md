# Smoke-test fixes (3.0 video, finding #7)

Ports the demo office showed with only an unrelated IANA name. Sources read 2026-12-25:

- [Sonos: Configure your firewall to work with Sonos](https://support.sonos.com/en-us/article/configure-your-firewall-to-work-with-sonos): TCP 1400, 1410, 1443, 1843, 3400, 3401, 3500 are Sonos control; TCP 4070 is Spotify Connect.
- [LenelS2 KB: What TCP ports need to be open for HID Edge readers to communicate?](https://kb.lenels2.com/home/what-tcp-ports-need-to-be-open-for-hid-edge-readers-to-communicate)
- [Senstar Symphony AC: HID VertX/Edge controllers setup guide](https://xnet.senstar.com/webhelp/SymphonyAC/1.2/en/HID-VertX-EdgeControllersSetupGu.html): connection port 4070, listen port 4050.
- [AxxonSoft documentation](https://docs.axxonsoft.com/confluence/x/4ockBw): HID controllers default to port 4070.
- [SecurityWeek: Hackers can unlock doors via flaw in HID controllers](https://www.securityweek.com/hackers-can-unlock-doors-flaw-hid-controllers/), [Security Affairs](https://securityaffairs.com/45875/hacking/hid-door-controllers.html), [Genetec: ZDI-16-223](https://www.genetec.com/resources/articles/zdi-16-223-hid-vertx-edge-remote-code-execution-vulnerability): discoveryd answers on UDP 4070.
- [Fortinet: FortiOS 7.4 incoming ports](https://docs.fortinet.com/document/fortigate/7.4.0/fortios-ports/637075/incoming-ports): a FortiGate listens on TCP 22, 80 and 443 (administration), 8013 (Security Fabric) and 703 (HA). TCP 541 (FGFM) is listed under FortiManager. Used for the FortiGate family's port list in B01-fortinet.
