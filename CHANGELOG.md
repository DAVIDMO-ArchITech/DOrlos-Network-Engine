# Changelog

Versions of D.Orlo's Network Engine. The engine has its own version, separate from the apps built on it: a fix that only touches the engine bumps only this one.

## 0.50.2 (2026-12-25)

- **Port names can follow what the device told us.** New `PortDatabase.BestFor`, plus `Short` and `Describe` overloads that take the device's type and maker. A port with several meanings now gets the one that fits the device: first a service named for its maker, then one linked to its device type, then the usual ranking. A Hikvision camera's 8000 reads "Hikvision", not "HTTP-alt"; a router's 8080 reads "RouterOS proxy". Makers shorter than four letters ("HP") never match by name. The old overloads are unchanged.
- New test. Found while making the Multi-Net Scanner 3.0 video (smoke-test finding #6).

## 0.50.1 (2026-12-25)

- **Time servers are no longer filed under Hikvision.** A LibreNMS definition (`microsemitime`) lists Symmetricom/Microsemi time server IDs (enterprise 9070) beside one Hikvision prefix (39165), so the family builder made it a Hikvision "SyncServer" family. Four models (S350, TimeProvider 5000, SyncServer S600, TimeProvider 4100) showed as Hikvision. The family is removed and the builder (`tools/research/targets.py`) now skips that definition, so those IDs name their own IANA maker, Symmetricom. Hikvision's own enterprise still names Hikvision.
- The device database is rebuilt: **694 families, 14,513 exact models** (was 695 and 14,517). The rebuild also picked up one new IANA service name.
- New tests for both cases. Found while making the Multi-Net Scanner 3.0 video (smoke-test finding #2).

## 0.1.0

The first version, shipped inside Multi-Net Scanner 2.0.0.
