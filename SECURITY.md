# Security policy

## Reporting a vulnerability

Please **don't open a public issue** for a security problem. Use GitHub's private reporting instead: **Security → Report a vulnerability** on this repository. You'll get a reply as soon as possible; this is a one-person project, so allow a few days.

Helpful details: the engine version or commit, what an attacker could do, and the smallest way to reproduce it.

## What's in scope

- Parsing of anything that comes off the network: SNMP replies, discovery answers (UPnP, mDNS, NetBIOS, LLMNR, WS-Discovery and the others), web pages, certificates, service greetings and captured frames.
- The database builders and the files they read.
- Anything that could make the engine write to a device. It is meant to be read-only on the network.

## Supported versions

Fixes go into the latest version on `main`. The apps built on the engine pick them up in their next release.
