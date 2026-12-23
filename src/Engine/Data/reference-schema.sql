-- D.Orlo's Network Engine · reference database (reference.db), schema version 1.
-- Shared, read-only facts every app looks up: ports, services, port lists, brands and device families.
-- Built by tools/ReferenceBuilder from the files in src/Engine/Data and the research intake (data-intake/).
-- The field names follow "Network Suite — Port and Device Database Research Brief.md".

PRAGMA foreign_keys = ON;

CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Where a fact came from (sources.md, plus the registries the builder downloads).
CREATE TABLE source (
    id        INTEGER PRIMARY KEY,
    url       TEXT NOT NULL UNIQUE,        -- a URL, 'observed', or 'seed:<what>' for our own starting data
    title     TEXT,
    read_date TEXT                         -- ISO date the page was read
);

-- ── Ports ────────────────────────────────────────────────────────────────────

-- One service on one port (or port range) and protocol. A port can have several; rank 1 is the best-known.
-- Rows come from the IANA registry (origin 'iana') and from ports-known.jsonl (origin 'known').
CREATE TABLE port_service (
    id          INTEGER PRIMARY KEY,
    port        INTEGER NOT NULL CHECK (port BETWEEN 0 AND 65535),
    port_end    INTEGER NOT NULL CHECK (port_end BETWEEN port AND 65535),   -- = port for a single port
    proto       TEXT    NOT NULL CHECK (proto IN ('tcp','udp','sctp','dccp')),
    rank        INTEGER NOT NULL CHECK (rank >= 1),
    service     TEXT    NOT NULL,          -- full name, plain words
    short       TEXT    NOT NULL,          -- table-column label
    description TEXT    NOT NULL DEFAULT '',
    category    TEXT    NOT NULL DEFAULT 'other',
    origin      TEXT    NOT NULL CHECK (origin IN ('iana','known')),
    official    INTEGER NOT NULL DEFAULT 0,  -- 1 when this is (or matches) the IANA assignment
    iana_name   TEXT,                        -- the IANA service name, when there is one
    risk        TEXT    NOT NULL DEFAULT '',
    confidence  TEXT    NOT NULL CHECK (confidence IN ('documented','advisory','observed','community','registry','seed')),
    source_id   INTEGER NOT NULL REFERENCES source(id),
    notes       TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX ix_port_service_port ON port_service (port, proto, rank);

-- The device types a port points to (ports-known.jsonl "devices").
CREATE TABLE port_service_device (
    service_id  INTEGER NOT NULL REFERENCES port_service(id),
    device_type TEXT    NOT NULL REFERENCES device_type(code),
    PRIMARY KEY (service_id, device_type)
);

-- Suggestions from research that a port should join one of our lists ("suggest"). The developer decides.
CREATE TABLE port_service_suggest (
    service_id INTEGER NOT NULL REFERENCES port_service(id),
    list       TEXT    NOT NULL,
    PRIMARY KEY (service_id, list)
);

-- IANA service names, including the ones with no port, for decoding mDNS / DNS-SD types such as _ipp._tcp.
CREATE TABLE service_name (
    name        TEXT PRIMARY KEY COLLATE NOCASE,
    description TEXT NOT NULL,
    protos      TEXT NOT NULL DEFAULT ''     -- e.g. 'tcp,udp'
);

-- Our port lists: the scan presets and the server list. Edited in src/Engine/Data/port-lists.json.
CREATE TABLE port_list (
    name  TEXT PRIMARY KEY,                  -- 'quick', 'standard', 'deep', 'every', 'server', 'probe-http', ...
    kind  TEXT NOT NULL CHECK (kind IN ('preset','server','probe')),  -- scan preset, the server list, or a probe list
    title TEXT NOT NULL,
    hint  TEXT NOT NULL DEFAULT '',
    spec  TEXT NOT NULL,                     -- the list as typed, e.g. '20-25,53,80-90'
    ord   INTEGER NOT NULL
);
CREATE TABLE port_list_entry (
    list     TEXT    NOT NULL REFERENCES port_list(name),
    port     INTEGER NOT NULL,
    port_end INTEGER NOT NULL,
    PRIMARY KEY (list, port)
);

-- ── Devices ──────────────────────────────────────────────────────────────────

-- The engine's DeviceType values, so names can be joined and shown.
CREATE TABLE device_type (
    code TEXT PRIMARY KEY,                   -- 'SecurityCamera'
    name TEXT NOT NULL                       -- 'Security Camera'
);

-- A maker. parent_id links a brand to the company that bought it (Aerohive → Extreme).
CREATE TABLE brand (
    id         INTEGER PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE COLLATE NOCASE,
    parent_id  INTEGER REFERENCES brand(id),
    usual_type TEXT REFERENCES device_type(code),  -- what this maker most often makes
    major      INTEGER NOT NULL DEFAULT 0,          -- 1 = gets the hardware deep dive
    notes      TEXT NOT NULL DEFAULT ''
);
-- Other names a brand appears under: former names, IEEE spellings, product badges.
CREATE TABLE brand_alias (
    brand_id INTEGER NOT NULL REFERENCES brand(id),
    alias    TEXT    NOT NULL COLLATE NOCASE,
    kind     TEXT    NOT NULL CHECK (kind IN ('former','oui','badge','other')),
    PRIMARY KEY (brand_id, alias)
);
-- IANA Private Enterprise Numbers (the number after 1.3.6.1.4.1 in sysObjectID).
CREATE TABLE brand_enterprise (
    enterprise INTEGER NOT NULL,
    brand_id   INTEGER NOT NULL REFERENCES brand(id),
    label      TEXT    NOT NULL DEFAULT '',  -- e.g. 'EdgeSwitch / UniFi Switch' when a brand has several
    profile    TEXT,                         -- the app's reading profile for this maker, if any
    PRIMARY KEY (enterprise, brand_id)
);

-- One device family: a product line that looks the same on the network (devices.jsonl).
CREATE TABLE device_family (
    id          TEXT PRIMARY KEY,            -- 'apc-nmc'
    brand_id    INTEGER NOT NULL REFERENCES brand(id),
    type        TEXT NOT NULL REFERENCES device_type(code),
    family      TEXT NOT NULL,
    description TEXT NOT NULL,
    manage      TEXT NOT NULL DEFAULT '',
    fragile     INTEGER NOT NULL DEFAULT 0,
    confidence  TEXT NOT NULL CHECK (confidence IN ('documented','advisory','observed','community','seed')),
    source_id   INTEGER NOT NULL REFERENCES source(id),
    notes       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX ix_device_family_brand ON device_family (brand_id);

-- How a family is recognized: one row per signal value (oui_vendors, mdns, upnp, snmp_enterprise, ...).
CREATE TABLE device_signal (
    family_id TEXT NOT NULL REFERENCES device_family(id),
    kind      TEXT NOT NULL CHECK (kind IN ('oui_vendor','mdns','upnp','snmp_enterprise','snmp_sysdescr','http','tls',
                                            'ssh','dhcp_vendor_class','hostname','discovery','snmp_objectid')),
    pattern   TEXT NOT NULL,                 -- regex (case-insensitive); exact value for oui_vendor / snmp_enterprise;
                                             -- for snmp_objectid a dotted sysObjectID prefix (matches it and everything below)
    PRIMARY KEY (family_id, kind, pattern)
);
CREATE INDEX ix_device_signal_kind ON device_signal (kind, pattern);

-- Individual models of a family, keyed by their exact sysObjectID (from the maker's MIB files).
CREATE TABLE device_model (
    family_id     TEXT NOT NULL REFERENCES device_family(id),
    sys_object_id TEXT NOT NULL,             -- dotted, e.g. 1.3.6.1.4.1.9.1.2435
    model         TEXT NOT NULL,             -- e.g. C9300-24T, or the MIB name when no model number is known
    description   TEXT,
    status        TEXT CHECK (status IN ('current','end-of-sale','end-of-support')),
    PRIMARY KEY (family_id, sys_object_id)
);
CREATE INDEX ix_device_model_oid ON device_model (sys_object_id);

-- Ports a family usually has open, most telling first (ports_tcp / ports_udp).
CREATE TABLE device_port (
    family_id TEXT    NOT NULL REFERENCES device_family(id),
    port      INTEGER NOT NULL,
    proto     TEXT    NOT NULL CHECK (proto IN ('tcp','udp')),
    ord       INTEGER NOT NULL,
    PRIMARY KEY (family_id, port, proto)
);

-- Things the scanner must know about a family ("special").
CREATE TABLE device_special (
    family_id TEXT    NOT NULL REFERENCES device_family(id),
    ord       INTEGER NOT NULL,
    text      TEXT    NOT NULL,
    PRIMARY KEY (family_id, ord)
);

-- How we can talk to a family and what each channel tells us ("talk", the hardware deep dive).
CREATE TABLE device_talk (
    id        INTEGER PRIMARY KEY,
    family_id TEXT    NOT NULL REFERENCES device_family(id),
    via       TEXT    NOT NULL,              -- 'snmp', 'redfish', 'ssh', 'http', 'ipmi', 'lldp', 'syslog', ...
    port      INTEGER,
    proto     TEXT CHECK (proto IN ('tcp','udp') OR proto IS NULL),
    access    TEXT    NOT NULL CHECK (access IN ('none','read-only','login','sends')),
    where_    TEXT    NOT NULL DEFAULT '',   -- OIDs / MIB names, API path, read-only command, log format
    source_id INTEGER REFERENCES source(id),
    notes     TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX ix_device_talk_family ON device_talk (family_id);
CREATE TABLE device_talk_gives (
    talk_id INTEGER NOT NULL REFERENCES device_talk(id),
    item    TEXT    NOT NULL,                -- 'model', 'serial', 'cpu', 'lldp-neighbors', ...
    PRIMARY KEY (talk_id, item)
);
-- IANA Private Enterprise Numbers: who owns each 1.3.6.1.4.1.N branch, so any SNMP device names its maker.
CREATE TABLE snmp_enterprise (
    number INTEGER PRIMARY KEY,
    org    TEXT    NOT NULL
);
