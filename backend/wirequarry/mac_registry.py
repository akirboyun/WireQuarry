"""Application-local device identities retained independently of captures."""

import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path

FILE_NAME = "mac-addresses.sqlite3"
MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")


def normalize(address):
    mac = str(address).strip().lower() if address else ""
    return mac if MAC.fullmatch(mac) else None


def connect(directory):
    db = sqlite3.connect(Path(directory) / FILE_NAME)
    db.execute("PRAGMA foreign_keys = ON")
    db.executescript("""
        CREATE TABLE IF NOT EXISTS mac_addresses (mac TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS device_names (
            mac TEXT NOT NULL REFERENCES mac_addresses(mac),
            name TEXT NOT NULL,
            kind TEXT NOT NULL CHECK(kind IN ('observed', 'alias', 'administrator')),
            PRIMARY KEY (mac, name, kind)
        );
    """)
    return db


def remember(directory, addresses, names):
    with closing(connect(directory)) as db, db:
        db.executemany("INSERT OR IGNORE INTO mac_addresses(mac) VALUES(?)", ((item,) for item in addresses))
        db.executemany("INSERT OR IGNORE INTO device_names(mac,name,kind) VALUES(?,?,?)", names)


def remember_manual_name(directory, addr, name, admin):
    mac = normalize(addr)
    if not mac:
        return
    if not admin and not name:
        return
    with closing(connect(directory)) as db, db:
        db.execute("INSERT OR IGNORE INTO mac_addresses(mac) VALUES(?)", (mac,))
        if admin:
            db.execute("DELETE FROM device_names WHERE mac = ? AND kind = 'administrator'", (mac,))
        if name:
            db.execute("INSERT OR IGNORE INTO device_names VALUES(?, ?, ?)", (mac, name, "administrator" if admin else "alias"))


def administrator_names(directory, addresses):
    if not addresses or not (Path(directory) / FILE_NAME).is_file():
        return {}
    with closing(connect(directory)) as db:
        return dict(db.execute("""
            SELECT mac, name FROM device_names
            WHERE kind = 'administrator' AND mac IN (SELECT value FROM json_each(?))
        """, (json.dumps(list(addresses)),)))
