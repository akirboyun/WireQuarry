"""Copy retained identities, rule definitions and the administrator into a fresh deployment."""

import argparse
import json
import os
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from sqlalchemy import JSON, Boolean, func, select

from . import mac_registry, models
from .database import insert, serial_write
from .workspace_lock import hold_workspace

RULE_TABLES = (models.saved_alert_rules, models.builtin_alert_settings, models.builtin_alert_notes,
               models.capture_regex_rules, models.device_type_registry)


def read_values(rows, table):
    records = []
    for row in rows:
        values = dict(row)
        for field in table.columns:
            value = values.get(field.name)
            if isinstance(field.type, JSON) and value is not None:
                values[field.name] = json.loads(value)
            elif isinstance(field.type, Boolean) and value is not None:
                values[field.name] = bool(value)
        records.append(values)
    return records


def capture_inventory(source, admin_id):
    addresses = {value for address, in source.execute("""
        SELECT DISTINCT src_mac FROM packets WHERE src_mac IS NOT NULL
        UNION SELECT DISTINCT dst_mac FROM packets WHERE dst_mac IS NOT NULL
        UNION SELECT mac FROM devices
    """) if (value := mac_registry.normalize(address))}
    names = set()
    for address, aliases in source.execute("""
        SELECT mac, hostnames FROM devices WHERE hostnames IS NOT NULL
        UNION SELECT d.mac, o.hostnames FROM device_observations o JOIN devices d ON d.id = o.device_id
            WHERE o.hostnames IS NOT NULL
    """):
        mac = mac_registry.normalize(address)
        if mac:
            names.update((mac, name, "observed") for name in (json.loads(aliases) or []) if isinstance(name, str) and name)
    preferred = {}
    for address, name, owner_id in source.execute("""
        SELECT mac, custom_name, NULL FROM devices WHERE custom_name IS NOT NULL
        UNION ALL SELECT d.mac, p.custom_name, p.owner_id FROM device_profiles p JOIN devices d ON d.id = p.device_id
            WHERE p.custom_name IS NOT NULL
    """):
        mac = mac_registry.normalize(address)
        if mac and name:
            names.add((mac, name, "alias"))
            if owner_id == admin_id or (owner_id is None and mac not in preferred):
                preferred[mac] = name
    names.update((mac, name, "administrator") for mac, name in preferred.items())
    return sorted(addresses), sorted(names)


def snapshot(source_path):
    with closing(sqlite3.connect(source_path.resolve().as_uri() + "?mode=ro", uri=True)) as source:
        source.row_factory = sqlite3.Row
        source.execute("BEGIN")
        admin, = read_values(source.execute("SELECT * FROM accounts WHERE role = 'admin' AND removed_at IS NULL"), models.accounts)
        admin["saved_filters"] = []
        rules = {table.name: read_values(source.execute(f'SELECT * FROM "{table.name}"'), table) for table in RULE_TABLES}
        groups = {sid: i for i, (sid,) in enumerate(source.execute("SELECT DISTINCT session_id FROM protocol_tracking_rules ORDER BY session_id"), 1)}
        presets = [dict(preset_id=groups[sid], protocol=protocol, mode=mode) for sid, protocol, mode in
                   source.execute("SELECT session_id, protocol, mode FROM protocol_tracking_rules")]
        macs, names = capture_inventory(source, admin["id"])
        return {"admin": admin, "rules": rules, "presets": presets, "macs": macs, "names": names}


def migrate(retained, database, root):
    if not database.startswith(("postgresql://", "postgresql+psycopg://")):
        raise ValueError("A PostgreSQL destination is required")
    admin, macs, names = retained["admin"], retained["macs"], retained["names"]
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    with hold_workspace(root):
        engine = models.connect(database)
        try:
            models.initialize(engine)
            with engine.begin() as conn:
                serial_write(conn)
                if conn.scalar(select(func.count()).select_from(models.accounts)) or conn.scalar(select(func.count()).select_from(models.sessions)):
                    raise ValueError("Retained data can only be loaded into a fresh workspace")
                conn.execute(insert(models.accounts).values(**admin))
                counts = {}
                for table in RULE_TABLES:
                    values = retained["rules"].get(table.name, [])
                    if values:
                        conn.execute(insert(table), values)
                    counts[table.name] = len(values)
                presets = retained["presets"]
                if presets:
                    conn.execute(insert(models.protocol_rule_presets), presets)
                counts["protocol_rule_presets"] = len({row["preset_id"] for row in presets})
                for table in (models.accounts, models.saved_alert_rules):
                    conn.exec_driver_sql(f"SELECT setval(pg_get_serial_sequence('{table.name}', 'id'), coalesce(max(id), 1), count(*) > 0) FROM {table.name}")
                mac_registry.remember(root, macs, names)
            archive = root / mac_registry.FILE_NAME
            archive.chmod(0o600)
            if os.geteuid() == 0:
                owner = root.stat()
                os.chown(archive, owner.st_uid, owner.st_gid)
            return {"administrator": 1, "mac_addresses": len(macs), "device_names": len(names), **counts}
        finally:
            engine.dispose()


def main():
    parser = argparse.ArgumentParser(description="Retain WireQuarry identities, rule definitions and administrator")
    parser.add_argument("source", type=Path, nargs="?")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--prepare", action="store_true", help="Write the minimal private transfer data to stdout")
    mode.add_argument("--stdin", action="store_true", help="Load prepared private data from stdin")
    args = parser.parse_args()
    os.umask(0o077)
    if not args.stdin and args.source is None:
        parser.error("Provide a legacy SQLite database or --stdin")
    retained = json.load(sys.stdin) if args.stdin else snapshot(args.source)
    if args.prepare:
        json.dump(retained, sys.stdout)
        return
    directory, database = models.workspace_location()
    if isinstance(database, Path):
        parser.error("Configure the target PostgreSQL connection before migrating")
    result = migrate(retained, database, directory)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
