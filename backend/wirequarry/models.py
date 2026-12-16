import json
import os
from decimal import Decimal
from pathlib import Path
from urllib.parse import quote

from sqlalchemy import (
    JSON, BigInteger, Boolean, CheckConstraint, Column, Float, ForeignKey, Index, Integer as SQLiteInteger, MetaData,
    String, Table, UniqueConstraint, create_engine, event,
)

from .search_text import register_search_functions
from .manual_conditions import register_network_functions
from .web_filters import observed_domain, observed_server

metadata = MetaData()
Integer = BigInteger().with_variant(SQLiteInteger(), "sqlite")


def table(name, *columns):
    return Table(name, metadata, Column("id", Integer, primary_key=True), *columns)


def ref(name, target, nullable=False):
    return Column(name, ForeignKey(target, ondelete="CASCADE"), nullable=nullable)


accounts = table(
    "accounts", Column("username", String, nullable=False), Column("password_hash", String, nullable=False),
    Column("role", String, nullable=False), Column("created_at", String, nullable=False),
    Column("removed_at", String), Column("must_change_password", Boolean, nullable=False, server_default="0"),
    Column("temporary_expires_at", Integer),
    Column("has_uploaded", Boolean, nullable=False, server_default="0"),
    Column("saved_filters", JSON, nullable=False, server_default="[]"),
    Column("first_name", String), Column("last_name", String), Column("email", String),
    Column("country", String), Column("position", String), Column("email_verified", Boolean),
    Column("organization", String), Column("locale", String, nullable=False, server_default="tr"),
    Column("suspended_at", String), Column("mfa_required", Boolean, nullable=False, server_default="0"),
    Column("mfa_enabled", Boolean, nullable=False, server_default="0"),
    Column("tour_seen", Boolean, nullable=False, server_default="0"),
    Column("tour_version", Integer, nullable=False, server_default="0"),
    CheckConstraint("role IN ('admin', 'user')"),
    CheckConstraint("role != 'admin' OR removed_at IS NULL"),
)
Index("ix_accounts_active_username", accounts.c.username, unique=True,
      sqlite_where=accounts.c.removed_at.is_(None), postgresql_where=accounts.c.removed_at.is_(None))
Index("ix_accounts_single_admin", accounts.c.role, unique=True,
      sqlite_where=accounts.c.role == "admin", postgresql_where=accounts.c.role == "admin")
password_policies = Table(
    "password_policies", metadata, Column("key", String, primary_key=True),
    Column("rules", JSON, nullable=False),
)
initial_setup = Table(
    "initial_setup", metadata, Column("key", String, primary_key=True),
    Column("digest", String, nullable=False), Column("expires_at", Integer, nullable=False),
)
account_factors = Table(
    "account_factors", metadata,
    Column("account_id", ForeignKey("accounts.id", ondelete="CASCADE"), primary_key=True),
    Column("secret", String, nullable=False), Column("pending_until", Integer),
    Column("last_step", Integer), Column("recovery", JSON, nullable=False, server_default="[]"),
)
smtp_settings = Table(
    'smtp_settings', metadata,
    Column('key', String, primary_key=True), Column('config', JSON, nullable=False),
    Column('password_encrypted', String, nullable=False),
)
account_sessions = Table(
    "account_sessions", metadata,
    Column("digest", String, primary_key=True), ref("account_id", "accounts.id"),
    Column("expires_at", Integer, nullable=False),
    Column("created_at", String), Column("user_agent", String),
)
Index("ix_account_sessions_account", account_sessions.c.account_id)
Index("ix_account_sessions_expiry", account_sessions.c.expires_at)
account_password_links = Table(
    "account_password_links", metadata,
    Column("account_id", ForeignKey("accounts.id", ondelete="CASCADE"), primary_key=True),
    Column("digest", String, unique=True, nullable=False),
    Column("expires_at", Integer, nullable=False),
)
registration_settings = Table(
    "registration_settings", metadata, Column("key", String, primary_key=True),
    Column("config", JSON, nullable=False), Column("captcha_secret", String, nullable=False),
)
registration_requests = Table(
    "registration_requests", metadata, Column("email", String, primary_key=True),
    Column("username", String, nullable=False), Column("locale", String, nullable=False),
    Column("digest", String, unique=True, nullable=False), Column("expires_at", Integer, nullable=False),
    Column("profile", JSON),
)
auth_rate_limits = Table(
    "auth_rate_limits", metadata, Column("key", String, primary_key=True),
    Column("count", Integer, nullable=False), Column("expires_at", Integer, nullable=False, index=True),
)
account_audit = table(
    "account_audit", ref("actor_id", "accounts.id"), ref("target_id", "accounts.id"),
    Column("action", String, nullable=False), Column("at", String, nullable=False),
)
sessions = table(
    "sessions", Column("filename", String, nullable=False), Column("imported_at", String),
    Column("total_packets", Integer, server_default="0"), Column("total_bytes", Integer, server_default="0"),
    Column("duration_sec", Float, server_default="0"), Column("status", String, nullable=False),
    Column("progress", Float, server_default="0"), Column("skipped", Integer, server_default="0"),
    Column("cancel_requested", Integer, server_default="0"), Column("file_size", Integer, nullable=False),
    Column("error", String), Column("is_demo", Integer, server_default="0"),
    Column("uploader_ip", String), Column("hidden_at", String),
    Column("sensitive_scan_version", Integer, nullable=False, server_default="0"),
    Column("owner_id", ForeignKey("accounts.id")),
)
network_review_settings = Table(
    "network_review_settings", metadata,
    Column("session_id", ForeignKey("sessions.id", ondelete="CASCADE"), primary_key=True),
    Column("reference_id", ForeignKey("sessions.id", ondelete="SET NULL")),
    Column("inventory", JSON, nullable=False, server_default="[]"),
)
workspace_settings = Table(
    "workspace_settings", metadata,
    Column("key", String, primary_key=True),
)
investigation_cases = table("investigation_cases", Column("name", String, nullable=False),
                            Column("created_at", String, nullable=False), Column("owner_id", ForeignKey("accounts.id")))
case_captures = Table(
    "case_captures", metadata,
    Column("case_id", ForeignKey("investigation_cases.id", ondelete="CASCADE"), primary_key=True),
    Column("session_id", ForeignKey("sessions.id", ondelete="CASCADE"), primary_key=True),
    Column("sensor", String, nullable=False), Column("offset_ms", Integer, nullable=False),
    Column("endpoint_aliases", JSON, nullable=False, server_default="[]"),
)
case_access = table(
    "case_access", ref("case_id", "investigation_cases.id"), Column("name", String, nullable=False),
    Column("role", String, nullable=False), Column("digest", String, nullable=False, unique=True),
    Column("revoked", Boolean, nullable=False, server_default="0"),
)
case_audit = table(
    "case_audit", ref("case_id", "investigation_cases.id"), Column("actor", String, nullable=False),
    Column("action", String, nullable=False), Column("at", String, nullable=False), Column("detail", String, nullable=False),
)
traffic_summaries = Table(
    "traffic_summaries", metadata,
    Column("session_id", ForeignKey("sessions.id", ondelete="CASCADE"), primary_key=True),
    Column("include_hidden", Boolean, primary_key=True),
    Column("blocked_protocols", JSON, nullable=False),
    Column("metrics", JSON, nullable=False),
)
devices = table(
    "devices", Column("mac", String, unique=True, nullable=False), Column("vendor", String),
    Column("device_type", String), Column("first_seen", Float), Column("last_seen", Float),
    Column("ip_addresses", JSON), Column("hostnames", JSON), Column("risk_score", Integer, server_default="0"),
    Column("custom_name", String), Column("custom_type", String),
)
device_profiles = Table(
    "device_profiles", metadata,
    Column("owner_id", ForeignKey("accounts.id"), primary_key=True),
    Column("device_id", ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True),
    Column("custom_name", String), Column("custom_type", String),
)
device_type_registry = Table(
    "device_type_registry", metadata,
    Column("key", String, primary_key=True), Column("name", String, nullable=False), Column("name_en", String),
    Column("archived", Boolean, nullable=False, server_default="0"),
)
device_observations = table(
    "device_observations", ref("session_id", "sessions.id"), ref("device_id", "devices.id"),
    Column("app_protocol", String, nullable=False), Column("first_seen", Float), Column("last_seen", Float),
    Column("ip_addresses", JSON), Column("hostnames", JSON), Column("device_type", String),
    Column("packet_count", Integer), Column("byte_count", Integer),
    UniqueConstraint("session_id", "app_protocol", "device_id"),
)
flows = table(
    "flows", ref("session_id", "sessions.id"), ref("src_device_id", "devices.id", True),
    ref("dst_device_id", "devices.id", True), Column("src_ip", String), Column("dst_ip", String),
    Column("src_port", Integer), Column("dst_port", Integer), Column("protocol", String),
    Column("app_protocol", String, nullable=False), Column("packets", Integer), Column("bytes", Integer),
    Column("start_ts", Float), Column("end_ts", Float), Column("risk_level", String, server_default="low"),
    Column("stream_key", String, nullable=False), UniqueConstraint("session_id", "stream_key", "app_protocol"),
)
packets = table(
    "packets", ref("session_id", "sessions.id"), Column("ts", Float, nullable=False),
    Column("src_mac", String), Column("dst_mac", String), Column("src_ip", String), Column("dst_ip", String),
    Column("src_port", Integer), Column("dst_port", Integer), Column("protocol", String),
    Column("app_protocol", String, nullable=False), Column("length", Integer), Column("flags", String),
    ref("stream_id", "flows.id"), Column("raw_ref", Integer), Column("captured_length", Integer),
    Column("linktype", Integer), Column("details", JSON), ref("src_device_id", "devices.id", True),
    ref("dst_device_id", "devices.id", True),
)
sensitive_findings = table(
    "sensitive_findings", ref("session_id", "sessions.id"), ref("packet_id", "packets.id"),
    Column("category", String, nullable=False), Column("severity", String, nullable=False),
    Column("result", JSON, nullable=False),
)
sensitive_finding_reviews = Table(
    "sensitive_finding_reviews", metadata,
    Column("packet_id", ForeignKey("packets.id", ondelete="CASCADE"), primary_key=True),
    Column("rule_id", String, primary_key=True), Column("match_offset", Integer, primary_key=True),
    Column("match_length", Integer, primary_key=True), Column("occurrence", Integer, primary_key=True),
    Column("status", String, nullable=False),
    CheckConstraint("status IN ('viewed', 'reviewed', 'false_positive')"),
)
capture_regex_rules = Table(
    "capture_regex_rules", metadata, Column("key", String, primary_key=True),
    Column("config", JSON, nullable=False),
    Column("builtin_definition", JSON(none_as_null=True)),
)
capture_rule_snapshots = Table(
    "capture_rule_snapshots", metadata,
    Column("session_id", ForeignKey("sessions.id", ondelete="CASCADE"), primary_key=True),
    Column("rules", JSON, nullable=False),
)
sensitive_scan_jobs = Table(
    "sensitive_scan_jobs", metadata,
    Column("session_id", ForeignKey("sessions.id", ondelete="CASCADE"), primary_key=True),
    Column("run_id", String, nullable=False), Column("status", String, nullable=False),
    Column("total_packets", Integer, nullable=False), Column("processed_packets", Integer, nullable=False),
    Column("skipped_packets", Integer, nullable=False), Column("finding_count", Integer, nullable=False),
    Column("error", String),
    Column("plan", JSON),
)
protocol_events = Table(
    "protocol_events", metadata,
    Column("session_id", ForeignKey("sessions.id", ondelete="CASCADE"), primary_key=True),
    Column("kind", String, primary_key=True),
    Column("packet_id", ForeignKey("packets.id", ondelete="CASCADE"), primary_key=True),
)
tls_fingerprint_samples = Table(
    "tls_fingerprint_samples", metadata,
    Column("packet_id", ForeignKey("packets.id", ondelete="CASCADE"), primary_key=True),
    ref("session_id", "sessions.id"), Column("algorithm", String, nullable=False),
    Column("fingerprint", String, nullable=False),
)
Index("ix_tls_fingerprints_session", tls_fingerprint_samples.c.session_id, tls_fingerprint_samples.c.algorithm)
hidden_packets = Table(
    "hidden_packets", metadata,
    Column("packet_id", ForeignKey("packets.id", ondelete="CASCADE"), primary_key=True),
    ref("session_id", "sessions.id"), Column("hidden_at", String, nullable=False),
)
device_links = table(
    "device_links", ref("session_id", "sessions.id"), ref("device_a", "devices.id"), ref("device_b", "devices.id"),
    Column("packet_count", Integer), Column("byte_count", Integer), Column("protocols", JSON),
    Column("app_protocol", String, nullable=False), Column("last_seen", Float),
    Column("risk_level", String, server_default="low"),
    UniqueConstraint("session_id", "app_protocol", "device_a", "device_b"),
)
http_transactions = table(
    "http_transactions", ref("flow_id", "flows.id"), ref("session_id", "sessions.id"),
    Column("method", String), Column("url", String),
    Column("host", String), Column("status_code", Integer), Column("req_headers", JSON), Column("res_headers", JSON),
    Column("req_size", Integer), Column("res_size", Integer), Column("ts", Float),
    Column("req_preview", String), Column("res_preview", String), Column("flags", JSON),
    Column("req_line", String), Column("res_line", String), Column("response_ts", Float),
    Column("stored_domain", String), Column("stored_server", String),
)
web_classifications = Table(
    "web_classifications", metadata,
    Column("transaction_id", ForeignKey("http_transactions.id", ondelete="CASCADE"), primary_key=True),
    ref("session_id", "sessions.id"), Column("domain_matches", JSON, nullable=False),
    Column("request_matches", JSON, nullable=False), Column("category_tags", JSON),
)
web_classification_scans = Table(
    "web_classification_scans", metadata,
    Column("session_id", ForeignKey("sessions.id", ondelete="CASCADE"), primary_key=True),
    Column("generation", String, nullable=False), Column("scanned", Integer, nullable=False),
    Column("domain_hits", Integer, nullable=False), Column("request_hits", Integer, nullable=False),
    Column("category_counts", JSON),
)
web_domain_counts = Table(
    "web_domain_counts", metadata,
    Column("session_id", ForeignKey("sessions.id", ondelete="CASCADE"), primary_key=True),
    Column("domain", String, primary_key=True), Column("http_packets", Integer, nullable=False),
    Column("https_packets", Integer, nullable=False), Column("dns_packets", Integer, nullable=False),
)
web_domain_scans = Table(
    "web_domain_scans", metadata,
    Column("session_id", ForeignKey("sessions.id", ondelete="CASCADE"), primary_key=True),
    Column("version", Integer, nullable=False),
)
web_domain_devices = Table(
    "web_domain_devices", metadata,
    Column("session_id", ForeignKey("sessions.id", ondelete="CASCADE"), primary_key=True),
    Column("domain", String, primary_key=True),
    Column("device_id", ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True),
    Column("protocol", String, primary_key=True), Column("packets", Integer, nullable=False),
    Column("last_seen", Float, nullable=False), Column("ip", String),
)
http_transaction_packets = Table(
    "http_transaction_packets", metadata,
    Column("session_id", ForeignKey("sessions.id", ondelete="CASCADE"), primary_key=True),
    Column("transaction_id", ForeignKey("http_transactions.id", ondelete="CASCADE"), primary_key=True),
    Column("packet_id", ForeignKey("packets.id", ondelete="CASCADE"), primary_key=True),
)
Index("ix_http_transaction_packet", http_transaction_packets.c.packet_id)
web_domain_packets = Table(
    "web_domain_packets", metadata,
    Column("session_id", ForeignKey("sessions.id", ondelete="CASCADE"), primary_key=True),
    Column("domain", String, primary_key=True),
    Column("packet_id", ForeignKey("packets.id", ondelete="CASCADE"), primary_key=True),
)
protocol_tracking_rules = table(
    "protocol_tracking_rules", ref("session_id", "sessions.id"), Column("protocol", String, nullable=False),
    Column("mode", String, nullable=False), Column("reason", String),
    CheckConstraint("mode IN ('full', 'record_only', 'ignore')"),
    UniqueConstraint("session_id", "protocol"),
)
protocol_rule_presets = Table(
    "protocol_rule_presets", metadata,
    Column("preset_id", Integer, primary_key=True), Column("protocol", String, primary_key=True),
    Column("mode", String, nullable=False), CheckConstraint("mode IN ('full', 'record_only', 'ignore')"),
)
saved_alert_rules = table(
    "saved_alert_rules", Column("name", String, nullable=False), Column("severity", String, nullable=False),
    Column("conditions", JSON, nullable=False), Column("enabled", Boolean, nullable=False, server_default="1"),
    Column("match_mode", String, nullable=False, server_default="all"),
    Column("rule_kind", String, nullable=False, server_default="packet"),
    Column("window_config", JSON), Column("event_key", String),
    Column("description", String, nullable=False, server_default=""),
    Column("impact", String, nullable=False, server_default=""), Column("solution", String, nullable=False, server_default=""),
    Column("description_en", String, nullable=False, server_default=""),
    Column("impact_en", String, nullable=False, server_default=""),
    Column("solution_en", String, nullable=False, server_default=""),
)
builtin_alert_settings = Table(
    "builtin_alert_settings", metadata, Column("rule_key", String, primary_key=True),
    Column("enabled", Boolean, nullable=False),
)
builtin_alert_notes = Table(
    "builtin_alert_notes", metadata, Column("rule_key", String, primary_key=True),
    Column("summary_tr", String), Column("impact_tr", String), Column("solution_tr", String),
    Column("summary_en", String), Column("impact_en", String), Column("solution_en", String),
)
alert_reanalyses = Table(
    "alert_reanalyses", metadata,
    Column("session_id", ForeignKey("sessions.id", ondelete="CASCADE"), primary_key=True),
    Column("run_id", String, nullable=False),
    Column("status", String, nullable=False),
    Column("processed_packets", Integer, nullable=False, server_default="0"),
    Column("total_packets", Integer, nullable=False),
    Column("added_alerts", Integer, nullable=False, server_default="0"),
    Column("skipped_packets", Integer, nullable=False, server_default="0"),
    Column("error", String),
)
alert_rule_scans = Table(
    "alert_rule_scans", metadata,
    Column("rule_id", ForeignKey("saved_alert_rules.id", ondelete="CASCADE"), primary_key=True),
    Column("session_id", ForeignKey("sessions.id", ondelete="CASCADE"), primary_key=True),
)
hostlist_scans = Table(
    "hostlist_scans", metadata,
    Column("session_id", ForeignKey("sessions.id", ondelete="CASCADE"), primary_key=True),
    Column("generation", String, nullable=False), Column("scanned_packets", Integer, nullable=False),
    Column("skipped_packets", Integer, nullable=False), Column("added_alerts", Integer, nullable=False),
)
alerts = table(
    "alerts", Column("alert_number", String), ref("session_id", "sessions.id"), ref("flow_id", "flows.id"),
    ref("packet_id", "packets.id"), Column("rule", String), Column("severity", String),
    Column("description", String), Column("ts", Float),
    ref("saved_rule_id", "saved_alert_rules.id", True),
    Column("reviewed", Boolean, nullable=False, server_default="0"),
    Column("hidden", Boolean, nullable=False, server_default="0"),
    Column("match_count", Integer, nullable=False, server_default="1"),
    Column("status", String, nullable=False, server_default="new"), Column("hostlist_evidence", JSON),
)
Index("ix_packets_session_ts", packets.c.session_id, packets.c.ts)
Index("ix_packets_session_protocol_id", packets.c.session_id, packets.c.app_protocol, packets.c.id)
Index("ix_packets_session_id", packets.c.session_id, packets.c.id)
Index("ix_packets_src_ip_session", packets.c.src_ip, packets.c.session_id)
Index("ix_packets_session_device_pair_ts", packets.c.session_id, packets.c.src_device_id, packets.c.dst_device_id, packets.c.ts)
Index("ix_packets_flow", packets.c.stream_id)
Index("ix_sensitive_findings_session_packet", sensitive_findings.c.session_id, sensitive_findings.c.packet_id)
Index("ix_hidden_packets_session", hidden_packets.c.session_id, hidden_packets.c.packet_id)
Index("ix_http_flow", http_transactions.c.flow_id)
Index("ix_web_classifications_session", web_classifications.c.session_id)
Index("ix_web_domain_packets_packet", web_domain_packets.c.packet_id)
Index("ix_alert_session_id", alerts.c.session_id, alerts.c.id)
Index("ix_alert_packet", alerts.c.packet_id)


def workspace_location(directory=None):
    root = Path(directory or os.environ.get("WIREQUARRY_DATA_DIR") or os.environ.get("PACKETLENS_DATA_DIR")
                or Path.cwd() / ".packetlens").resolve()
    database = os.environ.get("WIREQUARRY_DATABASE_URL")
    secret = os.environ.get("WIREQUARRY_POSTGRES_PASSWORD_FILE")
    if not database and secret:
        password = Path(secret).read_text(encoding="utf-8").strip()
        if not password:
            raise ValueError("PostgreSQL password file is empty")
        database = f"postgresql+psycopg://wirequarry:{quote(password, safe='')}@database:5432/wirequarry"
    return root, database or root / "packetlens.sqlite3"


def connect(path: Path | str):
    if isinstance(path, str) and path.startswith(("postgresql://", "postgresql+psycopg://")):
        return create_engine(path.replace("postgresql://", "postgresql+psycopg://", 1),
                             pool_pre_ping=True, hide_parameters=True, json_serializer=postgres_json)
    engine = create_engine(f"sqlite:///{path}", connect_args={"timeout": 60}, hide_parameters=True)

    @event.listens_for(engine, "connect")
    def configure(db, _):
        register_search_functions(db)
        register_network_functions(db)
        db.create_function("wire_web_domain", 3, observed_domain, deterministic=True)
        db.create_function("wire_web_server", 2, observed_server, deterministic=True)
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=60000")

    return engine


def postgres_json(value):
    def numeric(item):
        if isinstance(item, Decimal):
            return int(item) if item == item.to_integral_value() else float(item)
        raise TypeError(f"Cannot encode {type(item).__name__} in a JSON column")
    return json.dumps(value, default=numeric)


def initialize(engine):
    if engine.dialect.name == "postgresql":
        with engine.begin() as conn:
            conn.exec_driver_sql("SELECT pg_advisory_xact_lock(572338731950782110)")
            metadata.create_all(conn)
            conn.exec_driver_sql(Path(__file__).with_name("postgresql.sql").read_text())
        return
    with engine.begin() as conn:
        conn.exec_driver_sql("PRAGMA journal_mode=WAL")
        metadata.create_all(conn)
        conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_packets_src_ip_session ON packets(src_ip, session_id)")
        conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_packets_session_device_pair_ts ON packets(session_id, src_device_id, dst_device_id, ts)")
        account_columns = {col[1] for col in conn.exec_driver_sql("PRAGMA table_info(accounts)")}
        if "saved_filters" not in account_columns:
            conn.exec_driver_sql("ALTER TABLE accounts ADD COLUMN saved_filters JSON NOT NULL DEFAULT '[]'")
        if "temporary_expires_at" not in account_columns:
            conn.exec_driver_sql("ALTER TABLE accounts ADD COLUMN temporary_expires_at INTEGER")
        for name, definition in {"first_name": "TEXT", "last_name": "TEXT", "email": "TEXT", "country": "TEXT",
                                 "position": "TEXT", "email_verified": "BOOLEAN",
                                 "organization": "TEXT", "locale": "TEXT NOT NULL DEFAULT 'tr'",
                                 "suspended_at": "TEXT", "mfa_required": "BOOLEAN NOT NULL DEFAULT FALSE",
                                 "mfa_enabled": "BOOLEAN NOT NULL DEFAULT FALSE", "tour_seen": "BOOLEAN NOT NULL DEFAULT FALSE",
                                 "tour_version": "INTEGER NOT NULL DEFAULT 0"}.items():
            if name not in account_columns:
                conn.exec_driver_sql(f"ALTER TABLE accounts ADD COLUMN {name} {definition}")
        if "profile" not in {col[1] for col in conn.exec_driver_sql("PRAGMA table_info(registration_requests)")}:
            conn.exec_driver_sql("ALTER TABLE registration_requests ADD COLUMN profile JSON")
        session_columns = {col[1] for col in conn.exec_driver_sql("PRAGMA table_info(account_sessions)")}
        for name in ("created_at", "user_agent"):
            if name not in session_columns:
                conn.exec_driver_sql(f"ALTER TABLE account_sessions ADD COLUMN {name} TEXT")
        conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_account_audit_target ON account_audit(target_id, action, id)")
        if "endpoint_aliases" not in {col[1] for col in conn.exec_driver_sql("PRAGMA table_info(case_captures)")}:
            conn.exec_driver_sql("ALTER TABLE case_captures ADD COLUMN endpoint_aliases JSON NOT NULL DEFAULT '[]'")
        session_columns = {column[1] for column in conn.exec_driver_sql("PRAGMA table_info(sessions)")}
        if "owner_id" not in session_columns:
            conn.exec_driver_sql("ALTER TABLE sessions ADD COLUMN owner_id INTEGER REFERENCES accounts(id)")
        conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_sessions_owner ON sessions(owner_id, id)")
        if "owner_id" not in {col[1] for col in conn.exec_driver_sql("PRAGMA table_info(investigation_cases)")}:
            conn.exec_driver_sql("ALTER TABLE investigation_cases ADD COLUMN owner_id INTEGER REFERENCES accounts(id)")
        for name in ("uploader_ip", "hidden_at"):
            if name not in session_columns:
                conn.exec_driver_sql(f"ALTER TABLE sessions ADD COLUMN {name} TEXT")
        if "sensitive_scan_version" not in session_columns:
            conn.exec_driver_sql("ALTER TABLE sessions ADD COLUMN sensitive_scan_version INTEGER NOT NULL DEFAULT 0")
        if "plan" not in {column[1] for column in conn.exec_driver_sql("PRAGMA table_info(sensitive_scan_jobs)")}:
            conn.exec_driver_sql("ALTER TABLE sensitive_scan_jobs ADD COLUMN plan JSON")
        if "builtin_definition" not in {column[1] for column in conn.exec_driver_sql("PRAGMA table_info(capture_regex_rules)")}:
            conn.exec_driver_sql("ALTER TABLE capture_regex_rules ADD COLUMN builtin_definition JSON")
        review_schema = conn.exec_driver_sql("SELECT sql FROM sqlite_master WHERE name = 'sensitive_finding_reviews'").scalar_one()
        if "'viewed'" not in review_schema:
            conn.exec_driver_sql("SAVEPOINT sensitive_review_status")
            conn.exec_driver_sql("ALTER TABLE sensitive_finding_reviews RENAME TO sensitive_finding_reviews_legacy")
            sensitive_finding_reviews.create(conn)
            columns = ", ".join(sensitive_finding_reviews.c.keys())
            conn.exec_driver_sql(f"INSERT INTO sensitive_finding_reviews ({columns}) "
                                 f"SELECT {columns} FROM sensitive_finding_reviews_legacy")
            conn.exec_driver_sql("DROP TABLE sensitive_finding_reviews_legacy")
            conn.exec_driver_sql("RELEASE sensitive_review_status")
        for table_name, name in (("web_classifications", "category_tags"), ("web_classification_scans", "category_counts")):
            if name not in {col[1] for col in conn.exec_driver_sql(f"PRAGMA table_info({table_name})")}:
                conn.exec_driver_sql(f"ALTER TABLE {table_name} ADD COLUMN {name} JSON")
        rule_columns = {column[1] for column in conn.exec_driver_sql("PRAGMA table_info(saved_alert_rules)")}
        for name, sql_type in (
            ("match_mode", "TEXT NOT NULL DEFAULT 'all'"), ("rule_kind", "TEXT NOT NULL DEFAULT 'packet'"),
            ("window_config", "JSON"), ("event_key", "TEXT"), ("description", "TEXT NOT NULL DEFAULT ''"),
            ("impact", "TEXT NOT NULL DEFAULT ''"), ("solution", "TEXT NOT NULL DEFAULT ''"),
        ):
            if name not in rule_columns:
                conn.exec_driver_sql(f"ALTER TABLE saved_alert_rules ADD COLUMN {name} {sql_type}")
        new_rule_fields = [name for name in ("description", "impact", "solution") if f"{name}_en" not in rule_columns]
        if new_rule_fields:
            conn.exec_driver_sql("SAVEPOINT manual_rule_languages")
            for name in new_rule_fields:
                conn.exec_driver_sql(f"ALTER TABLE saved_alert_rules ADD COLUMN {name}_en TEXT NOT NULL DEFAULT ''")
                # Existing text was shown in both languages. Seed the English field once.
                conn.exec_driver_sql(f"UPDATE saved_alert_rules SET {name}_en = {name} WHERE {name} <> ''")
            conn.exec_driver_sql("RELEASE manual_rule_languages")
        device_columns = {column[1] for column in conn.exec_driver_sql("PRAGMA table_info(devices)")}
        for name in ("custom_name", "custom_type"):
            if name not in device_columns:
                conn.exec_driver_sql(f"ALTER TABLE devices ADD COLUMN {name} TEXT")
        http_columns = {column[1] for column in conn.exec_driver_sql("PRAGMA table_info(http_transactions)")}
        if "session_id" not in http_columns:
            conn.exec_driver_sql("SAVEPOINT http_session")
            conn.exec_driver_sql("ALTER TABLE http_transactions ADD COLUMN session_id INTEGER REFERENCES sessions(id) ON DELETE CASCADE")
            conn.exec_driver_sql("""
                UPDATE http_transactions SET session_id = (
                    SELECT flows.session_id FROM flows WHERE flows.id = http_transactions.flow_id
                )
            """)
            conn.exec_driver_sql("RELEASE http_session")
        conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_http_session_ts ON http_transactions(session_id, ts DESC, id)")
        conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_http_session_id ON http_transactions(session_id, id)")
        for name, sql_type in (("req_line", "TEXT"), ("res_line", "TEXT"), ("response_ts", "REAL"),
                               ("stored_domain", "TEXT"), ("stored_server", "TEXT")):
            if name not in http_columns:
                conn.exec_driver_sql(f"ALTER TABLE http_transactions ADD COLUMN {name} {sql_type}")
        alert_columns = {column[1] for column in conn.exec_driver_sql("PRAGMA table_info(alerts)")}
        for name, sql_type in (
            ("saved_rule_id", "INTEGER REFERENCES saved_alert_rules(id) ON DELETE CASCADE"),
            ("reviewed", "BOOLEAN NOT NULL DEFAULT 0"),
            ("hidden", "BOOLEAN NOT NULL DEFAULT 0"),
            ("match_count", "INTEGER NOT NULL DEFAULT 1"),
            ("hostlist_evidence", "JSON"),
        ):
            if name not in alert_columns:
                conn.exec_driver_sql(f"ALTER TABLE alerts ADD COLUMN {name} {sql_type}")
        if "alert_number" not in alert_columns:
            conn.exec_driver_sql("ALTER TABLE alerts ADD COLUMN alert_number TEXT")
        # SQLite cannot add a non-constant default to an existing table.
        number = "CAST(1000000000000000 + (random() & 4503599627370495) AS TEXT)"
        conn.exec_driver_sql(f"UPDATE alerts SET alert_number={number} WHERE alert_number IS NULL")
        conn.exec_driver_sql("CREATE UNIQUE INDEX IF NOT EXISTS ux_alert_number ON alerts(alert_number)")
        conn.exec_driver_sql(f"""
            CREATE TRIGGER IF NOT EXISTS assign_alert_number AFTER INSERT ON alerts
            WHEN NEW.alert_number IS NULL BEGIN
                UPDATE alerts SET alert_number={number} WHERE id=NEW.id;
            END
        """)
        if "status" not in alert_columns:
            conn.exec_driver_sql("ALTER TABLE alerts ADD COLUMN status TEXT NOT NULL DEFAULT 'new'")
            conn.exec_driver_sql("""
                UPDATE alerts SET status = CASE WHEN hidden = 1 THEN 'closed'
                    WHEN reviewed = 1 THEN 'in_review' ELSE 'new' END
            """)
        conn.exec_driver_sql("""
            CREATE UNIQUE INDEX IF NOT EXISTS ix_alert_rule_session_flow
            ON alerts(saved_rule_id, session_id, flow_id)
        """)
        conn.exec_driver_sql("DROP INDEX IF EXISTS ix_alert_saved_rule")
        conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_alert_replay_match ON alerts(session_id, rule, flow_id, ts)")
        conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_alert_replay_packet ON alerts(session_id, rule, packet_id)")
        conn.exec_driver_sql("""
            CREATE UNIQUE INDEX IF NOT EXISTS ix_alert_hostlist_query
            ON alerts(session_id, json_extract(hostlist_evidence, '$.client'), description)
            WHERE rule = 'dns_hostlist_match'
        """)
        conn.exec_driver_sql("CREATE INDEX IF NOT EXISTS ix_flow_session_packets ON flows(session_id, packets DESC, id)")
        conn.exec_driver_sql("""
            CREATE VIEW IF NOT EXISTS filtered_packets AS
            SELECT p.* FROM packets p JOIN sessions s ON s.id = p.session_id
            LEFT JOIN protocol_tracking_rules r ON r.session_id = p.session_id AND r.protocol = p.app_protocol
            WHERE s.status = 'ready' AND COALESCE(r.mode, 'full') = 'full'
        """)
        conn.exec_driver_sql("DROP INDEX IF EXISTS ix_one_demo")
        conn.exec_driver_sql("CREATE UNIQUE INDEX IF NOT EXISTS ix_one_demo_per_owner ON sessions(owner_id) WHERE is_demo = 1")
