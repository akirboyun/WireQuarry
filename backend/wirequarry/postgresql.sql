ALTER TABLE accounts ADD COLUMN IF NOT EXISTS first_name TEXT;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS last_name TEXT;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS email TEXT;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS country TEXT;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS position TEXT;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS email_verified BOOLEAN;
ALTER TABLE registration_requests ADD COLUMN IF NOT EXISTS profile JSON;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS organization TEXT;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS locale TEXT NOT NULL DEFAULT 'tr';
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS suspended_at TEXT;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS mfa_required BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS tour_seen BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS tour_version BIGINT NOT NULL DEFAULT 0;
ALTER TABLE account_sessions ADD COLUMN IF NOT EXISTS created_at TEXT;
ALTER TABLE account_sessions ADD COLUMN IF NOT EXISTS user_agent TEXT;
ALTER TABLE capture_regex_rules ADD COLUMN IF NOT EXISTS builtin_definition JSON;

CREATE OR REPLACE FUNCTION wire_fold(value anyelement) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT replace(replace(lower(translate(coalesce(value::text, ''), 'İı', 'ii')), 'i̇', 'i'), 'ß', 'ss')
$$;

CREATE OR REPLACE FUNCTION wire_time(stamp double precision, zone_name text) RETURNS text
LANGUAGE sql STABLE PARALLEL SAFE AS $$
    SELECT coalesce(to_char(to_timestamp(floor(stamp)) AT TIME ZONE zone_name, 'YYYY-MM-DD HH24:MI:SS HH12:MI:SS AM'), '')
$$;

CREATE OR REPLACE FUNCTION wire_bytes(size bigint) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    WITH unit AS (
        SELECT CASE WHEN size >= 1073741824 THEN 1073741824 WHEN size >= 1048576 THEN 1048576
                 WHEN size >= 1024 THEN 1024 ELSE 1 END AS divisor
    ), properties AS (
        SELECT CASE divisor WHEN 1073741824 THEN 'GB' WHEN 1048576 THEN 'MB'
                 WHEN 1024 THEN 'KB' ELSE 'B' END AS suffix,
               regexp_replace(to_char(round(size::numeric / divisor, 1), 'FM999,999,999,999,990.0'), '\.0$', '') AS formatted
        FROM unit
    ) SELECT coalesce(size || ' ' || formatted || ' ' || suffix || ' ' || translate(formatted, '.,', ',.') || ' ' || suffix, '')
         FROM properties
$$;

CREATE OR REPLACE FUNCTION wire_time_bucket(stamp double precision, seconds bigint) RETURNS bigint
LANGUAGE sql IMMUTABLE PARALLEL SAFE STRICT AS $$ SELECT floor(stamp / seconds)::bigint $$;

CREATE OR REPLACE FUNCTION wire_utc_hour(stamp double precision) RETURNS bigint
LANGUAGE sql IMMUTABLE PARALLEL SAFE STRICT AS $$ SELECT mod(mod(floor(stamp / 3600)::bigint, 24) + 24, 24) $$;

CREATE OR REPLACE FUNCTION wire_in_network(address text, subnets text) RETURNS integer
LANGUAGE sql IMMUTABLE PARALLEL SAFE STRICT AS $$
    SELECT (EXISTS (SELECT 1 FROM unnest(string_to_array(subnets, ',')) AS ranges(mask)
                    WHERE address::inet <<= btrim(mask)::inet))::integer
$$;

CREATE OR REPLACE FUNCTION wire_address_class(value text) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE STRICT AS $$
    WITH input AS (SELECT value::inet AS ip), normalized AS (
        SELECT CASE WHEN ip <<= '::ffff:0:0/96'::inet
                    THEN '0.0.0.0'::inet + (ip - '::ffff:0.0.0.0'::inet) ELSE ip END AS ip FROM input
    ) SELECT CASE
        WHEN ip <<= ANY(ARRAY['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','169.254.0.0/16','fc00::/7','fe80::/10']::inet[])
             THEN 'local'
        WHEN ip <<= ANY(ARRAY['0.0.0.0/8','100.64.0.0/10','127.0.0.0/8','192.0.2.0/24','192.0.0.0/24',
             '198.18.0.0/15','198.51.100.0/24','203.0.113.0/24','224.0.0.0/3',
             '::/96','100::/64','2001:db8::/32','3fff::/20','ff00::/8']::inet[])
             AND ip NOT IN ('192.0.0.9'::inet, '192.0.0.10'::inet) THEN 'special'
        WHEN family(ip) = 6 AND NOT ip <<= '2000::/3'::inet THEN 'special'
        ELSE 'public' END FROM normalized
$$;

CREATE OR REPLACE FUNCTION wire_direction(source text, destination text) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE STRICT AS $$
    SELECT CASE wire_address_class(source) || '/' || wire_address_class(destination)
        WHEN 'local/public' THEN 'outbound' WHEN 'public/local' THEN 'inbound'
        WHEN 'local/local' THEN 'internal' WHEN 'public/public' THEN 'external' END
$$;

CREATE OR REPLACE FUNCTION printf(pattern text, value bigint) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT to_char(value, 'FM999,999,999,999,999,999,990')
$$;

CREATE OR REPLACE FUNCTION json_extract(value json, path text) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE STRICT AS $$
    SELECT CASE WHEN path = '$[0]' THEN value ->> 0 ELSE value ->> substr(path, 3) END
$$;

CREATE OR REPLACE FUNCTION json_extract(value text, path text) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE STRICT AS $$ SELECT json_extract(value::json, path) $$;

CREATE INDEX IF NOT EXISTS ix_packets_src_ip_session ON packets(src_ip, session_id);
CREATE INDEX IF NOT EXISTS ix_packets_session_device_pair_ts ON packets(session_id, src_device_id, dst_device_id, ts);
CREATE INDEX IF NOT EXISTS ix_account_audit_target ON account_audit(target_id, action, id);
CREATE INDEX IF NOT EXISTS ix_sessions_owner ON sessions(owner_id, id);
CREATE INDEX IF NOT EXISTS ix_http_session_ts ON http_transactions(session_id, ts DESC, id);
CREATE INDEX IF NOT EXISTS ix_http_session_id ON http_transactions(session_id, id);
-- A separate text reference keeps numeric IDs and foreign keys stable.
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS alert_number TEXT;
ALTER TABLE alerts ALTER COLUMN alert_number SET DEFAULT
    ((1000000000000000 + ('x' || right(replace(gen_random_uuid()::text, '-', ''), 13))::bit(52)::bigint)::text);
UPDATE alerts SET alert_number = DEFAULT WHERE alert_number IS NULL;
ALTER TABLE alerts ALTER COLUMN alert_number SET NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS ux_alert_number ON alerts(alert_number);
CREATE INDEX IF NOT EXISTS ix_alert_replay_match ON alerts(session_id, rule, flow_id, ts);
CREATE INDEX IF NOT EXISTS ix_alert_replay_packet ON alerts(session_id, rule, packet_id);
CREATE INDEX IF NOT EXISTS ix_flow_session_packets ON flows(session_id, packets DESC, id);
CREATE UNIQUE INDEX IF NOT EXISTS ix_alert_rule_session_flow ON alerts(saved_rule_id, session_id, flow_id);
CREATE UNIQUE INDEX IF NOT EXISTS ix_alert_hostlist_query ON alerts(session_id, json_extract(hostlist_evidence, '$.client'), description)
    WHERE rule = 'dns_hostlist_match';
CREATE UNIQUE INDEX IF NOT EXISTS ix_one_demo_per_owner ON sessions(owner_id) WHERE is_demo = 1;

CREATE OR REPLACE VIEW filtered_packets AS
    SELECT p.* FROM packets p JOIN sessions s ON s.id = p.session_id
    LEFT JOIN protocol_tracking_rules r ON r.session_id = p.session_id AND r.protocol = p.app_protocol
    WHERE s.status = 'ready' AND coalesce(r.mode, 'full') = 'full';
