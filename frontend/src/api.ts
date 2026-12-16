export type Mode = 'full' | 'record_only' | 'ignore'
export type Severity = 'critical' | 'high' | 'medium' | 'low'
export type Status = 'importing' | 'ready' | 'cancelled' | 'error'

export interface Session { id: number; filename: string; imported_at: string; status: Status; is_demo: number }
export interface Capture extends Session {owner?: string | null; uploader_ip: string | null; hidden_at: string | null; total_packets: number; file_size: number; hidden_packets: number}
export interface HiddenPacket {id: number; ts: number; src_ip: string | null; dst_ip: string | null; app_protocol: string; hidden_at: string}
export interface DomainDevice {device_id: number; label: string; ip: string | null; mac: string; packets: number; last_seen: number; http: number; https: number; dns: number}
export interface DomainCategory {category: string; name: string; url: string; domain: string}
export interface Progress { session_id: number; status: Status; progress: number; processed_packets: number; skipped: number; error?: string }
export interface Reanalysis {
  session_id: number; run_id: string; status: 'queued' | 'running' | 'merging' | 'completed' | 'failed';
  processed_packets: number; total_packets: number; added_alerts: number; skipped_packets: number; error: string | null;
}
export interface HostlistSource {name: string; version: string; url: string}
export const hostlistKey = ['hostlist-library'] as const
export type LibraryName = 'dns' | 'web' | 'categories' | 'ut1' | 'v2fly' | 'curlie'
export type LibraryUpdate =
  | {state: 'idle' | 'queued' | 'updating' | 'processing' | 'success'}
  | {state: 'error'; error: string}
export interface ClassificationProgress {
  completed_captures: number; total_captures: number; processed_records: number; total_records: number; failed_captures: number;
}
export interface WebClassificationStatus {revision: string; classification: ClassificationProgress | null}
export interface HostlistStatus {
  classification?: ClassificationProgress | null;
  phase: 'idle' | 'updating' | 'scanning' | 'classifying' | 'counting'; queued: boolean; finished: number; added_alerts: number;
  checked_at: string | null; errors: string[]; sources: (HostlistSource & {key: string; rules: number; unsupported: number})[];
  network_enabled: boolean; network_locked: boolean; automatic_enabled: boolean;
  downloads_enabled: Record<LibraryName, boolean>;
  download_sources: Record<LibraryName, {name: string; url: string}[]>;
  library_updates: Record<LibraryName, LibraryUpdate>;
  web_checked_at: string | null; web_revision: number;
  ut1_checked_at?: string | null; curlie_checked_at?: string | null; v2fly_checked_at?: string | null;
  categories_checked_at?: string | null; category_sources?: string[];
  web_sources: (HostlistSource & {category: WebCategory; domain_rules: number; request_rules: number; unsupported: number})[];
}
export function requestLibraryUpdate(sessionId?: number, library?: LibraryName) {
  const query = new URLSearchParams()
  if (sessionId) query.set('session_id', String(sessionId))
  if (library) query.set('library', library)
  return api<HostlistStatus>(`/libraries/hostlists/update${query.size ? `?${query}` : ''}`, {method: 'POST'})
}

export type WebCategory = 'ads' | 'tracking'
export type WebMatchType = 'request' | 'domain'
export interface WebMatch extends HostlistSource {category: WebCategory; rule: string}
export interface DnsAlertEvidence {
  packet_id: number; domain: string; match_count: number;
  sources: (HostlistSource & {matched_domain: string})[];
  device: {src_device_id: number | null; src_device_name: string | null; src_ip: string | null; src_mac: string | null};
}
export interface Rule { protocol: string; mode: Mode; reason: string | null }
export interface Talker { id: number; mac: string; hostnames: string[]; ip_addresses: string[]; byte_count: number; packet_count: number; custom_name?: string | null; device_type?: string }
export interface DeviceProfile { custom_name: string | null; custom_type: string | null }
export interface DeviceTypeLabels { name: string; name_en: string | null }
export interface DeviceTypeOption extends DeviceTypeLabels { key: string; builtin: boolean; archived: boolean }
export interface Device extends Talker {
  vendor: string; device_type: string; detected_type?: string; custom_type?: string | null;
  device_type_name?: string | null; device_type_name_en?: string | null;
  risk_score: number; protocols: string[]; first_seen: number; last_seen: number;
}
export type DeviceRiskEvidence = {severity: Severity; count: number}[]
export interface DeviceOption { id: number; label: string; address: string; device_type: string; risk_score: number }
export interface Protocol { protocol: string; packets: number; bytes: number }
export interface Summary extends Session {
  total_packets: number; total_bytes: number; duration_sec: number; start_ts: number | null; end_ts: number | null;
  device_count: number; device_types: Record<string, number>; flow_count: number; alerts: Record<Severity, number>; alert_states: Record<AlertStatus | 'hidden', number>; protocols: Protocol[];
  device_type_labels?: Record<string, DeviceTypeLabels>;
  web_categories?: Record<string, number> | null;
  visible_packets?: number;
  timeline: {time: number; packets: number; bytes: number}[]; top_talkers: Talker[];
}
interface TrafficEndpoints {
  src_device_id: number | null; dst_device_id: number | null;
  src_device_name?: string | null; dst_device_name?: string | null;
}
export type PacketDevice = Pick<Device, 'id' | 'custom_name' | 'hostnames' | 'ip_addresses' | 'mac' | 'device_type' |
  'device_type_name' | 'device_type_name_en'>
export interface Packet extends TrafficEndpoints {
  has_sensitive_findings?: boolean
  id: number; ts: number; src_ip: string | null; dst_ip: string | null; src_mac: string | null; dst_mac: string | null;
  src_port: number | null; dst_port: number | null; protocol: string; app_protocol: string; length: number; flags: string;
  stream_id: number; hex?: string; captured_length?: number; details: Record<string, unknown>;
  src_device?: PacketDevice | null; dst_device?: PacketDevice | null;
}
export type SensitiveCategory = 'financial' | 'identity' | 'auth' | 'apikey' | 'pii' | 'system'
export interface CaptureRuleDefinition {
  name: string; pattern: string; category: SensitiveCategory; severity: Severity;
  enabled: boolean; ignore_case: boolean; multiline: boolean;
}
export interface CaptureRule extends CaptureRuleDefinition {key: string; type: string; builtin: boolean}
export interface CaptureRuleCatalog {builtin: CaptureRule[]; custom: CaptureRule[]}
export type SensitiveReviewStatus = 'unreviewed' | 'viewed' | 'reviewed' | 'false_positive'
export interface SensitiveRecord extends TrafficEndpoints {
  detection_id: string; packet_id: number; stream_id: number; timestamp: number; packet_type: string; transport: string;
  review_status: SensitiveReviewStatus;
  finding: {
    rule_id: string; type: string; type_label?: string; category: SensitiveCategory; severity: Severity;
    matched_value_masked: string; match_offset: number; match_length: number; duplicate: boolean;
  }
}
export interface SensitiveScan {
  run_id: string; status: 'queued' | 'running' | 'merging' | 'completed' | 'failed';
  total_packets: number; processed_packets: number; skipped_packets: number; finding_count: number; error?: string;
  plan?: {mode: SensitiveScanMode; categories: SensitiveCategory[]; rule_key: string | null; rule_count: number} | null;
}
export type SensitiveScanMode = 'all' | 'manual' | 'single'
export interface SensitiveTypeCount { type: string; type_label?: string; category: SensitiveCategory; count: number }
export interface SensitiveStatistics {
  counts_by_type: SensitiveTypeCount[]; total: number; scan_status: 'stored' | 'not_scanned';
  overview?: {packet_count: number; counts_by_severity: Record<Severity, number>};
}
export interface Flow extends TrafficEndpoints { id: number; src_ip: string | null; dst_ip: string | null; src_port: number | null; dst_port: number | null; app_protocol: string; protocol: string; packets: number; bytes: number; start_ts: number; end_ts: number; risk_level: Severity; has_sensitive_findings?: boolean }
export interface HttpTransaction {
  server?: string;
  server_ip?: string | null;
  id: number; method: string | null; url: string; host: string | null; status_code: number | null; flow_id: number; app_protocol: string;
  req_headers: Record<string, string> | null; res_headers: Record<string, string> | null; flags: string[] | null; ts: number;
  req_preview?: string | null; res_preview?: string | null; req_size?: number | null; res_size?: number | null;
  req_line?: string | null; res_line?: string | null; response_ts?: number | null;
  domain_matches?: WebMatch[] | null; request_matches?: WebMatch[] | null;
  category_tags?: DomainCategory[] | null;
  observed_domain?: string | null; domain_packets?: number | null;
  http_packets?: number | null; https_packets?: number | null; dns_packets?: number | null;
}
export interface Alert {
  alert_number: string;
  id: number; rule: string; rule_name: string; severity: Severity; description: string;
  flow_id: number; packet_id: number; app_protocol: string; ts: number;
  saved_rule_id: number | null; status: AlertStatus; hidden: boolean; match_count: number;
  name_en?: string; description_en?: string;
  explanation?: AlertExplanation;
}
export interface AlertExplanation {
  summary_tr: string; impact_tr: string; solution_tr: string;
  summary_en: string; impact_en: string; solution_en: string;
}
export type AlertStatus = 'new' | 'viewed' | 'in_review' | 'false_positive' | 'closed'
export type AlertView = 'active' | 'open' | AlertStatus | 'hidden' | 'all'
export type AlertAction = 'review' | 'false_positive' | 'close' | 'hide' | 'reveal'
export interface AlertCondition { field: string; operator: string; value: string }
export type MatchMode = 'all' | 'any'
export type RuleKind = 'packet' | 'window' | 'event'
export type WindowMetric = 'packets' | 'bytes' | 'unique_src_ips' | 'unique_dst_ips' | 'unique_src_ports' | 'unique_dst_ports' | 'unique_flows' | 'interval_cv'
export type WindowGroup = 'capture' | 'source_ip' | 'destination_ip' | 'flow'
export interface WindowConfig { seconds: number; metric: WindowMetric; threshold: number; group_by: WindowGroup }
export interface ManualMatch {
  conditions: AlertCondition[]; match_mode?: MatchMode; rule_kind?: RuleKind;
  window_config?: WindowConfig | null; event_key?: string | null;
}
export interface ManualRule extends ManualMatch {
  name: string; severity: Severity; description?: string; impact?: string; solution?: string;
  description_en?: string; impact_en?: string; solution_en?: string;
}
export interface SavedAlertRule extends ManualRule { id: number; enabled: boolean }
export interface RuleNotes {
  key: string; name: string; name_en?: string; explanation: AlertExplanation;
}
export interface BuiltinAlertRule extends RuleNotes {
  severity: Severity; description: string; description_en?: string;
  category?: string; trigger?: string | null; window_sec?: number | null;
  mitre?: string | null; supported?: boolean; enabled?: boolean;
  engine_kind?: RuleKind; evidence?: string; evidence_en?: string;
  limitation?: string; limitation_en?: string;
}
export interface AlertCatalog { builtin: BuiltinAlertRule[]; custom: SavedAlertRule[]; system: RuleNotes[] }
export type ColumnFilters = Record<string, string>
export const captureTimeZone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'

export interface Page<T> { items: T[]; total: number | null; page: number; page_size: number; has_more: boolean; column_filters_applied?: boolean }

export const devicesKey = (session: number, hidden: boolean) => ['session', session, 'devices', hidden] as const
export const deviceTypesKey = ['device-types'] as const
export const listDeviceTypes = ({signal}: {signal: AbortSignal}) => api<DeviceTypeOption[]>('/device-types', {signal})

export function deviceOptions(session: number, hidden: boolean, signal: AbortSignal, options?: {
  filter?: string; device_id?: number; page?: number; include_risk?: boolean;
}) {
  return api<Page<DeviceOption>>(path(session, 'devices/options', {include_hidden: hidden, ...options}), {signal})
}

export const root = import.meta.env.DEV ? '/api' : ''
export function path(id: number, part: string, params?: Record<string, string | number | boolean | readonly (number | string)[] | undefined | null>) {
  const query = new URLSearchParams()
  Object.entries(params ?? {}).forEach(([key, value]) => {
    if (Array.isArray(value)) value.forEach(item => query.append(key, String(item)))
    else if (value !== undefined && value !== null && value !== '') query.set(key, String(value))
  })
  return `/sessions/${id}/${part}${query.size ? '?' + query : ''}`
}

export const csrfHeader = 'X-WireQuarry-Request'
export const sessionExpiredEvent = 'wirequarry-session-expired'

async function request(target: string, config?: RequestInit) {
  const headers = new Headers(config?.headers)
  if (config?.method && !['GET', 'HEAD'].includes(config.method.toUpperCase())) headers.set(csrfHeader, '1')
  const response = await fetch(root + target, {...config, headers})
  if (!response.ok) {
    if (response.status === 401 && !['/auth/login', '/auth/password'].includes(target) && !headers.has('authorization')) {
      window.dispatchEvent(new Event(sessionExpiredEvent))
    }
    const body = await response.json().catch(() => null)
    throw new Error(typeof body?.detail === 'string' ? body.detail : `İstek başarısız (${response.status}).`)
  }
  return response
}

export async function api<T>(target: string, config?: RequestInit): Promise<T> {
  const response = await request(target, config)
  return response.status === 204 ? undefined as T : response.json()
}

export const json = (data: unknown, method = 'POST'): RequestInit => ({
  method, headers: {'Content-Type': 'application/json'}, body: JSON.stringify(data),
})

export async function download(target: string, data: unknown, large = false) {
  const response = await request(target, json(data))
  const disposition = response.headers.get('Content-Disposition')
  const encoded = disposition?.match(/filename\*=UTF-8''([^;]+)/i)?.[1]
  const name = encoded ? decodeURIComponent(encoded) : disposition?.match(/filename="([^"]+)"/)?.[1] ?? 'wirequarry'
  // Stream to disk on browsers with the File System Access API. Other browsers download a Blob.
  const picker = (window as Window & {showSaveFilePicker?: (options: {suggestedName: string}) =>
    Promise<{createWritable: () => Promise<WritableStream<Uint8Array>>}>}).showSaveFilePicker
  if (large && picker && response.body && (navigator.userActivation?.isActive ?? true)) {
    const handle = await picker.call(window, {suggestedName: name})
    await response.body.pipeTo(await handle.createWritable())
    return
  }
  const url = URL.createObjectURL(await response.blob())
  const link = Object.assign(document.createElement('a'), {href: url, download: name})
  link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1500)
}
