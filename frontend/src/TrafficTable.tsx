import {useEffect, useRef, useState, type ReactNode} from 'react'
import {useMutation, useQuery} from '@tanstack/react-query'
import {useVirtualizer} from '@tanstack/react-virtual'
import {trafficDetailScope, useDetailRows} from './DetailRows'
import {ArrowUpRight, ListChecks, ShieldAlert} from 'lucide-react'
import {api, captureTimeZone, json, path, type ColumnFilters, type Alert, type AlertAction, type AlertView, type Device, type Flow, type HttpTransaction, type Packet, type Page, type SensitiveRecord, type Severity, type WebMatchType} from './api'
import {alertActionNames, allowedAlertActions} from './alertActions'
import {alertStatusNames, alertText, alertTitle, colorFor, deviceTypeName, nameOf, severityNames} from './format'
import ColumnFilterBar, {ColumnFilterHeader} from './ColumnFilterBar'
import DeviceBulkTypeDialog from './DeviceBulkTypeDialog'
import {choicesOf, TextFilter, type FilterValue} from './FilterPicker'
import type {WebFilterSelection} from './HttpFacetFilter'
import {useLanguage} from './i18n'
import TablePagination, {PAGE_SIZES} from './TablePagination'
import {Button, DeviceIcon, Loading, Placeholder} from './ui'
import {TrafficFindings} from './EvidenceDetails'
import {PacketFindingsDialog} from './SensitivePacketFindings'
import WebMatches from './WebMatches'

export type DataTab = 'devices' | 'packets' | 'flows' | 'http' | 'alerts' | 'protocol'
export type Selection = {kind: 'device'; item: Pick<Device, 'id'>}
  | {kind: 'packet'; item: Packet; maskedHex?: {visit: number; record: SensitiveRecord; autoOpen: boolean}}
  | {kind: 'flow'; item: Flow} | {kind: 'http'; item: HttpTransaction} | {kind: 'alert'; item: Alert}
type Row = Device | Packet | Flow | HttpTransaction | Alert
type TrafficPage = Page<Row> & {index_status?: 'indexing' | 'failed' | 'ready'}
type Col = {key: string; title: string; value: (row: Row) => ReactNode; width: string; minWidth?: string}
const PAGE_SIZE_KEY = 'wirequarry.rowsPerPage'
const HEADER_HEIGHT = 72
const recordIdWidth = '5.5rem'
const clockWidth = '6.25rem'
type BulkSnapshot = {count: number; token: string; actions?: AlertAction[]; action_counts?: Record<AlertAction, number>}
type BulkSelection =
  | {kind: 'page'; key: string; ids: Set<number>}
  | {kind: 'filter'; key: string; snapshot?: BulkSnapshot; excluded: Map<number, AlertAction[]>; error?: string}

export function ProtocolBadge({name}: {name: string}) {
  return <span className="protocol-badge" style={{color: colorFor(name), background: `color-mix(in srgb, ${colorFor(name)} 14%, transparent)`}}>{name}</span>
}
const mono = (value: ReactNode) => <span className="mono">{value || '—'}</span>
function listText(items: string[], className?: string) {
  const value = items.join(', ')
  return <span title={value || undefined} className={className}>{value || '—'}</span>
}
const packetAddress = (row: Packet, type: 'src' | 'dst') => <div className="address">
  {mono(row[`${type}_ip`] || row[`${type}_mac`])}{row[`${type}_port`] !== null && <small>:{row[`${type}_port`]}</small>}
</div>
const flowAddress = (row: Flow, type: 'src' | 'dst') => <div className="address">
  {mono(row[`${type}_ip`])}{row[`${type}_port`] !== null && <small>:{row[`${type}_port`]}</small>}
</div>

export function Risk({level}: {level: Severity}) {
  const {t} = useLanguage()
  return <span className={`risk-badge ${level}`}><i className={`risk-dot ${level}`}/>{t(severityNames[level])}</span>
}

function tableColumns({t, language, number, bytes, time}: ReturnType<typeof useLanguage>,
  select: (selection: Selection) => void, openFlowFindings: (id: number) => void, domain?: string, openPacketFindings?: (packet: Packet) => void): Record<DataTab, Col[]> {
  function deviceCell(row: Packet | Flow, side: 'src' | 'dst') {
    const name = row[`${side}_device_name`]
    const id = row[`${side}_device_id`]
    if (id == null || !name) return listText([name ?? ''])
    return <button type="button" className="device-cell-button" title={name} onClick={event => {
      event.stopPropagation()
      select({kind: 'device', item: {id}})
    }}>{name}</button>
  }

  const deviceColumns: Col[] = [
    {key: 'src_device_name', title: 'Kaynak cihaz', width: '1.3fr', minWidth: '8rem',
      value: r => deviceCell(r as Packet | Flow, 'src')},
    {key: 'dst_device_name', title: 'Hedef cihaz', width: '1.3fr', minWidth: '8rem',
      value: r => deviceCell(r as Packet | Flow, 'dst')},
  ]
  const packetColumns: Col[] = [
    {key: 'id', title: 'Paket', width: '.7fr', minWidth: recordIdWidth, value: r => mono('#' + r.id)},
    {key: 'ts', title: 'Zaman', width: '1fr', minWidth: clockWidth, value: r => mono(time((r as Packet).ts))},
    {key: 'source', title: 'Kaynak', width: '1.5fr', value: r => packetAddress(r as Packet, 'src')},
    {key: 'destination', title: 'Hedef', width: '1.5fr', value: r => packetAddress(r as Packet, 'dst')},
    ...deviceColumns,
    {key: 'src_mac', title: 'Kaynak MAC', width: '1.2fr', minWidth: '8.25rem', value: r => mono((r as Packet).src_mac)},
    {key: 'dst_mac', title: 'Hedef MAC', width: '1.2fr', minWidth: '8.25rem', value: r => mono((r as Packet).dst_mac)},
    {key: 'app_protocol', title: 'Protokol', width: '1fr', value: r => <ProtocolBadge name={(r as Packet).app_protocol}/>},
    {key: 'length', title: 'Boyut', width: '.7fr', value: r => mono(bytes((r as Packet).length))},
    {key: 'info', title: 'Bilgi', width: '1.3fr', value: r => String((r as Packet).details.message_type ?? (r as Packet).details.header ?? (r as Packet).flags ?? '') || '—'},
  ]
  function sensitiveColumn(open?: (packet: Packet) => void): Col {
    return {key: 'has_sensitive_findings', title: 'Hassas veri', width: '.9fr', minWidth: '6.5rem', value: row => {
      if (!(row as Packet | Flow).has_sensitive_findings) return <span className="muted">—</span>
      const label = <><ShieldAlert size={13} aria-hidden="true"/>{t('Bulgu var')}</>
      return open ? <button type="button" className="traffic-finding-badge" aria-haspopup="dialog"
        aria-label={t('Paket #{id} hassas veri bulgularını aç', {id: row.id})}
        onClick={event => {event.stopPropagation(); open(row as Packet)}}>{label}</button> :
        <button type="button" className="traffic-finding-badge" aria-haspopup="dialog"
          aria-label={t('Akış #{id} hassas veri bulgularını aç', {id: row.id})}
          onClick={event => {event.stopPropagation(); openFlowFindings(row.id)}}>{label}</button>
    }}
  }
  return {
    packets: openPacketFindings ? [packetColumns[0], sensitiveColumn(openPacketFindings), ...packetColumns.slice(1)] : packetColumns,
    protocol: openPacketFindings ? [packetColumns[0], sensitiveColumn(openPacketFindings), ...packetColumns.slice(1)] : packetColumns,
    devices: [
      {key: 'name', title: 'Cihaz adı', width: '1.35fr', value: r => listText([nameOf(r as Device)])},
      {key: 'mac', title: 'MAC', width: '1.25fr', minWidth: '8.25rem', value: r => mono((r as Device).mac)},
      {key: 'device_type', title: 'Cihaz türü', width: '1.15fr', value: r => {
        const device = r as Device
        return <span className="device-table-type"><DeviceIcon type={device.device_type} size={14}/>{deviceTypeName(device, t, language)}</span>
      }},
      {key: 'ip_addresses', title: 'IP adresleri', width: '1.25fr', value: r => listText((r as Device).ip_addresses, 'mono')},
      {key: 'hostnames', title: 'Host adları', width: '1.25fr', value: r => listText((r as Device).hostnames)},
      {key: 'vendor', title: 'Üretici', width: '1.1fr', value: r => {
        const vendor = (r as Device).vendor
        return listText([vendor === 'Yerel MAC' || vendor === 'Bilinmiyor' ? t(vendor) : vendor])
      }},
      {key: 'app_protocol', title: 'Protokoller', width: '1.1fr', value: r => listText((r as Device).protocols)},
      {key: 'first_seen', title: 'İlk görüldü', width: '.9fr', minWidth: clockWidth, value: r => mono(time((r as Device).first_seen))},
      {key: 'last_seen', title: 'Son görüldü', width: '.9fr', minWidth: clockWidth, value: r => mono(time((r as Device).last_seen))},
      {key: 'packet_count', title: 'Paket', width: '.65fr', value: r => mono(number((r as Device).packet_count))},
      {key: 'byte_count', title: 'Trafik', width: '.75fr', value: r => mono(bytes((r as Device).byte_count))},
      {key: 'risk_score', title: 'Risk puanı', width: '.85fr', value: r => mono(`${number((r as Device).risk_score)}/100`)},
    ],
    flows: [
      {key: 'id', title: 'Akış', width: '.65fr', minWidth: recordIdWidth, value: r => mono('#' + r.id)},
      {key: 'source', title: 'Kaynak', width: '1.4fr', value: r => flowAddress(r as Flow, 'src')},
      {key: 'destination', title: 'Hedef', width: '1.4fr', value: r => flowAddress(r as Flow, 'dst')},
      ...deviceColumns,
      {key: 'app_protocol', title: 'Protokol', width: '1fr', value: r => <ProtocolBadge name={(r as Flow).app_protocol}/>},
      {key: 'packets', title: 'Paket', width: '.7fr', value: r => mono(number((r as Flow).packets))},
      {key: 'bytes', title: 'Trafik', width: '.8fr', value: r => mono(bytes((r as Flow).bytes))},
      {key: 'risk_level', title: 'Risk', width: '.9fr', value: r => <Risk level={(r as Flow).risk_level}/>},
      sensitiveColumn(),
    ],
    http: [
      {key: 'ts', title: 'Zaman', width: '.85fr', minWidth: clockWidth, value: r => mono(time((r as HttpTransaction).ts))},
      {key: 'method', title: 'Yöntem', width: '.65fr', value: r => mono((r as HttpTransaction).method)},
      {key: 'host', title: 'Sunucu', width: '1.45fr', value: r => {
        const {host, server} = r as HttpTransaction
        return mono(server && server !== '~' ? server : host)
      }},
      ...(domain ? [{key: 'server_ip', title: 'Sunucu IP adresi', width: '1.2fr',
        value: (r: Row) => mono((r as HttpTransaction).server_ip)}] : []),
      {key: 'domain_packets', title: 'Paketlerde görülme', width: '.85fr', minWidth: '7rem', value: r => {
        const tx = r as HttpTransaction
        return tx.domain_packets == null ? '—' : <span className="mono" title={`HTTP ${number(tx.http_packets ?? 0)} · HTTPS ${number(tx.https_packets ?? 0)} · DNS ${number(tx.dns_packets ?? 0)}`}>{number(tx.domain_packets)}</span>
      }},
      {key: 'url', title: 'URL', width: '2.1fr', value: r => mono((r as HttpTransaction).url)},
      {key: 'status_code', title: 'Durum', width: '.65fr', value: r => mono((r as HttpTransaction).status_code)},
      {key: 'flags', title: 'İşaret', width: '.9fr', value: r => (r as HttpTransaction).flags?.length ? t('Şüpheli URL') : '—'},
      {key: 'web_matches', title: 'Reklam ve takip eşleşmeleri', width: '1.4fr', minWidth: '13rem', value: r => <WebMatches transaction={r as HttpTransaction}/>},
    ],
    alerts: [
      {key: 'alert_number', title: 'Alarm numarası', width: '1.25fr', minWidth: '10.5rem', value: r => mono((r as Alert).alert_number)},
      {key: 'severity', title: 'Önem', width: '.9fr', value: r => <Risk level={(r as Alert).severity}/>},
      {key: 'ts', title: 'Zaman', width: '.8fr', minWidth: clockWidth, value: r => mono(time((r as Alert).ts))},
      {key: 'rule', title: 'Kural', width: '1.6fr', value: r => alertTitle(r as Alert, t, language)},
      {key: 'description', title: 'Açıklama', width: '2.7fr', value: r => alertText(r as Alert, t, language)},
      {key: 'review_state', title: 'Durum', width: '1.05fr', value: r => <span className="alert-state">
        {t(alertStatusNames[(r as Alert).hidden ? 'hidden' : (r as Alert).status] ?? alertStatusNames.new)}
      </span>},
      {key: 'app_protocol', title: 'Protokol', width: '.8fr', value: r => <ProtocolBadge name={(r as Alert).app_protocol}/>},
      {key: 'flow_id', title: 'Akış', width: '.65fr', minWidth: recordIdWidth, value: r => mono('#' + (r as Alert).flow_id)},
    ],
  }
}

export type EdgePacketScope = {edge_a: number; edge_b: number; start?: number; end?: number}

export default function TrafficTable({tab, session, filter, hidden, protocol, severity, alertView, flagged, webMatch, webCategory, flowId, flowRisk, hasSensitiveFindings, deviceIds, allDevices, excludedDeviceIds, httpServers, httpMethods, columnFilters, changeColumnFilters, scopeControls, select, activeId, alertsChanged, devicesChanged, initialPage = 1, reportPage, domain, openDomain, edge, direction}: {
  tab: DataTab; session: number; filter: string; hidden: boolean; protocol?: FilterValue; severity?: FilterValue<Severity>; alertView: FilterValue<AlertView>;
  flagged?: boolean; webMatch?: FilterValue<WebMatchType>; webCategory?: FilterValue; flowId?: number; deviceIds?: number[]; allDevices?: boolean;
  flowRisk?: FilterValue<Severity>; hasSensitiveFindings?: boolean;
  excludedDeviceIds?: number[];
  httpServers?: WebFilterSelection; httpMethods?: WebFilterSelection;
  columnFilters: ColumnFilters;
  changeColumnFilters: (filters: ColumnFilters) => void; scopeControls: ReactNode; select: (s?: Selection) => void; activeId?: number;
  alertsChanged?: () => Promise<void>; devicesChanged?: () => Promise<void>;
  initialPage?: number; reportPage?: (page: number) => void;
  domain?: string; openDomain?: (domain: string) => void; edge?: EdgePacketScope; direction?: {device_id: number; endpoint_direction: 'source' | 'destination'};
}) {
  const locale = useLanguage()
  const {t} = locale
  const [pageSize, setPageSize] = useState(() => {
    const stored = Number(localStorage.getItem(PAGE_SIZE_KEY) ?? localStorage.getItem('packetlens.rowsPerPage'))
    return PAGE_SIZES.includes(stored) ? stored : 200
  })
  const scope = JSON.stringify([domain, filter, hidden, protocol, severity, alertView, flagged, webMatch, webCategory, flowId,
    deviceIds, allDevices, excludedDeviceIds, httpServers, httpMethods, columnFilters, pageSize, edge, direction, flowRisk, hasSensitiveFindings])
  const [pagination, setPagination] = useState({scope, page: initialPage})
  const firstPage = pagination.scope === scope ? pagination.page : 1
  useEffect(() => {reportPage?.(firstPage)}, [firstPage, reportPage])
  const pageKey = JSON.stringify([scope, firstPage])
  const lastPage = useRef(pageKey)
  useEffect(() => {
    if (lastPage.current === pageKey) return
    lastPage.current = pageKey
    select()
    setPacketFindings(undefined)
    setFindingFlow(undefined)
    setClicked(undefined)
    if (pagination.scope !== scope) setPagination({scope, page: 1})
  }, [pageKey, scope, pagination.scope, select])
  const [storedSelection, setBulkSelection] = useState<BulkSelection>()
  const [clicked, setClicked] = useState<{id: number; scope: string}>()
  const [deviceEdit, setDeviceEdit] = useState<BulkSelection>()
  const [bulkNotice, setBulkNotice] = useState<{key: string; count?: number; error?: string}>()
  const container = useRef<HTMLDivElement>(null)
  const firstFilter = useRef<HTMLButtonElement>(null)
  useEffect(() => {container.current?.scrollTo({top: 0})}, [scope, firstPage])
  const packetTab = tab === 'packets' || tab === 'protocol'
  const [findingFlow, setFindingFlow] = useState<number>()
  const [packetFindings, setPacketFindings] = useState<Packet>()
  const openPacketFindings = packetTab ? setPacketFindings : undefined
  const domainPackets = packetTab && !!domain
  const domainAction = tab === 'http' && openDomain
  const {viewed, markDetail} = useDetailRows(trafficDetailScope(session, packetTab ? 'packets' : tab))
  const columns = tableColumns(locale, select, id => {markDetail(id); setFindingFlow(id)}, domain, openPacketFindings && (packet => {
    markDetail(packet.id)
    openPacketFindings(packet)
  }))[tab]
  const inlineDetail = !domainAction && tab !== 'alerts'
  useEffect(() => {
    if (inlineDetail && activeId !== undefined) markDetail(activeId)
  }, [inlineDetail, activeId, markDetail])
  const deviceTab = tab === 'devices'
  const selectable = deviceTab || tab === 'alerts'
  const tableParams = {filter, protocol, include_hidden: hidden,
    column_filters: Object.keys(columnFilters).length ? JSON.stringify(columnFilters) : undefined,
    time_zone: captureTimeZone}
  const deviceParams = {device_ids: deviceIds, all_devices: allDevices, excluded_device_ids: excludedDeviceIds}
  const packetParams = {...tableParams, ...deviceParams, ...edge, ...direction, flow_id: flowId,
    ...(openPacketFindings ? {has_sensitive_findings: hasSensitiveFindings} : {})}
  const alertStates = choicesOf(alertView)
  const alertParams = {...tableParams, ...deviceParams, severity, state: alertView}
  const bulkParams = deviceTab ? tableParams : alertParams
  const serverParams = Array.isArray(httpServers) ? {servers: httpServers} : {excluded_servers: httpServers?.excluded}
  const methodParams = Array.isArray(httpMethods) ? {methods: httpMethods} : {excluded_methods: httpMethods?.excluded}
  const listParams = {
    ...(selectable ? bulkParams : {...packetParams, flagged, match: webMatch, category: webCategory, domain, ...serverParams, ...methodParams}),
    ...(tab === 'http' ? {has_sensitive_findings: hasSensitiveFindings} : {}),
    ...(tab === 'flows' ? {risk_level: flowRisk, has_sensitive_findings: hasSensitiveFindings} : {}),
    include_sensitive_findings: openPacketFindings ? true : undefined,
    page_size: pageSize, page: firstPage, count: packetTab && !domainPackets ? false : undefined,
  }
  const filterKey = JSON.stringify(bulkParams)
  const selection = storedSelection && storedSelection.key === (storedSelection.kind === 'filter' ? filterKey : pageKey)
    ? storedSelection : undefined
  useEffect(() => {
    setBulkSelection(current => current && current.key === (current.kind === 'filter' ? filterKey : pageKey) ? current : undefined)
  }, [filterKey, pageKey])
  const query = useQuery({
    queryKey: ['session', session, 'grid', tab, domain, filter, hidden, protocol, severity, alertView, flagged, webMatch, webCategory, flowId,
      deviceParams, httpServers, httpMethods, columnFilters, pageSize, firstPage, edge, direction, flowRisk, hasSensitiveFindings],
    meta: tab === 'alerts' ? {viewChangesScope: !alertStates.some(value => value === 'active' || value === 'all' || value === 'open') &&
      alertStates.includes('new') !== alertStates.includes('viewed')} : undefined,
    queryFn: async ({signal}) => {
      const endpoint = domainPackets ? 'domain-packets' : packetTab ? 'packets' : deviceTab ? 'devices/table' : tab
      const response = await api<TrafficPage>(path(session, endpoint, listParams), {signal})
      if (packetParams.column_filters && !response.column_filters_applied
          && (!response.index_status || response.index_status === 'ready')) {
        throw new Error('Sütun filtreleri için WireQuarry sunucusunu yeniden başlatın.')
      }
      return response
    },
    refetchInterval: state => state.state.data?.index_status === 'indexing' ? 1000 : false,
  })
  const retryIndex = useMutation({
    mutationFn: () => api<TrafficPage>(path(session, tab === 'http' ? 'http' : 'domain-packets', {...listParams, retry_index: true})),
    onSettled: () => query.refetch(),
  })
  // The API reads one extra row, so a nonempty final page determines the
  // exact total. An empty later page still needs a count to recover its page.
  const packetPage = packetTab && !domainPackets ? query.data : undefined
  const knownTotal = packetPage && packetPage.has_more === false && (firstPage === 1 || packetPage.items.length > 0)
    ? (firstPage - 1) * pageSize + packetPage.items.length : undefined
  const packetCount = useQuery({
    queryKey: ['session', session, 'packet-count', packetParams],
    enabled: packetTab && !domainPackets && query.isSuccess && knownTotal === undefined,
    queryFn: ({signal}) => api<{total: number}>(path(session, 'packets', {...packetParams, count_only: true}), {signal}),
    staleTime: 60_000,
  })
  const data = query.data?.items ?? []
  const total = packetTab && !domainPackets ? knownTotal ?? packetCount.data?.total : query.data?.total
  useEffect(() => {
    if (typeof total !== 'number') return
    const last = Math.max(1, Math.ceil(total / pageSize))
    if (firstPage > last) setPagination({scope, page: last})
  }, [total, firstPage, pageSize, scope])
  const preview = useMutation({
    mutationFn: ({params}: {request: BulkSelection; params: typeof bulkParams}) =>
      api<BulkSnapshot>(path(session, `${tab}/bulk-selection`, params)),
    onSuccess: (snapshot, {request}) => {
      setBulkSelection(current => current?.kind === 'filter' && current === request ? {...current, snapshot} : current)
    },
    onError: (error, {request}) => {
      setBulkSelection(current => current?.kind === 'filter' && current === request ? {...current, error: error.message} : current)
    },
  })
  const bulk = useMutation({
    mutationFn: ({action, selected, params}: {action: AlertAction; selected: BulkSelection; params: typeof alertParams}) => {
      if (selected.kind === 'filter') return api<{updated_count: number}>(
        path(session, 'alerts/bulk-selection', params), json({action, token: selected.snapshot?.token, excluded_ids: [...selected.excluded.keys()]}, 'PATCH'))
      return api<{updated_count: number}>(path(session, 'alerts/bulk', {include_hidden: params.include_hidden}),
        json({action, alert_ids: [...selected.ids]}, 'PATCH'))
    },
    onMutate: () => {setBulkNotice(undefined)},
    onSuccess: async (response, {selected, params}) => {
      setBulkSelection(current => current === selected ? undefined : current)
      setBulkNotice({key: JSON.stringify(params), count: response.updated_count})
      await alertsChanged?.()
    },
    onError: (error, {selected}) => {
      setBulkSelection(current => selected.kind === 'filter' && current === selected ? undefined : current)
      setBulkNotice({key: selected.key, error: error.message})
      void alertsChanged?.()
    },
  })
  const deviceBulk = useMutation({
    mutationFn: ({customType, selected, params}: {customType: string | null; selected: BulkSelection; params: typeof tableParams}) => {
      const payload = selected.kind === 'filter' ? {token: selected.snapshot?.token, excluded_ids: [...selected.excluded.keys()]} : {device_ids: [...selected.ids]}
      return api<{updated_count: number}>(path(session, selected.kind === 'filter' ? 'devices/bulk-selection' : 'devices/bulk', params),
        json({...payload, custom_type: customType}, 'PATCH'))
    },
    onMutate: () => setBulkNotice(undefined),
    onSuccess: async (response, {selected, params}) => {
      setDeviceEdit(undefined)
      setBulkSelection(current => current === selected ? undefined : current)
      setBulkNotice({key: JSON.stringify(params), count: response.updated_count})
      await devicesChanged?.()
    },
    onError: (error, {selected}) => {
      setDeviceEdit(undefined)
      setBulkSelection(current => current === selected ? undefined : current)
      setBulkNotice({key: selected.key, error: error.message})
      void devicesChanged?.()
    },
  })
  const selectedIds = selection?.kind === 'page' ? selection.ids : undefined
  const snapshot = selection?.kind === 'filter' ? selection.snapshot : undefined
  const allFiltered = !!snapshot?.count
  const excluded = selection?.kind === 'filter' ? selection.excluded : undefined
  const selectedCount = snapshot && excluded ? snapshot.count - excluded.size : selectedIds?.size ?? 0
  const isSelected = (id: number) => allFiltered ? !excluded?.has(id) : !!selectedIds?.has(id)
  const selectedAlerts = tab === 'alerts' && selectedIds ? (data as Alert[]).filter(row => selectedIds.has(row.id)) : []
  const actions = selectedAlerts.map(allowedAlertActions)
  let sharedActions = snapshot?.actions ?? actions[0]?.filter(action => actions.every(item => item.includes(action))) ?? []
  if (snapshot?.action_counts && excluded?.size) {
    const remaining = {...snapshot.action_counts}
    for (const removed of excluded.values()) {
      for (const action of removed) remaining[action]--
    }
    sharedActions = (Object.keys(remaining) as AlertAction[]).filter(action => remaining[action] === selectedCount)
  }
  const onPage = selectable ? data : []
  const checkedOnPage = onPage.filter(row => isSelected(row.id)).length
  const allOnPage = onPage.length > 0 && onPage.length === checkedOnPage
  const notice = bulkNotice?.key === pageKey || bulkNotice?.key === filterKey ? bulkNotice : undefined
  const changing = bulk.isPending || deviceBulk.isPending
  const selectionDisabled = changing || preview.isPending
  const virtual = useVirtualizer({count: data.length, getScrollElement: () => container.current, estimateSize: () => tab === 'http' ? 63 : 45,
    overscan: 9, scrollMargin: HEADER_HEIGHT})
  const visible = virtual.getVirtualItems()

  function pick(row: Row) {
    if (!selectable || deviceTab) setClicked({id: row.id, scope})
    if (packetTab) select({kind: 'packet', item: row as Packet})
    else if (tab === 'devices') select({kind: 'device', item: row as Device})
    else if (tab === 'flows') select({kind: 'flow', item: row as Flow})
    else if (tab === 'http') {
      const transaction = row as HttpTransaction
      if (domainAction && !transaction.observed_domain) markDetail(row.id)
      select({kind: 'http', item: transaction})
    }
    else selectRows([row], !isSelected(row.id))
  }

  function selectRows(rows: Row[], checked: boolean) {
    if (selectionDisabled) return
    setBulkNotice(undefined)
    setBulkSelection(current => {
      if (current?.kind === 'filter' && current.key === filterKey && current.snapshot?.count) {
        const excluded = new Map(current.excluded)
        for (const row of rows) {
          if (checked) excluded.delete(row.id)
          else excluded.set(row.id, deviceTab ? [] : allowedAlertActions(row as Alert))
        }
        return {...current, excluded}
      }
      const next = new Set(current?.kind === 'page' && current.key === pageKey ? current.ids : undefined)
      for (const row of rows) {
        if (!checked) next.delete(row.id)
        else next.add(row.id)
      }
      return {kind: 'page', key: pageKey, ids: next}
    })
  }

  function selectFilteredRows() {
    const request: BulkSelection = {kind: 'filter', key: filterKey, excluded: new Map()}
    setBulkNotice(undefined)
    setBulkSelection(request)
    preview.mutate({request, params: bulkParams})
  }

  function focusFilters() {
    firstFilter.current?.scrollIntoView({block: 'nearest', inline: 'nearest'})
    firstFilter.current?.click()
  }

  function hasInlineFilter(key: string) {
    return key !== 'app_protocol' && key !== 'has_sensitive_findings' && !(tab === 'alerts' && (key === 'severity' || key === 'review_state'))
      && !(tab === 'http' && (key === 'flags' || key === 'web_matches' || key === 'server_ip'))
      && !(tab === 'flows' && key === 'risk_level' && !columnFilters.risk_level)
  }

  const firstFilterKey = columns.find(col => hasInlineFilter(col.key))?.key
  const filterCount = Object.values(columnFilters).filter(value => value.trim()).length
  const widths = columns.map(col => `minmax(${col.minWidth ?? 0},${col.width})`).join(' ')
  const columnStyle = {gridTemplateColumns: `${selectable ? '24px ' : ''}${widths}${tab === 'alerts' || domainAction ? ' 6rem' : ''}`}
  const selectedLabel = deviceTab
    ? (allFiltered ? 'Filtreye uyan {count} cihaz seçildi' : '{count} cihaz seçildi')
    : (allFiltered ? 'Filtreye uyan {count} alarm seçildi' : '{count} alarm seçildi')
  return <>
    {findingFlow !== undefined && <TrafficFindings session={session} flow={findingFlow} hidden={hidden} dismiss={() => setFindingFlow(undefined)}/>}
    {packetFindings && <PacketFindingsDialog key={packetFindings.id} session={session} packet={packetFindings}
      hidden={hidden} close={() => setPacketFindings(undefined)}/>}
    <ColumnFilterBar count={filterCount} scopeControls={<>{scopeControls}
      {(tab === 'packets' || tab === 'protocol') && <div className="chips protocol-field-filters" data-tour="protocol-fields">
        {([
          ['tcp_flags', 'TCP bayrakları', 'SYN + ACK'],
          ['http_method', 'HTTP yöntemi', 'GET'],
          ['http_status', 'HTTP durum kodu', '200'],
          ['dns_question_type', 'DNS sorgu türü', 'AAAA'],
        ] as const).map(([key, label, placeholder]) => <TextFilter key={key} label={t(label)} placeholder={placeholder}
          value={columnFilters[key] ?? ''} change={value => {
            const next = {...columnFilters}
            if (value.trim()) next[key] = value
            else delete next[key]
            changeColumnFilters(next)
          }}/>)}
      </div>}
    </>} focusFilters={focusFilters}
      clearFilters={() => changeColumnFilters({})}/>
    {selectable && <div className="bulk-table-toolbar" role="group" aria-label={t(deviceTab ? 'Toplu cihaz işlemleri' : 'Toplu alarm işlemleri')}>
      <Button data-filter-active={allFiltered} disabled={selectionDisabled || !total || (allFiltered && !excluded?.size)}
        onClick={selectFilteredRows}><ListChecks size={15}/>{t(deviceTab ? 'Filtreye uyan tüm cihazları seç' : 'Filtreye uyan tüm alarmları seç')}</Button>
      {selection?.kind === 'filter' && !selection.snapshot && !selection.error && <small role="status">{t(deviceTab ? 'Cihazlar seçiliyor…' : 'Alarmlar seçiliyor…')}</small>}
      {selection?.kind === 'filter' && selection.error && <p className="form-error" role="alert">{t(selection.error)}</p>}
      {snapshot?.count === 0 && <small role="status">{t(deviceTab ? 'Filtreye uyan cihaz yok.' : 'Filtreye uyan alarm yok.')}</small>}
      {!!selectedCount && selection && <>
        <strong>{t(selectedLabel, {count: locale.number(selectedCount)})}</strong>
        {!!excluded?.size && <small>{t('{count} kayıt hariç', {count: locale.number(excluded.size)})}</small>}
        {deviceTab ? <Button disabled={changing} onClick={() => setDeviceEdit(selection)}>{t('Cihaz türünü toplu değiştir')}</Button> : <>
          {Object.entries(alertActionNames).map(([action, name]) => <Button key={action}
          disabled={bulk.isPending || !sharedActions.includes(action as AlertAction)}
          onClick={() => bulk.mutate({action: action as AlertAction, selected: selection, params: alertParams})}>{t(name)}</Button>)}
          {!sharedActions.length && <small>{t('Seçilen alarmların tümüne uygulanabilen ortak bir işlem yok.')}</small>}
        </>}
      </>}
      {selection && (selectedCount > 0 || selection.kind === 'filter') &&
        <Button variant="ghost" disabled={changing} onClick={() => setBulkSelection(undefined)}>{t('Seçimi temizle')}</Button>}
    </div>}
    {notice?.error && <p className="form-error" role="alert">{t(notice.error)}</p>}
    {notice?.count != null && <p className="bulk-table-notice" role="status">{t(deviceTab ? '{count} cihaza tür uygulandı.' : '{count} alarm güncellendi.', {count: locale.number(notice.count)})}</p>}
    {deviceEdit && deviceEdit === selection && <DeviceBulkTypeDialog count={selectedCount} pending={deviceBulk.isPending}
      close={() => setDeviceEdit(undefined)} apply={customType => deviceBulk.mutate({customType, selected: deviceEdit, params: tableParams})}/>}
    <section className={`panel table-panel${packetTab ? ' packet-table' : ` ${tab}-table`}${openPacketFindings ? ' packet-findings-table' : ''}`}>
      <div className="table-scroll" ref={container} role="table"
        aria-label={t(domainPackets ? 'Alan adı paketleri' : domain ? 'Alan adı web kayıtları' : tab === 'devices' ? 'Cihazlar' : 'Yakalama kayıtları')}
        aria-rowcount={total ?? -1}>
        <div className="table-head data-row" role="row" style={{...columnStyle, height: HEADER_HEIGHT}}>
          {selectable && <div role="columnheader" aria-label={t('Seçim')}><input type="checkbox"
            aria-label={t(deviceTab ? 'Bu sayfadaki cihazları seç' : 'Bu sayfadaki alarmları seç')} checked={allOnPage}
            ref={input => {if (input) input.indeterminate = !allOnPage && checkedOnPage > 0}}
            disabled={selectionDisabled || !onPage.length}
            onChange={e => selectRows(onPage, e.target.checked)}/></div>}
          {columns.map(col => <ColumnFilterHeader key={col.key} title={t(col.title)} value={columnFilters[col.key]}
            fieldRef={col.key === firstFilterKey ? firstFilter : undefined} placeholder={col.key === 'ts' ? '15:30:00' : undefined}
            change={hasInlineFilter(col.key) ? value => {
              const next = {...columnFilters}
              if (value) next[col.key] = value
              else delete next[col.key]
              changeColumnFilters(next)
            } : undefined}/>)}
          {(tab === 'alerts' || domainAction) && <div role="columnheader">{t('Ayrıntı')}</div>}
        </div>
        {query.isPending && <div className="table-state"><Loading/></div>}
        {query.isError && !data.length && <div className="table-state">
          <Placeholder error title={t('Veri alınamadı')} message={t(query.error.message)}>
            <Button onClick={() => query.refetch()}>{t('Tekrar dene')}</Button>
          </Placeholder>
        </div>}
        {query.data?.index_status === 'indexing' && <div className="table-state">
          <Placeholder title={t('Alan adı paketleri hazırlanıyor')} message={t('Mevcut yakalamadaki paketler eşleştiriliyor.')}/></div>}
        {query.data?.index_status === 'failed' && <div className="table-state">
          <Placeholder error title={t('Alan adı paketleri hazırlanamadı')} message={retryIndex.error ? t(retryIndex.error.message) : undefined}>
            <Button disabled={retryIndex.isPending} onClick={() => retryIndex.mutate()}>{t('Tekrar dene')}</Button>
          </Placeholder></div>}
        {query.isSuccess && !data.length && (!query.data.index_status || query.data.index_status === 'ready') && <div className="table-state">
          <Placeholder title={t('Eşleşen kayıt bulunamadı')} message={t('Arama terimini veya etkin filtreleri değiştirin.')}/>
        </div>}
        <div style={{height: virtual.getTotalSize(), position: 'relative'}}>
          {visible.map(entry => {
            const row = data[entry.index]
            const observedDomain = domainAction ? (row as HttpTransaction).observed_domain : undefined
            const selected = selectable && isSelected(row.id)
            const detailViewed = (inlineDetail && activeId === row.id) || viewed?.has(row.id)
            const previewOpen = Boolean(domainAction) && activeId === row.id
            return <div className="data-row data-record stateful-row" data-detail={detailViewed || undefined}
              data-sensitive-findings={(tab === 'flows' || openPacketFindings) && (row as Packet | Flow).has_sensitive_findings ? true : undefined}
              data-selected={selected || previewOpen || (clicked?.scope === scope && clicked.id === row.id) || undefined}
              aria-description={detailViewed ? t('Ayrıntısı açıldı') : undefined}
              aria-selected={selectable ? selected : undefined}
              tabIndex={0} key={row.id} role="row" onClick={() => pick(row)}
              onKeyDown={event => {
                if (event.target === event.currentTarget && (event.key === 'Enter' || event.key === ' ')) {
                  event.preventDefault(); pick(row)
                }
              }}
              style={{...columnStyle, transform: `translateY(${entry.start - HEADER_HEIGHT}px)`, height: entry.size}}>
              {selectable && <span role="cell"><input type="checkbox" checked={selected}
                disabled={selectionDisabled}
                aria-label={deviceTab ? t('{device} cihazını seç', {device: nameOf(row as Device)}) : t('Alarm #{id} seç', {id: row.id})}
                onClick={e => e.stopPropagation()} onChange={e => selectRows([row], e.target.checked)}/></span>}
              {columns.map(col => <span role="cell" key={col.key}>{col.value(row)}</span>)}
              {tab === 'alerts' && <span role="cell"><Button variant="ghost" className="alarm-details-button"
                aria-label={t('Alarm ayrıntısını aç')} onClick={event => {
                  event.stopPropagation(); markDetail(row.id); select({kind: 'alert', item: row as Alert})
                }}>{t('Ayrıntı')}<ArrowUpRight size={14}/></Button></span>}
              {domainAction && <span role="cell">{observedDomain
                ? <Button variant="ghost" className="alarm-details-button" onClick={event => {
                    event.stopPropagation()
                    markDetail(row.id)
                    domainAction(observedDomain)
                  }}>{t('Ayrıntı')}<ArrowUpRight size={14}/></Button>
                : '—'}</span>}
            </div>
          })}
        </div>
      </div>
      <TablePagination total={total} page={firstPage} size={pageSize} hasMore={Boolean(query.data?.has_more)}
        changePage={page => setPagination({scope, page})} changeSize={size => {
          localStorage.setItem(PAGE_SIZE_KEY, String(size))
          setPageSize(size)
          setPagination({scope, page: 1})
        }}/>
    </section>
  </>
}
