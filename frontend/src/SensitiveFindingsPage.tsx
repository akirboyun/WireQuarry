import {useEffect, useRef, useState} from 'react'
import {useMutation, useQuery, useQueryClient} from '@tanstack/react-query'
import {ListChecks, RefreshCw} from 'lucide-react'
import {api, json, path, type Packet, type Page, type SensitiveCategory, type SensitiveRecord, type SensitiveReviewStatus, type SensitiveScan,
  type SensitiveStatistics, type Severity} from './api'
import DeviceMultiFilter, {deviceScope, type DeviceSelection} from './DeviceMultiFilter'
import {ChoiceFilter, ChoicesDialog, choicesOf, compactChoice, type FilterValue} from './FilterPicker'
import {maskedFindingValue, sensitiveCategoryNames, sensitiveTypeName, severityNames} from './format'
import {useLanguage} from './i18n'
import SensitiveScanPlanner from './SensitiveScanPlanner'
import TablePagination from './TablePagination'
import {Risk} from './TrafficTable'
import {Button, Dialog, Loading, Placeholder} from './ui'
import {sensitiveReviewLabels, isSensitiveScanning, refreshSensitiveFindings, sensitiveResultsKey, sensitiveScanKey, useSensitiveScan, useSensitiveStatistics, type SensitiveFindingFilter} from './sensitiveData'

const packetTransports = ['ARP', 'Ethernet', 'ICMP', 'ICMPv6', 'IP', 'TCP', 'UDP']
const legacyFindingKey = ({packet_id, finding}: SensitiveRecord) => `${packet_id}:${finding.rule_id}:${finding.match_offset}`

const bulkActions = {reviewed: 'İncelendi olarak işaretle', false_positive: 'Yanlış pozitif olarak işaretle'} as const
type BulkStatus = keyof typeof bulkActions
type BulkSnapshot = {count: number; token: string}
type FilterSelection = {kind: 'filter'; key: string; snapshot?: BulkSnapshot; excludedIds: Set<string>}
type BulkSelection = {kind: 'page'; key: string; ids: Set<string>} | FilterSelection

function readPreferences(key: string) {
  try {
    const value = JSON.parse(sessionStorage.getItem(key) ?? 'null')
    return {
      dataType: typeof value?.dataType === 'string' ? value.dataType
        : Array.isArray(value?.dataType) ? value.dataType.filter((item: unknown) => typeof item === 'string') as string[] : undefined,
      opened: new Set<string>(Array.isArray(value?.opened) ? value.opened : []),
      hexOpened: new Set<string>(Array.isArray(value?.hexOpened) ? value.hexOpened : []),
      completedRun: typeof value?.completedRun === 'string' ? value.completedRun as string : undefined,
    }
  } catch {
    return {dataType: undefined, opened: new Set<string>(), hexOpened: new Set<string>(), completedRun: undefined}
  }
}

type MaskedGroup = {id: string; type: string; value: string; first_packet: number; last_packet: number;
  contexts: string[]; packets: number; retransmissions: number; confidence: number | null}
const groupContexts: Record<string, string> = {
  http_header: 'HTTP başlığı', http_form: 'HTTP form alanı', http_body: 'HTTP gövdesi',
  http_query: 'HTTP sorgu dizesi', http_start_line: 'HTTP başlangıç satırı', packet_text: 'Genel paket metni',
}

export default function SensitiveFindingsPage({session, storageKey, hidden, protocols, initialFilter, activeDetectionId, viewedFinding, openPacket, closePacket, openRules}: {
  session: number; storageKey: string; hidden: boolean; protocols: string[]; initialFilter?: SensitiveFindingFilter;
  activeDetectionId?: string; viewedFinding?: SensitiveRecord;
  openPacket: (packet: Packet, record: SensitiveRecord, autoOpenHex: boolean) => void;
  closePacket: () => void; openRules?: () => void;
}) {
  const {t, number, time, locale} = useLanguage()
  const cache = useQueryClient()
  const [page, setPage] = useState(1)
  const [size, setSize] = useState(50)
  const [category, setCategory] = useState<FilterValue<SensitiveCategory> | undefined>(initialFilter?.category)
  const [severity, setSeverity] = useState<FilterValue<Severity> | undefined>(initialFilter?.severity)
  const [packetType, setPacketType] = useState<FilterValue>()
  const [reviewStatus, setReviewStatus] = useState<FilterValue<SensitiveReviewStatus>>()
  const [suggestedType, setSuggestedType] = useState<{type: string; detectionId?: string}>()
  const [pendingDetection, setPendingDetection] = useState<string>()
  const [devices, setDevices] = useState<DeviceSelection>([])
  const [storedSelection, setSelection] = useState<BulkSelection>()
  const [bulkNotice, setBulkNotice] = useState<{key: string; count?: number; error?: string}>()
  const [planning, setPlanning] = useState(false)
  const [groupsOpen, setGroupsOpen] = useState(false)
  const [startedRun, setStartedRun] = useState<string>()
  const [preferences, setPreferences] = useState(() => readPreferences(storageKey))
  const {dataType: savedDataType, opened, hexOpened, completedRun} = preferences
  const [dataType, setDataType] = useState<FilterValue | undefined>(() => initialFilter ? initialFilter.dataType : savedDataType)
  const {deviceIds, allDevices, excludedDeviceIds} = deviceScope(devices)
  const types = [...new Set([...protocols, ...packetTransports])].sort()
  const statistics = useSensitiveStatistics(session, hidden)
  const labels = new Map(statistics.data?.counts_by_type.map(item => [item.type, item.type_label ?? sensitiveTypeName(item.type, t)]))
  for (const item of choicesOf(dataType)) if (!labels.has(item)) labels.set(item, sensitiveTypeName(item, t))
  const typeOptions = [...labels].sort((a, b) => a[1].localeCompare(b[1], locale)).map(([value, label]) => ({value, label}))
  const scan = useSensitiveScan(session)
  const job = scan.data
  const showCompletion = job?.status === 'completed' && job.run_id === startedRun
  const filters = {
    include_hidden: hidden, category, severity, packet_type: packetType, data_type: dataType, review_status: reviewStatus,
    device_ids: deviceIds, all_devices: allDevices, excluded_device_ids: excludedDeviceIds,
  }
  const grouped = useQuery({queryKey: ['session', session, 'sensitive-groups', filters], enabled: groupsOpen,
    queryFn: ({signal}) => api<{items: MaskedGroup[]; limited: boolean}>(path(session, 'sensitive-groups', filters), {signal})})
  const filterKey = JSON.stringify([filters, job?.run_id])
  const pageKey = JSON.stringify([filterKey, page, size])
  const packetScope = JSON.stringify([filters, page, size])
  const currentScope = useRef(packetScope)
  useEffect(() => {
    if (currentScope.current !== packetScope) closePacket()
    currentScope.current = packetScope
  }, [packetScope, closePacket])
  const selection = storedSelection?.key === (storedSelection?.kind === 'filter' ? filterKey : pageKey)
    ? storedSelection : undefined
  useEffect(() => {
    setSelection(current => current?.key === (current?.kind === 'filter' ? filterKey : pageKey) ? current : undefined)
  }, [filterKey, pageKey])
  async function scanStarted(result: SensitiveScan) {
    await cache.cancelQueries({queryKey: sensitiveScanKey(session)})
    setStartedRun(result.run_id)
    cache.setQueryData(sensitiveScanKey(session), result)
    closePacket()
  }
  useEffect(() => {
    if (!showCompletion) return
    const timeout = window.setTimeout(() => setStartedRun(undefined), 5000)
    return () => window.clearTimeout(timeout)
  }, [showCompletion, startedRun])
  const preview = useMutation({
    mutationFn: (id: number) => api<Packet>(path(session, `packets/${id}`, {include_hidden: hidden, include_hex: false})),
  })
  const review = useMutation({
    mutationFn: ({record, status}: {record: SensitiveRecord; status: SensitiveReviewStatus}) =>
      api<{review_status: SensitiveReviewStatus}>(path(session, `sensitive-data/${record.detection_id}/status`, {include_hidden: hidden}),
        json({packet_id: record.packet_id, status}, 'PATCH')),
    onSettled: () => refreshSensitiveFindings(cache, session),
  })
  const selectMatches = useMutation({
    mutationFn: ({params}: {params: typeof filters; request: FilterSelection}) =>
      api<BulkSnapshot>(path(session, 'sensitive-data/bulk-selection', params)),
    onSuccess: (snapshot, {request}) => {
      setSelection(current => current === request ? {...request, snapshot} : current)
    },
    onError: (error, {request}) => {
      setSelection(current => current === request ? undefined : current)
      setBulkNotice({key: request.key, error: error.message})
    },
  })
  const bulk = useMutation({
    mutationFn: ({status, target, params}: {status: BulkStatus; target: BulkSelection; params: typeof filters; key: string}) =>
      api<{updated_count: number}>(path(session, target.kind === 'filter' ? 'sensitive-data/bulk-selection' : 'sensitive-data/bulk', params),
        json(target.kind === 'filter'
          ? {status, token: target.snapshot?.token, excluded_detection_ids: [...target.excludedIds]}
          : {status, detection_ids: [...target.ids]}, 'PATCH')),
    onSuccess: (result, {target, key}) => {
      setSelection(current => current === target ? undefined : current)
      setBulkNotice({key, count: result.updated_count})
    },
    onError: (error, {target, key}) => {
      setSelection(current => current === target ? undefined : current)
      setBulkNotice({key, error: error.message})
    },
    onSettled: () => refreshSensitiveFindings(cache, session),
  })
  function showPacket(record: SensitiveRecord, autoOpenHex = false) {
    if (preview.isPending) return
    const key = record.detection_id
    setPreferences(current => current.opened.has(key) ? current : {
      ...current, opened: new Set([...current.opened, key]),
    })
    preview.mutate(record.packet_id, {onSuccess: packet => {
      if (currentScope.current === packetScope) openPacket(packet, record, autoOpenHex)
    }})
  }
  function selectDataType(value?: FilterValue) {
    setDataType(value)
    setPreferences(current => ({...current, dataType: value}))
    setPage(1)
  }
  const progress = isSensitiveScanning(job) ? job : undefined
  const scanning = !!progress
  const changing = review.isPending || bulk.isPending
  const results = useQuery({
    queryKey: [...sensitiveResultsKey(session), 'findings', filters, page, size],
    queryFn: ({signal}) => api<Page<SensitiveRecord> & Partial<SensitiveStatistics>>(path(session, 'sensitive-data', {
      ...filters, page, page_size: size, include_statistics: true,
    }), {signal}),
  })
  const rows = results.data?.items ?? []
  // A type button also belongs to a clickable row. Wait for the applied filter
  // before opening its packet, so the old request cannot race the scope change.
  useEffect(() => {
    if (!pendingDetection || results.isPending || preview.isPending) return
    setPendingDetection(undefined)
    const record = rows.find(item => item.detection_id === pendingDetection)
    if (record && !scanning) showPacket(record)
  }, [pendingDetection, results.isPending, preview.isPending, rows, scanning])
  const filteredSelection = selection?.kind === 'filter' ? selection : undefined
  const snapshot = filteredSelection?.snapshot
  const selectedIds = selection?.kind === 'page' ? selection.ids : undefined
  const selectingAcrossPages = !!snapshot?.count
  const excludedCount = filteredSelection?.excludedIds.size ?? 0
  const selectedCount = snapshot ? Math.max(0, snapshot.count - excludedCount) : selectedIds?.size ?? 0
  const isSelected = (id: string) => selectingAcrossPages ? !filteredSelection?.excludedIds.has(id) : !!selectedIds?.has(id)
  const checkedCount = rows.filter(row => isSelected(row.detection_id)).length
  const allOnPage = rows.length > 0 && checkedCount === rows.length
  const selectionDisabled = changing || selectMatches.isPending
  const notice = bulkNotice?.key === filterKey ? bulkNotice : undefined

  function selectRows(records: SensitiveRecord[], checked: boolean) {
    setBulkNotice(undefined)
    setSelection(current => {
      if (current?.kind === 'filter' && current.key === filterKey && current.snapshot?.count) {
        const excludedIds = new Set(current.excludedIds)
        for (const {detection_id} of records) {
          if (checked) excludedIds.delete(detection_id)
          else excludedIds.add(detection_id)
        }
        return {...current, excludedIds}
      }
      const ids = new Set(current?.kind === 'page' && current.key === pageKey ? current.ids : undefined)
      for (const {detection_id} of records) {
        if (checked) ids.add(detection_id)
        else ids.delete(detection_id)
      }
      return ids.size ? {kind: 'page', key: pageKey, ids} : undefined
    })
  }

  function selectFilteredRows() {
    const request: FilterSelection = {kind: 'filter', key: filterKey, excludedIds: new Set()}
    setBulkNotice(undefined)
    setSelection(request)
    selectMatches.mutate({request, params: filters})
  }
  useEffect(() => {
    if (viewedFinding) {
      const key = viewedFinding.detection_id
      setPreferences(current => current.hexOpened.has(key) ? current : {...current, hexOpened: new Set([...current.hexOpened, key])})
    }
  }, [viewedFinding])
  useEffect(() => {
    try {
      sessionStorage.setItem(storageKey, JSON.stringify({dataType: savedDataType, opened: [...opened], hexOpened: [...hexOpened], completedRun}))
    } catch {
      // Current page state still works when the session storage quota is reached.
    }
  }, [storageKey, savedDataType, opened, hexOpened, completedRun])
  useEffect(() => {
    if (job?.status !== 'completed' || !job.plan || completedRun === job.run_id) return
    setPreferences(current => ({...current, opened: new Set(), hexOpened: new Set(), completedRun: job.run_id}))
    setReviewStatus(undefined)
    setPage(1)
  }, [job, completedRun])
  useEffect(() => {
    // Packet visibility can change while a paginated result is open.
    const total = results.data?.total
    if (total != null && page > Math.max(1, Math.ceil(total / size))) setPage(Math.max(1, Math.ceil(total / size)))
  }, [results.data?.total, page, size])

  return <article aria-labelledby="sensitive-page-title">
    <div className="dashboard-heading">
      <div><h1 id="sensitive-page-title">{t('Hassas veri bulguları')}</h1>
        {showCompletion && <p role="status">{t('Tarama tamamlandı.')}</p>}</div>
      <div className="chips">
        <Button onClick={() => setGroupsOpen(true)}>{t('Bulguları grupla')}</Button>
        {groupsOpen && <Dialog title={t('Gruplanan hassas veri bulguları')} guide="sensitive-groups" close={() => setGroupsOpen(false)}>
          {grouped.isPending && <Loading/>}
          {grouped.error && <p className="form-error" role="alert">{t(grouped.error.message)}</p>}
          {grouped.data?.limited && <p>{t('Gruplama sınırlı örneklem üzerinden yapıldı.')}</p>}
          {grouped.data && !grouped.data.items.length && <p>{t('Eşleşen kayıt bulunamadı')}</p>}
          <ul>{grouped.data?.items.map(group => <li key={group.id}>
            <strong>{sensitiveTypeName(group.type, t)}</strong> · <code>{group.value}</code> · {group.contexts.map(value => t(groupContexts[value])).join(', ')}
            <p>{t('İlk paket')} #{group.first_packet} · {t('Son paket')} #{group.last_packet} · {number(group.packets)} {t('Paket')}
              {' · '}{t('Yeniden iletim')} {number(group.retransmissions)}
              {group.confidence !== null && ` · ${t('Güven düzeyi')} %${Math.round(group.confidence * 100)}`}</p>
          </li>)}</ul>
        </Dialog>}
        {openRules && <Button onClick={openRules}><ListChecks size={16}/>{t('Yakalama kuralları')}</Button>}
        <Button variant="primary" aria-haspopup="dialog" disabled={scanning || changing || selectMatches.isPending || preview.isPending}
          onClick={() => setPlanning(true)}>
          <RefreshCw size={16}/>{t('Yakalamayı tara')}
        </Button>
      </div>
    </div>
    {planning && <SensitiveScanPlanner session={session} close={() => setPlanning(false)} started={scanStarted}/>}
    {(scan.error || preview.error || review.error) && <p className="form-error" role="alert">
      {t((scan.error ?? preview.error ?? review.error)?.message ?? 'Veri alınamadı')}
    </p>}
    {job?.status === 'failed' && <p className="form-error" role="alert">{t(job.error ?? 'Hassas veri taraması tamamlanamadı.')}</p>}
    {job?.status === 'completed' && job.skipped_packets > 0 && <p className="reanalysis-status" role="status">
      {t('{count} paket okunamadı.', {count: number(job.skipped_packets)})}
    </p>}
    <div className="table-controls sensitive-filter-row">
      <ChoiceFilter label="Kategori" value={category}
        options={(Object.keys(sensitiveCategoryNames) as SensitiveCategory[]).map(value => ({value, label: t(sensitiveCategoryNames[value])}))}
        change={value => {setCategory(value); setPage(1)}}/>
      <ChoiceFilter label="Hassas veri türü" value={dataType} options={typeOptions} change={selectDataType}/>
      <ChoiceFilter label="Önem" value={severity}
        options={(Object.keys(severityNames) as Severity[]).map(value => ({value, label: t(severityNames[value])}))}
        change={value => {setSeverity(value); setPage(1)}}/>
      <ChoiceFilter label="Paket türü" value={packetType} options={types.map(value => ({value, label: value}))}
        change={value => {setPacketType(value); setPage(1)}}/>
      <ChoiceFilter label="Bulgu durumu" value={reviewStatus}
        options={(Object.keys(sensitiveReviewLabels) as SensitiveReviewStatus[]).map(value => ({value, label: t(sensitiveReviewLabels[value])}))}
        change={value => {setReviewStatus(value); setPage(1)}}/>
      <DeviceMultiFilter session={session} hidden={hidden} selected={devices}
        change={selection => {setDevices(selection); setPage(1)}} title="Hassas veri bulguları için cihaz seç"
        hint="Seçilen cihazlardan herhangi birinin kaynak veya hedef olduğu kayıtlar gösterilir."/>
    </div>
    {suggestedType && <ChoicesDialog title={t('Hassas veri türü')} options={typeOptions} selected={[suggestedType.type]}
      close={() => setSuggestedType(undefined)} apply={next => {
        selectDataType(compactChoice(next))
        setPendingDetection(suggestedType.detectionId)
        setSuggestedType(undefined)
      }}/>}
    {scanning ? <section className="panel progress-panel sensitive-scan-panel" aria-labelledby="sensitive-progress-title">
      <h2 id="sensitive-progress-title">{t('Hassas veri taraması')}</h2>
      <div className="upload-progress sensitive-scan-progress">
        <progress aria-label={t('Hassas veri tarama ilerlemesi')} max={Math.max(1, progress?.total_packets ?? 0)}
          value={progress?.processed_packets}/>
        {progress && <span aria-hidden="true">{new Intl.NumberFormat(locale, {style: 'percent'}).format(
          progress.processed_packets / Math.max(1, progress.total_packets),
        )}</span>}
      </div>
      <p role="status">{progress?.status === 'running' ? t('{processed} / {total} paket tarandı.', {
        processed: number(progress.processed_packets), total: number(progress.total_packets),
      }) : t(progress?.status === 'merging' ? 'Bulgular kaydediliyor.' : 'Hassas veri taraması sırada.')}</p>
    </section> : results.isPending ? <Loading/> : results.error ? <Placeholder error title={t('Veri alınamadı')} message={t(results.error.message)}/> :
      results.data.scan_status === 'not_scanned' ? <Placeholder title={t('Yakalama henüz taranmadı')}
        message={t('Mevcut yakalamadaki saklanan paketleri taramak için Yakalamayı Tara düğmesini kullanın.')}/> :
        <>
          {!!results.data.counts_by_type?.length && <section className="sensitive-type-counts" aria-labelledby="sensitive-type-title">
            <h2 id="sensitive-type-title">{t('Veri türüne göre bulgular')}</h2>
            <ul className="chips">{results.data.counts_by_type.map(item => <li key={item.category + ':' + item.type}>
              <Button variant="ghost" aria-pressed={choicesOf(dataType).includes(item.type)} data-filter-active={choicesOf(dataType).includes(item.type)}
                aria-haspopup="dialog" onClick={() => setSuggestedType({type: item.type})}>
                {item.type_label ?? sensitiveTypeName(item.type, t)} <strong>{number(item.count)}</strong></Button>
            </li>)}</ul>
          </section>}
          <div className="bulk-table-toolbar" role="group" aria-label={t('Toplu bulgu işlemleri')}>
            <Button data-filter-active={selectingAcrossPages} onClick={selectFilteredRows}
              disabled={selectionDisabled || !results.data.total || (selectingAcrossPages && !excludedCount)}>
              <ListChecks size={15}/>{t('Filtreye uyan tüm bulguları seç')}
            </Button>
            {selection?.kind === 'filter' && !snapshot && <small role="status">{t('Bulgular seçiliyor…')}</small>}
            {snapshot?.count === 0 && <small role="status">{t('Filtreye uyan bulgu yok.')}</small>}
            {(selectedCount > 0 || selectingAcrossPages) &&
              <strong>{t(selectingAcrossPages ? 'Filtreye uyan {count} bulgu seçildi' : '{count} bulgu seçildi', {count: number(selectedCount)})}</strong>}
            {!!selectedCount && selection && <>
              {(Object.keys(bulkActions) as BulkStatus[]).map(status => <Button key={status} disabled={changing}
                onClick={() => {
                  setBulkNotice(undefined)
                  bulk.mutate({status, target: selection, params: filters, key: filterKey})
                }}>{t(bulkActions[status])}</Button>)}
            </>}
            {selection && <Button variant="ghost" disabled={changing} onClick={() => setSelection(undefined)}>{t('Seçimi temizle')}</Button>}
          </div>
          {notice?.error && <p className="form-error" role="alert">{t(notice.error)}</p>}
          {notice?.count != null && <p className="bulk-table-notice" role="status">{t('{count} bulgu güncellendi.', {count: number(notice.count)})}</p>}
          <div className="panel table-panel">
          <div className="sensitive-table-scroll">
            <table className="sensitive-results" aria-label={t('Hassas veri bulguları')}>
              <thead><tr>
                <th scope="col" aria-label={t('Seçim')}><input type="checkbox" aria-label={t('Bu sayfadaki bulguları seç')}
                  checked={allOnPage} disabled={selectionDisabled || !rows.length}
                  ref={input => {if (input) input.indeterminate = !allOnPage && checkedCount > 0}}
                  onChange={event => selectRows(rows, event.target.checked)}/></th>
                {['Paket', 'Zaman', 'Paket türü', 'Kaynak cihaz', 'Hedef cihaz', 'Kategori', 'Önem', 'Durum', 'Bulgu', 'Maskeli değer', 'Yük ofseti']
                .map(label => <th scope="col" key={label}>{t(label)}</th>)}</tr></thead>
              <tbody>{rows.map(item => <tr key={item.detection_id} className="stateful-row"
                aria-current={item.detection_id === activeDetectionId || undefined}
                data-visited={opened.has(item.detection_id) || opened.has(legacyFindingKey(item)) || undefined}
                data-detail={item.review_status === 'viewed' || hexOpened.has(item.detection_id) || undefined}
                data-selected={isSelected(item.detection_id) || undefined}
                onClick={() => showPacket(item)}>
                <td onClick={event => event.stopPropagation()}><input type="checkbox"
                  aria-label={t('#{id} paketindeki {rule} bulgusunu seç', {id: item.packet_id, rule: item.finding.rule_id})}
                  checked={isSelected(item.detection_id)} disabled={selectionDisabled}
                  onChange={event => selectRows([item], event.target.checked)}/></td>
                <td><Button variant="ghost" className="sensitive-packet-button mono" disabled={preview.isPending}
                  aria-label={t('Paket #{id} ayrıntısını aç', {id: item.packet_id})}>#{item.packet_id}</Button></td>
                <td className="mono">{time(item.timestamp)}</td>
                <td>{item.packet_type}{item.transport !== item.packet_type ? ` · ${item.transport}` : ''}</td>
                <td>{item.src_device_name ?? '—'}</td><td>{item.dst_device_name ?? '—'}</td>
                <td>{t(sensitiveCategoryNames[item.finding.category])}</td>
                <td><Risk level={item.finding.severity}/></td>
                <td onClick={event => event.stopPropagation()}>
                  <select className="sensitive-review-select" aria-label={t('Bulgu durumunu değiştir')}
                    data-status={item.review_status} disabled={changing}
                    value={review.isPending && review.variables.record.detection_id === item.detection_id
                      ? review.variables.status : item.review_status}
                    onChange={event => review.mutate({record: item, status: event.target.value as SensitiveReviewStatus})}>
                    {Object.entries(sensitiveReviewLabels).map(([key, label]) => <option key={key} value={key} disabled={key === 'viewed'}>{t(label)}</option>)}
                  </select>
                </td>
                <td>{item.finding.rule_id} · <Button variant="ghost" className="sensitive-type-button"
                  title={t('Bu veri türüne göre filtrele')} aria-pressed={choicesOf(dataType).includes(item.finding.type)}
                  data-filter-active={choicesOf(dataType).includes(item.finding.type)} aria-haspopup="dialog"
                  onClick={event => {
                    event.stopPropagation()
                    setSuggestedType({type: item.finding.type, detectionId: item.detection_id})
                  }}>
                  {item.finding.type_label ?? sensitiveTypeName(item.finding.type, t)}
                </Button></td>
                <td><button type="button" className="masked-finding-action" disabled={preview.isPending}
                  aria-label={t('Maskeli değer · Paket #{id}', {id: item.packet_id})}
                  onClick={event => {event.stopPropagation(); showPacket(item, true)}}>
                  <code>{maskedFindingValue(item.finding)}</code>
                </button></td>
                <td className="mono">{number(item.finding.match_offset)} · {t('{count} bayt', {count: number(item.finding.match_length)})}</td>
              </tr>)}</tbody>
            </table>
            {!rows.length && <Placeholder title={t('Hassas veri bulgusu bulunamadı.')}/>}
          </div>
          <TablePagination page={page} size={size} total={results.data.total} hasMore={results.data.has_more}
            changePage={setPage} changeSize={next => {setSize(next); setPage(1)}}/>
          </div>
        </>}
  </article>
}
