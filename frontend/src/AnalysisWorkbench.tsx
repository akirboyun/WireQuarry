import {useEffect, useState, type ReactNode} from 'react'
import {useInfiniteQuery, useMutation, useQuery, useQueryClient} from '@tanstack/react-query'
import {api, json, path, type Flow, type Packet} from './api'
import {useLanguage} from './i18n'
import {EvidenceSurface} from './PacketSide'
import {Button, Loading} from './ui'
import type {Selection} from './TrafficTable'
import type {WorkbenchGuidePage} from './pageTours'

type Observation = {kind: string; source: string; capture_id: number; schema_version: number; ts: number | null; packet_id?: number; flow_id?: number}
type EventPage = {items: Observation[]; has_more: boolean; after: number; web_has_more: boolean; web_after: number}
type Feature = {stream_id: number; app_protocol: string; packets: number; mean_length: number; mean_gap: number | null; duration: number;
  forward_bytes: number; reverse_bytes: number; score?: number; reason?: string}
type Evidence = Extract<Selection, {kind: 'packet' | 'flow'}>
type EvidenceTarget = {kind: Evidence['kind']; id: number}

export function AnalysisWorkbench({session, hidden, captures, renderEvidence, guideChanged}: {
  session: number; hidden: boolean; captures: {id: number; filename: string; status: string}[];
  renderEvidence: (record: Evidence, close: () => void) => ReactNode;
  guideChanged: (page: WorkbenchGuidePage) => void;
}) {
  const {t, time, number, bytes} = useLanguage()
  const cache = useQueryClient()
  const [tab, setTab] = useState<'events' | 'tls' | 'parsers' | 'flows' | 'columnar'>('events')
  useEffect(() => guideChanged(tab === 'events' ? 'analytics' : `analytics-${tab}`), [tab, guideChanged])
  const [references, setReferences] = useState<number[]>([])
  const [target, setTarget] = useState<EvidenceTarget>()
  const eventQuery = useInfiniteQuery({queryKey: ['session', session, 'typed-events', hidden], enabled: tab === 'events',
    initialPageParam: {after: 0, web_after: 0},
    queryFn: ({signal, pageParam}) => api<EventPage>(
      path(session, 'analysis/events', {include_hidden: hidden, ...pageParam}), {signal}),
    getNextPageParam: last => last.has_more || last.web_has_more ? {after: last.after, web_after: last.web_after} : undefined})
  const fingerprintKey = ['session', session, 'fingerprint-history', hidden] as const
  const fingerprints = useQuery({queryKey: fingerprintKey, enabled: tab === 'tls', queryFn: ({signal}) =>
    api<{algorithm: string; limited: boolean; items: {fingerprint: string; first_seen: number; last_seen: number; packet_id: number;
      captures: number; current_devices: number[]; new_to_sampled_history: boolean}[]}>(
      path(session, 'analysis/fingerprints', {include_hidden: hidden}), {signal})})
  const scan = useMutation({mutationFn: (cursor: number) => api<{added: number; processed: number; limited: boolean; after: number}>(
    path(session, 'analysis/fingerprints', {include_hidden: hidden, after: cursor}), json({})),
  onSuccess: () => cache.invalidateQueries({queryKey: fingerprintKey})})
  const compare = useMutation({mutationFn: () => api<{reference: string; compared: number; skipped: number; limited: boolean;
      mismatch_count: number; mismatches: {packet_id: number; fields: string[]}[]; fragments: number;
      tcp_diagnostics: {flow_id: number; gaps: number; overlaps: number; packet_id: number}[]}>(
    path(session, 'analysis/parser-comparison', {include_hidden: hidden}), json({}))})
  const features = useMutation({mutationFn: () => api<{sample_count: number; schema_version: number; limited: boolean;
    items: Feature[]; exploratory: Feature[]}>(path(session, 'analysis/features', {include_hidden: hidden}), json({}))})
  const columnar = useMutation({mutationFn: (backend: 'primary' | 'duckdb') => api<{primary: string; primary_ms: number;
    duckdb_ms?: number; snapshot_ms?: number; snapshot_bytes?: number; matches_primary?: boolean;
    items: {session_id: number; app_protocol: string; flows: number; packets: number; bytes: number}[]}>(
    path(session, 'analysis/columnar'), json({capture_ids: references, backend}))})
  const evidence = useQuery({
    queryKey: ['session', session, 'analysis-evidence', hidden, target?.kind, target?.id],
    enabled: !!target, retry: false,
    queryFn: async ({signal}): Promise<Evidence> => {
      const {kind, id} = target!
      if (kind === 'packet') return {kind, item: await api<Packet>(
        path(session, `packets/${id}`, {include_hidden: hidden, include_hex: false}), {signal})}
      return {kind, item: await api<Flow>(path(session, `flows/${id}`, {include_hidden: hidden}), {signal})}
    },
  })
  const errors = {events: eventQuery.error, tls: fingerprints.error ?? scan.error, parsers: compare.error, flows: features.error, columnar: columnar.error}
  const loading = {events: eventQuery.isPending, tls: fingerprints.isPending || scan.isPending,
    parsers: compare.isPending, flows: features.isPending, columnar: columnar.isPending}
  const tabs = {events: 'Protokol olayları', tls: 'TLS parmak izleri', parsers: 'Ayrıştırıcı karşılaştırması',
    flows: 'Akış ölçümleri', columnar: 'Depolama karşılaştırması'}
  function table(headers: string[], rows: (string | number | React.ReactNode)[][]) {
    return <div className="table-scroll analysis-workbench-scroll"><table className="capture-hidden-table">
      <thead><tr>{headers.map(label => <th key={label}>{t(label)}</th>)}</tr></thead>
      <tbody>{rows.map((row, index) => <tr key={index}>{row.map((cell, column) => <td key={column}>{cell}</td>)}</tr>)}</tbody>
    </table></div>
  }
  function linked(kind: EvidenceTarget['kind'], id: number) {
    return <Button type="button" aria-haspopup={kind === 'flow' ? 'dialog' : undefined} onClick={() => setTarget({kind, id})}>
      {t(kind === 'packet' ? 'Paketi aç · #{id}' : 'Akışı aç · #{id}', {id})}
    </Button>
  }
  const closeEvidence = () => setTarget(undefined)
  const events = eventQuery.data?.pages.flatMap(result => result.items) ?? []
  return <><article aria-labelledby="analysis-workbench-title" className="analysis-workbench">
    <div className="dashboard-heading"><div><h1 id="analysis-workbench-title">{t('Analiz çalışma alanı')}</h1>
      <p>{t('Seçili yakalamada protokol olaylarını, paket kanıtlarını ve akış ölçümlerini inceleyin.')}</p></div></div>
    <div className="workspace-sections" role="group" aria-label={t('Analiz araçları')}>{Object.entries(tabs).map(([id, title]) => <Button key={id} aria-pressed={tab === id} data-tour={`workbench-${id}`}
      onClick={() => {closeEvidence(); setTab(id as keyof typeof tabs)}}>{t(title)}</Button>)}</div>
    <div className="panel analysis-workbench-body">
    {loading[tab] && <Loading/>}
    {errors[tab] && <p className="form-error" role="alert">{t(errors[tab]!.message)}</p>}
      {tab === 'events' && <>
        {events.length ? table(['Protokol olayı', 'Kaynak', 'Şema', 'Zaman', 'Kanıt'],
          events.map(row => [row.kind, row.source, row.schema_version, row.ts == null ? '—' : time(row.ts),
            row.packet_id ? linked('packet', row.packet_id) : row.flow_id ? linked('flow', row.flow_id) :
              <span className="muted">{t('Paket veya akış referansı yok')}</span>]))
          : eventQuery.isSuccess && <p className="muted">{t('Protokol olayı bulunamadı.')}</p>}
        {eventQuery.hasNextPage && <Button disabled={eventQuery.isFetchingNextPage} onClick={() => void eventQuery.fetchNextPage()}>
          {t(eventQuery.isFetchingNextPage ? 'Yükleniyor' : 'Daha fazla göster')}</Button>}
      </>}
      {tab === 'tls' && <>
        <Button disabled={scan.isPending || (!!scan.data && !scan.data.limited)}
          onClick={() => scan.mutate(scan.data?.after ?? 0)}>
          {t(scan.data?.limited ? 'Sonraki TLS gözlemlerini işle' : 'TLS gözlemlerini işle')}
        </Button>
        {scan.data && <p role="status">{t('Eklenen gözlem')} {number(scan.data.added)} / {number(scan.data.processed)}</p>}
        {(scan.data?.limited || fingerprints.data?.limited) && <p>{t('Sonuçlar örneklemle sınırlıdır.')}</p>}
        {fingerprints.data?.items.length ? table(['Parmak izi', 'İlk görüldü', 'Son görüldü', 'Cihazlar', 'Yakalamalar', 'Kanıt'],
          fingerprints.data.items.map(row => [row.fingerprint, time(row.first_seen), time(row.last_seen),
            row.current_devices.join(', ') || '—', row.new_to_sampled_history ? t('İşlenmiş geçmişte yeni') : number(row.captures),
            linked('packet', row.packet_id)]))
          : fingerprints.isSuccess && <p className="muted">{t('TLS parmak izi bulunamadı.')}</p>}
      </>}
      {tab === 'parsers' && <>
        <Button disabled={compare.isPending} onClick={() => compare.mutate()}>{t('Scapy ile karşılaştır')}</Button>
        {compare.data && <>
          <p>{t('Karşılaştırılan paketler')} {number(compare.data.compared)} · {t('Farklı sonuçlar')} {number(compare.data.mismatch_count)}
            {' · '}{t('Parçalanmış paket')} {number(compare.data.fragments)} · {t('Atlanan')} {number(compare.data.skipped)}</p>
          {compare.data.limited && <p>{t('Sonuçlar örneklemle sınırlıdır.')}</p>}
          {compare.data.compared === 0 && <p className="muted">{t('Karşılaştırılabilir Ethernet/IP paketi bulunamadı.')}</p>}
          {!!compare.data.mismatches.length && table(['Paket', 'Farklı alanlar'],
            compare.data.mismatches.map(row => [linked('packet', row.packet_id), row.fields.join(', ')]))}
          {!!compare.data.tcp_diagnostics.length && table(['Akış', 'TCP boşlukları', 'TCP örtüşmeleri', 'Paket'],
            compare.data.tcp_diagnostics.map(row => [linked('flow', row.flow_id), row.gaps, row.overlaps, linked('packet', row.packet_id)]))}
        </>}
      </>}
      {tab === 'flows' && <>
        <Button disabled={features.isPending} onClick={() => features.mutate()}>{t('Akış ölçümlerini hesapla')}</Button>
        {features.data && <>
          <p>{t('İncelenen akışlar')} {number(features.data.sample_count)} · {t('Şema')} {features.data.schema_version}</p>
          {features.data.limited && <p>{t('Sonuçlar örneklemle sınırlıdır.')}</p>}
          {table(['Akış', 'Protokol', 'Paket', 'Ortalama aralık', 'Gönderilen', 'Alınan'], features.data.items.map(row => [
            linked('flow', row.stream_id), row.app_protocol, row.packets, row.mean_gap?.toFixed(4) ?? '—',
            bytes(row.forward_bytes), bytes(row.reverse_bytes)]))}
          <h3>{t('Deneysel inceleme önceliği')}</h3>
          {table(['Akış', 'Protokol', 'Puan', 'Ölçüm'], features.data.exploratory.map(row => [
            linked('flow', row.stream_id), row.app_protocol, row.score!, t(row.reason ?? '')]))}
        </>}
      </>}
      {tab === 'columnar' && <>
        <fieldset><legend>{t('Karşılaştırmaya eklenecek yakalamalar')}</legend>
          {captures.filter(item => item.id !== session && item.status === 'ready').map(item => <label className="check" key={item.id}>
            <input type="checkbox" checked={references.includes(item.id)} disabled={references.length >= 7 && !references.includes(item.id)}
              onChange={event => setReferences(current => event.target.checked ? [...current, item.id] : current.filter(id => id !== item.id))}/>
            {item.filename}
          </label>)}
        </fieldset>
        <div className="chips"><Button disabled={columnar.isPending} onClick={() => columnar.mutate('primary')}>{t('Birincil veritabanını ölç')}</Button>
          <Button disabled={columnar.isPending} onClick={() => columnar.mutate('duckdb')}>{t('DuckDB ile karşılaştır')}</Button></div>
        {columnar.data && <>
          <p>{columnar.data.primary} {columnar.data.primary_ms} ms
            {columnar.data.duckdb_ms !== undefined && ` · DuckDB ${columnar.data.duckdb_ms} ms · Parquet ${columnar.data.snapshot_ms} ms`}
            {columnar.data.snapshot_bytes !== undefined && ` · ${bytes(columnar.data.snapshot_bytes)}`}</p>
          {columnar.data.matches_primary !== undefined && <p role="status">
            {t(columnar.data.matches_primary ? 'Sonuçlar eşleşiyor' : 'Sonuçlar farklı')}</p>}
          {table(['Yakalama', 'Protokol', 'Akış', 'Paket', 'Boyut'], columnar.data.items.slice(0, 100).map(row => [
            row.session_id, row.app_protocol, number(row.flows), number(row.packets), bytes(row.bytes)]))}
        </>}
      </>}
    </div>
  </article>
    {target && <EvidenceSurface side={target.kind === 'packet'} title={t(target.kind === 'packet' ? 'Paket ayrıntısı' : 'Akış ayrıntısı')}
      close={closeEvidence} guide={`${target.kind}-detail`}>
      {evidence.isPending ? <Loading/> : evidence.error ? <>
        <p role="alert" className="form-error">{t(evidence.error.message)}</p>
        <Button disabled={evidence.isFetching} onClick={() => void evidence.refetch()}>{t('Tekrar dene')}</Button>
      </> : evidence.data && renderEvidence(evidence.data, closeEvidence)}
    </EvidenceSurface>}
  </>
}
