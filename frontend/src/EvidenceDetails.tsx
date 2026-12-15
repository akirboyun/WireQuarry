import {useId, useState} from 'react'
import {useQuery} from '@tanstack/react-query'
import {ShieldAlert} from 'lucide-react'
import {api, path, type Flow, type HttpTransaction, type Page, type SensitiveRecord} from './api'
import {maskedFindingValue, sensitiveTypeName} from './format'
import HttpDetails from './HttpDetails'
import HttpFile from './HttpFile'
import {useLanguage} from './i18n'
import {PacketDetails, PacketFields, type PacketMetadata} from './PacketDetails'
import {EvidenceSurface} from './PacketSide'
import type {FilterValue} from './FilterPicker'
import PacketHex from './PacketHex'
import {sensitiveResultsKey, sensitiveReviewLabels} from './sensitiveData'
import TablePagination from './TablePagination'
import {ProtocolBadge, Risk} from './TrafficTable'
import {Button, Dialog, Fields, Loading} from './ui'
import WebMatches from './WebMatches'

export type Evidence = {capture_id: number; kind: 'packet' | 'flow' | 'http'; id: number; ts?: number}
type EvidenceScope = {cid?: number; token?: string; filename?: string; hidden?: boolean}
type PacketRow = Pick<PacketMetadata, 'id' | 'ts' | 'src_ip' | 'dst_ip' | 'src_mac' | 'dst_mac' | 'app_protocol' | 'length'>
type RelatedPacketPage = Page<PacketRow> & {scope: 'flow' | 'transaction'}

export function FlowFields({flow}: {flow: Flow}) {
  const {bytes, number, time} = useLanguage()
  return <>
    <div className="chips"><ProtocolBadge name={flow.app_protocol}/><Risk level={flow.risk_level}/></div>
    <Fields items={[[ 'Kaynak', [flow.src_ip, flow.src_port].filter(x => x != null).join(':') || '—'],
      ['Hedef', [flow.dst_ip, flow.dst_port].filter(x => x != null).join(':') || '—'], ['Taşıma', flow.protocol],
      ['Başlangıç', time(flow.start_ts)], ['Bitiş', time(flow.end_ts)], ['Paketler', number(flow.packets)], ['Trafik', bytes(flow.bytes)]]}/>
  </>
}

const evidenceTitles = {packet: 'Paket ayrıntısı', flow: 'Akış ayrıntısı', http: 'HTTP / TLS ayrıntısı'}
type EvidenceDetail = {kind: 'packet'; record: PacketMetadata} | {kind: 'flow'; record: Flow} | {kind: 'http'; record: HttpTransaction}

export function InvestigationEvidence({nested = false, cid, token, item, filename, hidden = false, close}: {
  nested?: boolean; cid?: number; token?: string; item: Evidence; filename?: string; hidden?: boolean; close: () => void;
}) {
  const {t, number} = useLanguage()
  const params = new URLSearchParams({include_hidden: String(hidden)})
  if (cid !== undefined) params.set('case_id', String(cid))
  const evidencePath = `/v1/evidence/${item.capture_id}/${item.kind}/${item.id}?${params}`
  const evidence = useQuery({
    queryKey: ['investigation-evidence', evidencePath, token], staleTime: 0, gcTime: 0, retry: false,
    queryFn: async ({signal}): Promise<EvidenceDetail> => {
      const options = {signal, headers: token ? {Authorization: `Bearer ${token}`} : undefined}
      const {kind} = item
      if (kind === 'packet') return {kind, record: await api<PacketMetadata>(evidencePath, options)}
      if (kind === 'flow') return {kind, record: await api<Flow>(evidencePath, options)}
      return {kind, record: await api<HttpTransaction>(evidencePath, options)}
    },
  })
  const data = evidence.data
  return <EvidenceSurface side={item.kind === 'packet' && !nested} title={t(evidenceTitles[item.kind])} guide={`${item.kind}-detail`} close={close}>
    <p className="muted">{t('Yakalama')} · {filename ?? `#${number(item.capture_id)}`}</p>
    {evidence.isPending || evidence.isFetching ? <Loading/> : evidence.error ? <>
      <p role="alert" className="form-error">{t(evidence.error.message)}</p>
      <Button onClick={() => void evidence.refetch()}>{t('Tekrar dene')}</Button>
    </> : data && <div className="detail-content">
      {data.kind === 'packet' && cid === undefined && !token
        ? <PacketDetails packetId={data.record.id} session={item.capture_id} hidden={hidden}/>
        : data.kind === 'packet' ? <><PacketFields packet={data.record}/>
        <PacketHex packet={data.record} session={item.capture_id} hidden={hidden} evidence={{caseId: cid, token}}/></> :
        data.kind === 'flow' ? <><h3>#{number(data.record.id)}</h3><FlowFields flow={data.record}/></> :
        <><h3>{data.record.host || t('HTTP işlemi')}</h3><WebMatches transaction={data.record} details/>
          <HttpDetails transaction={data.record}/></>}
      {item.kind !== 'packet' && <RelatedEvidencePackets item={{...item, kind: item.kind}}
        cid={cid} token={token} filename={filename} hidden={hidden}
        httpProtocol={data.kind === 'http' ? data.record.app_protocol : undefined}/>}
    </div>}
  </EvidenceSurface>
}

export function RelatedEvidencePackets({item, cid, token, filename, hidden = false, httpProtocol,
  flowId, protocol, openList, nested = true, packetsOnly = false}: EvidenceScope & {
  flowId?: number; protocol?: FilterValue; openList?: (id: number) => void; nested?: boolean; packetsOnly?: boolean;
  httpProtocol?: string;
  item: Omit<Evidence, 'kind'> & {kind: 'flow' | 'http' | 'device'};
}) {
  const {t, number, time, bytes} = useLanguage()
  const listId = useId()
  const [scope, setScope] = useState<'related' | 'flow'>()
  const expanded = scope !== undefined
  const device = item.kind === 'device'
  const fullFlow = scope === 'flow' && flowId !== undefined
  const toggle = (next: 'related' | 'flow') => {
    setScope(current => current === next ? undefined : next)
    setPage(1)
    setSelected(undefined)
  }
  const [page, setPage] = useState(1)
  const [size, setSize] = useState(50)
  const [selected, setSelected] = useState<number>()
  const params = new URLSearchParams({include_hidden: String(hidden), page: String(page), page_size: String(size)})
  if (cid !== undefined) params.set('case_id', String(cid))
  const resource = device
    ? path(item.capture_id, 'packets', {device_ids: [item.id], protocol, include_hidden: hidden, page, page_size: size})
    : `/v1/evidence/${item.capture_id}/${fullFlow ? 'flow' : item.kind}/${fullFlow ? flowId : item.id}/packets?${params}`
  const query = useQuery({
    queryKey: ['related-evidence-packets', resource, token], enabled: expanded, gcTime: 0, retry: false,
    queryFn: ({signal}) => api<RelatedPacketPage>(resource, {
      signal, headers: token ? {Authorization: `Bearer ${token}`} : undefined,
    }),
  })
  return <div className="related-evidence" data-tour="related-evidence-packets">
    <div className="chips">
      <Button aria-expanded={scope === 'related'} aria-controls={listId} onClick={() => toggle('related')}>
        {device ? t(expanded ? 'Cihaz paketlerini gizle' : 'Cihaz paketlerini göster') :
          item.kind === 'flow' && openList ? t(expanded ? 'Akış paketlerini gizle' : 'Akış paketlerini göster') :
          t(scope === 'related' ? 'İlgili paketleri gizle' : 'İlgili paketleri göster')}
      </Button>
      {flowId !== undefined && <Button aria-expanded={fullFlow} aria-controls={listId} onClick={() => toggle('flow')}>
        {t(fullFlow ? 'Akış paketlerini gizle' : 'Akış paketlerini göster')}
      </Button>}
      {openList && <Button variant="ghost" data-tour="open-packet-list" onClick={() => openList(flowId ?? item.id)}>
        {t(flowId !== undefined ? 'Akışı paket listesinde aç' : 'Paket listesinde aç')}
      </Button>}
      {!packetsOnly && item.kind === 'flow' && cid === undefined && !token && <TrafficFindings
        session={item.capture_id} flow={item.id} hidden={hidden}/>}
      {item.kind === 'http' && !token && <TrafficFindings key={`findings:${item.capture_id}:${item.id}`}
        session={item.capture_id} transaction={item.id} hidden={hidden}/>}
      {item.kind === 'http' && httpProtocol === 'HTTP' && cid === undefined && !token &&
        <HttpFile key={`file:${item.capture_id}:${item.id}`} session={item.capture_id} transaction={item.id} hidden={hidden}/>}
    </div>
    {expanded && <section id={listId} aria-label={t('İlgili paketler')}>
      <strong>{device ? t('Cihaz paketleri') : fullFlow || item.kind === 'flow' ? t('Akış paketleri') : t('İlgili paketler')}</strong>
      {query.isPending ? <Loading/> : query.error ? <p className="form-error" role="alert">
        {t(query.error.message)}{' '}<Button onClick={() => void query.refetch()}>{t('Tekrar dene')}</Button>
      </p> : query.data && <>
        {item.kind === 'http' && !fullFlow && query.data.scope === 'flow' &&
          <p className="muted">{t('İşleme ait paketler ayrı belirlenemedi. Akışın paketleri gösteriliyor.')}</p>}
        {!query.data.items.length ? <p className="muted">{t('İlgili görünür paket bulunamadı.')}</p> :
          <div key={resource} className="table-scroll related-evidence-scroll">
            <table className="capture-hidden-table" aria-label={t('İlgili paketler')}>
              <thead><tr>{['Paket', 'Zaman', 'Kaynak', 'Hedef', 'Protokol', 'Boyut'].map(label =>
                <th key={label} scope="col">{t(label)}</th>)}</tr></thead>
              <tbody>{query.data.items.map(row => <tr key={row.id} className="stateful-row packet-link-row" data-selected={selected === row.id || undefined}
                onClick={event => {
                  event.currentTarget.querySelector('button')?.focus({preventScroll: true})
                  setSelected(row.id)
                }}>
                <td><button type="button" className="packet-evidence-button" aria-haspopup={nested ? "dialog" : undefined}
                  aria-label={t('Paket #{id} aç', {id: number(row.id)})}
                  >#{number(row.id)}</button></td>
                <td>{time(row.ts)}</td><td data-label={t('Kaynak')}>{row.src_ip ?? row.src_mac ?? '—'}</td>
                <td data-label={t('Hedef')}>{row.dst_ip ?? row.dst_mac ?? '—'}</td><td><ProtocolBadge name={row.app_protocol}/></td>
                <td>{bytes(row.length)}</td>
              </tr>)}</tbody>
            </table>
          </div>}
        <TablePagination total={query.data.total} page={page} size={size} hasMore={query.data.has_more}
          changePage={setPage} changeSize={value => {setSize(value); setPage(1)}}/>
      </>}
    </section>}
    {selected !== undefined && <InvestigationEvidence nested={nested} key={selected} item={{capture_id: item.capture_id, kind: 'packet', id: selected}}
      cid={cid} token={token} filename={filename} hidden={hidden} close={() => setSelected(undefined)}/>}
  </div>
}


type HttpFindingsPage = Page<SensitiveRecord> & {scope: 'transaction' | 'unresolved' | null; scan_status: 'stored' | 'not_scanned'}

export function TrafficFindings({session, transaction, flow, hidden, dismiss}: {
  session: number; hidden: boolean; dismiss?: () => void
} & ({transaction: number; flow?: never} | {flow: number; transaction?: never})) {
  const {t, number} = useLanguage()
  const [open, setOpen] = useState(!!dismiss)
  const [selected, setSelected] = useState<SensitiveRecord>()
  const [page, setPage] = useState(1)
  const [size, setSize] = useState(50)
  const query = useQuery({
    queryKey: [...sensitiveResultsKey(session), flow ? 'flow' : 'http', flow ?? transaction, hidden, page, size],
    enabled: open,
    queryFn: ({signal}) => api<HttpFindingsPage>(path(session, flow ? "sensitive-data" : `http/${transaction}/sensitive-data`, {flow_id: flow,
      include_hidden: hidden, page, page_size: size,
    }), {signal}),
  })
  const result = query.data
  return <>
    {!dismiss && <Button type="button" data-tour={flow ? "flow-sensitive-findings" : "http-sensitive-findings"} aria-haspopup="dialog" onClick={() => setOpen(true)}>
      <ShieldAlert size={15}/>{t('Hassas veri bulguları')}
    </Button>}
    {open && <Dialog title={t(flow ? 'Akıştaki hassas veri bulguları' : 'HTTP / TLS hassas veri bulguları')}
      guide={flow ? 'flow-findings' : 'http-findings'} close={dismiss ?? (() => setOpen(false))}>
      <div data-tour="http-findings-list">
        {query.isPending ? <Loading/> : query.error ? <p className="form-error" role="alert">
          {t(query.error.message)}{' '}<Button onClick={() => void query.refetch()}>{t('Tekrar dene')}</Button>
        </p> : result && <>
          {result.scan_status === 'not_scanned' ? <p className="muted">{t('Bu yakalamada hassas veri taraması henüz çalıştırılmadı.')}</p> : <>
            {result.scope === 'unresolved' ? <p className="muted">{t('Bu işlemle ilişkili paketler doğrulanamadı.')}</p> :
              !result.items.length ? <p className="muted">{t('Hassas veri bulgusu bulunamadı.')}</p> :
              <ul className="sensitive-findings">{result.items.map(record => {
                const finding = record.finding
                const type = finding.type_label ?? sensitiveTypeName(finding.type, t)
                return <li key={record.detection_id} className="stateful-row"
                  data-selected={selected?.detection_id === record.detection_id || undefined}
                  data-detail={record.review_status === 'viewed' || undefined}>
                  <div className="chips"><Risk level={finding.severity}/><strong>{type}</strong></div>
                  <div className="chips">
                    <button type="button" className="masked-finding-action" aria-haspopup="dialog"
                      aria-label={t('{type} bulgusunun paketini aç', {type})} onClick={() => setSelected(record)}>
                      <code>{maskedFindingValue(finding)}</code>
                    </button>
                    <span className="muted">{t('Paket')} #{number(record.packet_id)} · {t(sensitiveReviewLabels[record.review_status])}</span>
                  </div>
                </li>
              })}</ul>}
            <TablePagination total={result.total} page={page} size={size} hasMore={result.has_more}
              changePage={setPage} changeSize={value => {setSize(value); setPage(1)}}/>
          </>}
        </>}
      </div>
    </Dialog>}
    {selected && <Dialog title={t('Paket ayrıntısı')} guide="packet-detail" className="analysis-evidence-dialog"
      close={() => setSelected(undefined)}>
      <div className="detail-content"><PacketDetails key={selected.detection_id} packetId={selected.packet_id}
        session={session} hidden={hidden} maskedHex={{record: selected, autoOpen: true}}/></div>
    </Dialog>}
  </>
}
