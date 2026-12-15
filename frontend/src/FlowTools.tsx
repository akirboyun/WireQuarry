import {useState} from 'react'
import {useMutation, useQuery} from '@tanstack/react-query'
import {Download, ScanLine} from 'lucide-react'
import {CartesianGrid, ResponsiveContainer, Scatter, ScatterChart, Tooltip, XAxis, YAxis} from 'recharts'
import {api, download, path, type Flow} from './api'
import {useLanguage} from './i18n'
import {PacketEvidenceButton} from './PacketDetails'
import {Button, Dialog, Fields, Loading} from './ui'

type Tools = 'tcp-stream' | 'tcp-graphs' | 'decode-as' | 'transfer-files'
type Scope = {session: number; flow: Flow; hidden: boolean}
type Endpoint = [string, number]
type Limited = {limited: boolean}
type Stream = Limited & {directions: (Limited & {source: Endpoint; destination: Endpoint; conflict: boolean; closed: boolean;
  before_capture: boolean; trailing_gap: number; chunks: {offset: number; gap: number; hex: string; text: string; packets: number[]}[]})[]}
type Metric = 'sequence' | 'throughput' | 'retransmissions' | 'rtt'
type Point = {t: number; value: number; packet: number; direction: number}
type Graph = Limited & {metrics: Record<Metric, Point[]>; endpoints: Endpoint[]; bucket_seconds: number;
  retransmissions: number[]; downsampled: Metric[]}
type Protocol = 'HTTP' | 'DNS' | 'TLS'
type Decode = Limited & {protocol: Protocol; flows: (Limited & {flow_id: number; original_protocol: string; records: {method?: string; status?: number;
  server_name?: string; response?: boolean; code?: number; question_types?: string[]; packets: number[]}[]})[]}
type Transfer = {id: number; filename: string; direction: 'upload' | 'download'; protocol: string;
  status: 'complete' | 'incomplete' | 'limit' | 'unsupported' | 'ambiguous'; size: number | null; sha256: string | null;
  packets: number[]; packet_count: number}
type Transfers = Limited & {files: Transfer[]}

const titles: Record<Tools, string> = {
  'tcp-stream': 'TCP akışını takip et', 'tcp-graphs': 'TCP akış grafikleri',
  'decode-as': 'Protokol olarak çözümle', 'transfer-files': 'Aktarılan dosyalar',
}
const metrics: Record<Metric, [string, string]> = {
  sequence: ['Göreli sıra numarası', 'B'],
  throughput: ['Aktarım hızı', 'B/s'],
  retransmissions: ['Yeniden iletilen baytlar', 'B'],
  rtt: ['Gidiş dönüş süresi', 'ms'],
}
const statuses: Record<Transfer['status'], string> = {
  complete: 'Tamamlandı', incomplete: 'Aktarım eksik', limit: 'Analiz sınırı aşıldı',
  unsupported: 'Aktarım biçimi desteklenmiyor', ambiguous: 'Aktarım tekilleştirilemedi',
}

const endpointText = ([ip, port]: Endpoint) => ip?.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`
const target = ({session, flow, hidden}: Scope, part: string, params = {}) =>
  path(session, `flows/${flow.id}/${part}`, {include_hidden: hidden, ...params})

function Evidence({scope, ids}: {scope: Scope; ids: number[]}) {
  return <div className="chips">{ids.map(id =>
    <PacketEvidenceButton key={id} session={scope.session} hidden={scope.hidden} packetId={id}/>)}</div>
}

function Partial({limited}: Limited) {
  const {t} = useLanguage()
  return limited ? <p role="status" className="muted">{t('Analiz sınırına ulaşıldı. Sonuçlar kısmi olabilir.')}</p> : null
}

function Follow({scope}: {scope: Scope}) {
  const {t, number} = useLanguage()
  const [mode, setMode] = useState<'text' | 'hex'>('text')
  const [direction, setDirection] = useState(0)
  const query = useQuery({queryKey: ['session', scope.session, 'stream', scope.flow.id, scope.hidden],
    staleTime: 0, gcTime: 0, queryFn: ({signal}) => api<Stream>(target(scope, 'tcp/stream'), {signal})})
  if (query.isPending) return <Loading/>
  if (query.error) return <p role="alert">{t(query.error.message)}</p>
  const stream = query.data
  if (!stream) return null
  const selected = stream.directions[direction]
  return <div className="flow-tool">
    <div className="flow-stream-directions" role="group" aria-label={t('Akış yönü')} data-tour="stream-direction">{stream.directions.map((side, i) =>
      <Button key={i} aria-pressed={i === direction} onClick={() => setDirection(i)}>
        <span className="mono">{endpointText(side.source)} → {endpointText(side.destination)}</span>
      </Button>)}</div>
    <div className="chips flow-tool-segment" data-tour="stream-format"><Button aria-pressed={mode === 'text'} onClick={() => setMode('text')}>{t('Metin')}</Button>
      <Button aria-pressed={mode === 'hex'} onClick={() => setMode('hex')}>HEX</Button></div>
    <Partial limited={stream.limited || selected.limited}/>
    {selected.before_capture && <p>{t('TCP başlangıcı yakalamada yok.')}</p>}
    {selected.conflict && <p role="status">{t('Örtüşen segmentlerde farklı baytlar var.')}</p>}
    <div data-tour="stream-evidence">
      {!selected.chunks.length && <p>{t('Bu yönde paket yükü yok.')}</p>}
      {selected.chunks.map(chunk => <section className="flow-stream-chunk" key={chunk.offset}>
        {!!chunk.gap && <p role="status">{t('{count} bayt yakalanmadı', {count: number(chunk.gap)})}</p>}
        <strong className="mono">{number(chunk.offset)} B</strong>
        <pre>{mode === 'text' ? chunk.text : chunk.hex}</pre>
        <Evidence scope={scope} ids={chunk.packets}/>
      </section>)}
      {!!selected.trailing_gap && <p role="status">{t('{count} bayt yakalanmadı', {count: number(selected.trailing_gap)})}</p>}
    </div>
  </div>
}

function Graphs({scope}: {scope: Scope}) {
  const {t, number, locale} = useLanguage()
  const short = new Intl.NumberFormat(locale, {maximumFractionDigits: 4}).format
  const [metric, setMetric] = useState<Metric>('sequence')
  const [packet, setPacket] = useState<number>()
  const query = useQuery({queryKey: ['session', scope.session, 'stream-graphs', scope.flow.id, scope.hidden],
    queryFn: ({signal}) => api<Graph>(target(scope, 'tcp/graphs'), {signal})})
  if (query.isPending) return <Loading/>
  if (query.error) return <p role="alert">{t(query.error.message)}</p>
  const data = query.data
  if (!data) return null
  const points = data.metrics[metric]
  const [label, unit] = metrics[metric]
  return <div className="flow-tool">
    <div className="chips flow-tool-segment" data-tour="graph-metrics">{Object.entries(metrics).map(([name, [label]]) =>
      <Button key={name} aria-pressed={metric === name} onClick={() => {setMetric(name as Metric); setPacket(undefined)}}>{t(label)}</Button>)}</div>
    <Partial limited={data.limited || data.downsampled.includes(metric)}/>
    {metric === 'throughput' && <p className="muted">{t('Ölçüm aralığı')} · {short(data.bucket_seconds)} s</p>}
    {metric === 'retransmissions' && <p className="muted">{data.retransmissions.map(numberValue => number(numberValue)).join(' / ')}</p>}
    <div className="flow-graph-plot" data-tour="graph-plot">{points.length ? <>
      <div className="chips">{data.endpoints.map((endpoint, i) => <span key={i} className={i ? 'flow-graph-target' : 'flow-graph-source'}>
        {i === 0 ? '●' : '■'} {endpointText(endpoint)}</span>)}</div>
      <ResponsiveContainer width="100%" height={245}>
        <ScatterChart margin={{top: 14, right: 18, left: 4, bottom: 22}}>
          <CartesianGrid stroke="var(--line)"/>
          <XAxis type="number" dataKey="t" unit=" s" tick={{fontSize: 11, fill: 'var(--text-dim)'}}/>
          <YAxis type="number" dataKey="value" unit={` ${unit}`} domain={['auto', 'auto']} tick={{fontSize: 11, fill: 'var(--text-dim)'}}/>
          <Tooltip formatter={value => [value, t(label)]} contentStyle={{background: 'var(--panel)', borderColor: 'var(--line)'}}
            itemStyle={{color: 'var(--text)'}} labelStyle={{color: 'var(--muted)'}}/>
          <Scatter name={endpointText(data.endpoints[0])} fill="var(--accent)" data={points.filter(p => !p.direction)}
            onClick={point => setPacket(point.payload.packet)}/>
          <Scatter name={endpointText(data.endpoints[1])} fill="var(--green)" shape="square" data={points.filter(p => p.direction)}
            onClick={point => setPacket(point.payload.packet)}/>
        </ScatterChart>
      </ResponsiveContainer>
    </> : <p>{t('Bu ölçüm için örnek yok.')}</p>}</div>
    {!!points.length && <div className="flow-graph-evidence" data-tour="graph-evidence">
      <label>{t('Kaynak paket')} <select aria-label={t('Kaynak paket')} value={packet ?? ''} onChange={event => setPacket(Number(event.target.value) || undefined)}>
        <option value="">{t('Paket seçin')}</option>
        {points.map(point => <option key={`${point.packet}-${point.direction}`} value={point.packet}>
          #{number(point.packet)} · {short(point.t)} s · {short(point.value)} {unit}</option>)}
      </select></label>
      {packet && <Evidence scope={scope} ids={[packet]}/>}
    </div>}
  </div>
}

function DecodeAs({scope}: {scope: Scope}) {
  const {t, number} = useLanguage()
  const [protocol, setProtocol] = useState<Protocol>(scope.flow.protocol === 'TCP' ? 'HTTP' : 'DNS')
  const [byPort, setByPort] = useState(false)
  const [port, setPort] = useState(String(scope.flow.dst_port ?? ''))
  const decode = useMutation({mutationFn: () => api<Decode>(
    target(scope, 'decode', {protocol, port: byPort ? Number(port) : undefined}))})
  const update = (change: () => void) => {decode.reset(); change()}
  const protocols: readonly Protocol[] = scope.flow.protocol === 'TCP' ? ['HTTP', 'DNS', 'TLS'] : ['DNS']
  const matches = decode.data?.flows.filter(item => item.records.length) ?? []
  return <div className="flow-tool">
    <form className="decode-form" data-tour="decode-options" onSubmit={event => {event.preventDefault(); decode.mutate()}}>
      <div className="decode-fields">
        <fieldset disabled={decode.isPending}>
          <legend>{t('Protokol')}</legend>
          <div className="flow-radio-group">{protocols.map(name => <label key={name}>
            <input type="radio" name="decode-protocol" value={name} checked={protocol === name}
              onChange={() => update(() => setProtocol(name))}/><span>{name}</span>
          </label>)}</div>
        </fieldset>
        <fieldset disabled={decode.isPending}>
          <legend>{t('Kapsam')}</legend>
          <div className="flow-radio-group">
            <label><input type="radio" name="decode-scope" checked={!byPort} onChange={() => update(() => setByPort(false))}/>
              <span>{t('Bu akış')}</span></label>
            <label><input type="radio" name="decode-scope" checked={byPort} onChange={() => update(() => setByPort(true))}/>
              <span>{t('Yakalamadaki bağlantı noktası')}</span></label>
          </div>
        </fieldset>
      </div>
      <div className="decode-form-actions">
        {byPort && <label className="field">{t('Bağlantı noktası')} <input type="number" required min="1" max="65535" value={port}
          disabled={decode.isPending} onChange={e => update(() => setPort(e.target.value))}/></label>}
        <Button variant="primary" type="submit" disabled={decode.isPending}><ScanLine size={15}/>{t('Çözümle')}</Button>
      </div>
    </form>
    <section className="decode-results" data-tour="decode-results" aria-busy={decode.isPending}>
      <header><h3>{t('Çözümleme önizlemesi')}</h3></header>
      {decode.isPending ? <Loading/> : decode.error ? <p role="alert">{t(decode.error.message)}</p> :
        !decode.data ? <p>{t('Önizleme için protokolü ve kapsamı seçip Çözümle’ye basın.')}</p> : <>
          <Partial limited={decode.data.limited || decode.data.flows.some(item => item.limited)}/>
          {!matches.length && <p role="status">{t('Bu protokolle eşleşen veri bulunamadı.')}</p>}
          {matches.map(item => <section className="decode-match" key={item.flow_id}>
            <header><h3>{t('Akış')} #{number(item.flow_id)}</h3>
              <span className="mono">{item.original_protocol} → {protocol}</span></header>
            <ul>{item.records.map((record, index) => <li key={index}>
              <span className="mono">{[record.method, record.status, record.server_name, record.question_types?.join(', '),
                record.response !== undefined ? t(record.response ? 'Yanıt' : 'Sorgu') : null,
                record.code !== undefined ? `RCODE ${record.code}` : null].filter(Boolean).join(' · ') || protocol}</span>
              <Evidence scope={scope} ids={record.packets}/>
            </li>)}</ul>
          </section>)}
        </>}
      <small className="muted">{t('Sonuç önizlemedir. Yakalamadaki protokol etiketleri korunur.')}</small>
    </section>
  </div>
}

function Files({scope}: {scope: Scope}) {
  const {t, bytes, number} = useLanguage()
  const query = useQuery({queryKey: ['session', scope.session, 'transfer-files', scope.flow.id, scope.hidden],
    queryFn: ({signal}) => api<Transfers>(target(scope, 'files'), {signal})})
  const save = useMutation({mutationFn: (file: Transfer) =>
    download(target(scope, `files/${file.id}`), {sha256: file.sha256})})
  return <div className="flow-tool" data-tour="transfer-results">
    {query.isPending ? <Loading/> : query.error ? <p role="alert">{t(query.error.message)}</p> : query.data && <>
      <Partial limited={query.data.limited}/>
      {!query.data.files.length && <p>{t('Bu akışta dosya aktarımı bulunamadı.')}</p>}
      {query.data.files.map(file => <section key={file.id} className="flow-file-card">
        <header><strong className="mono">{file.filename}</strong><span className="flow-file-status" data-status={file.status}>{t(statuses[file.status])}</span></header>
        <Fields items={[
          ['Protokol', file.protocol], ['Yön', t(file.direction === 'upload' ? 'Yükleme' : 'İndirme')],
          ['Boyut', file.size === null ? '—' : bytes(file.size)],
          ['SHA-256', <code className="flow-file-hash">{file.sha256 ?? '—'}</code>],
        ]}/>
        <div className="flow-file-evidence" data-tour="transfer-packets"><p>{t('Kaynak paketler')} · {number(file.packet_count)}</p>
          <Evidence scope={scope} ids={file.packets}/></div>
        {file.sha256 && <div className="dialog-actions">
          <Button variant="primary" data-tour="transfer-download" disabled={save.isPending} onClick={() => save.mutate(file)}>
            <Download size={15}/>{t(save.isPending && save.variables?.id === file.id ? 'Dosya hazırlanıyor…' : 'Dosyayı indir')}
          </Button></div>}
        {save.error && save.variables?.id === file.id && <p role="alert">{t(save.error.message)}</p>}
      </section>)}
    </>}
  </div>
}

export default function FlowTools(scope: Scope) {
  const {t} = useLanguage()
  const [open, setOpen] = useState<Tools>()
  const {flow} = scope
  const tcp = flow.protocol === 'TCP'
  const udp = flow.protocol === 'UDP'
  if (!tcp && !udp) return null
  const port = tcp ? 21 : 69
  const tools: Tools[] = [
    ...(tcp ? ['tcp-stream', 'tcp-graphs'] as const : []),
    'decode-as',
    ...(flow.src_port === port || flow.dst_port === port ? ['transfer-files'] as const : []),
  ]
  return <>
    <div className="chips" data-tour="flow-tools">{tools.map(tool => <Button key={tool} aria-haspopup="dialog" onClick={() => setOpen(tool)}>{t(titles[tool])}</Button>)}</div>
    {open && <Dialog title={t(titles[open])} close={() => setOpen(undefined)} guide={open} className={open === 'decode-as' ? 'flow-tools-dialog decode-dialog' : 'flow-tools-dialog'}>
      {open === 'tcp-stream' && <Follow scope={scope}/>}
      {open === 'tcp-graphs' && <Graphs scope={scope}/>}
      {open === 'decode-as' && <DecodeAs scope={scope}/>}
      {open === 'transfer-files' && <Files scope={scope}/>}
    </Dialog>}
  </>
}
