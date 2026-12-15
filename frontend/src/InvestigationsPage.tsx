import {useState} from 'react'
import {useDetailRows} from './DetailRows'
import {useMutation, useQuery, useQueryClient} from '@tanstack/react-query'
import {ArrowLeftRight, GitCompareArrows, Network} from 'lucide-react'
import {api, json, root, type Capture} from './api'
import {InvestigationEvidence, type Evidence} from './EvidenceDetails'
import {useLanguage} from './i18n'
import {ChoiceFilter, FilterControl, FilterDialog} from './FilterPicker'
import {Button, Dialog, Loading, Placeholder} from './ui'

type Fact = {count: number; evidence: Evidence; latency_ms?: number; request?: Evidence; bytes?: number}
type Change = {key: string; label: string; left?: Fact; right?: Fact; delta: number; change: string; latency_delta?: number;
  left_per_min?: number; right_per_min?: number}
type Snapshot = {filename: string; packets: number; duration: number; skipped: number; sampled_protocols: string[]}
type Comparison = {left: Snapshot; right: Snapshot; sections: Record<string, {total: number; rows: Change[]}>}
type Alias = {ip: string; port: number; canonical_ip: string; canonical_port: number}
type CapturePoint = {session_id: number; offset_ms: number; sensor: string; filename?: string; endpoint_aliases?: Alias[]}
type Case = {id: number; name: string; role?: 'owner' | 'viewer' | 'editor'; captures?: CapturePoint[]}
type CaseGraph = {captures: CapturePoint[]; assets: {kind: string; key: string; label: string; links: Evidence[]}[]; total_assets: number;
  path_matches: {source: [string, number]; target: [string, number]; elapsed_ms: number; packets: (Evidence & {corrected_ts: number})[]}[];
  total_path_matches: number; sampled_path_captures: number[]}
const sectionNames: Record<string, string> = {protocols: 'Protokoller', devices: 'Cihazlar', domains: 'Alan adları', services: 'Servisler',
  alerts: 'Alarmlar', dns: 'DNS gözlemleri', tls: 'TLS gözlemleri'}
type CompareBounds = {start: string; end: string}
const comparisonDefaults: CompareBounds = {start: '0', end: ''}

function CompareTimeFilter({bounds, change}: {bounds: CompareBounds; change: (value: CompareBounds) => void}) {
  const {t} = useLanguage()
  const label = t('Zaman aralığı')
  return <FilterControl label={label} active={Number(bounds.start) > 0 || !!bounds.end} clear={() => change(comparisonDefaults)}>
    {close => <CompareTimeDialog title={label} bounds={bounds} close={close} apply={next => {change(next); close()}}/>}
  </FilterControl>
}

function CompareTimeDialog({title, bounds, close, apply}: {
  title: string; bounds: CompareBounds; close: () => void; apply: (next: CompareBounds) => void
}) {
  const {t} = useLanguage()
  const [draft, setDraft] = useState(bounds)
  const invalid = draft.end !== '' && Number(draft.end) <= Number(draft.start)
  return <FilterDialog title={title} close={close} apply={() => {if (!invalid) apply(draft)}} clear={() => setDraft(comparisonDefaults)}
    clearDisabled={Number(draft.start) === 0 && !draft.end}>
    <label className="field">{t('Başlangıç saniyesi')}<input className="filter-picker-search" type="number" min={0}
      step="any" required value={draft.start} data-dialog-focus onChange={event => setDraft({...draft, start: event.target.value})}/></label>
    <label className="field">{t('Bitiş saniyesi')}<input className="filter-picker-search" type="number" min={draft.start || 0}
      step="any" value={draft.end} onChange={event => setDraft({...draft, end: event.target.value})}/></label>
    {invalid && <p className="form-error" role="alert">{t('Bitiş zamanı başlangıçtan büyük olmalı.')}</p>}
  </FilterDialog>
}

export default function InvestigationsPage({guideChanged}: {
  guideChanged: (page: 'investigations' | 'cases') => void;
}) {
  const {t} = useLanguage()
  const [mode, setMode] = useState<'compare' | 'cases'>('compare')
  const [open, setOpen] = useState<Evidence>()
  const captures = useQuery({queryKey: ['captures'], queryFn: ({signal}) => api<Capture[]>('/captures', {signal})})
  const ready = (captures.data ?? []).filter(c => c.status === 'ready' && !c.hidden_at)
  return <div className="investigations">
    <div className="dashboard-heading"><h1>{t('Yakalama incelemeleri')}</h1></div>
    <div className="chips" role="group" aria-label={t('İnceleme türü')}>
      <Button aria-pressed={mode === 'compare'} onClick={() => {setMode('compare'); guideChanged('investigations')}}><GitCompareArrows size={15}/>{t('Karşılaştırma')}</Button>
      <Button aria-pressed={mode === 'cases'} onClick={() => {setOpen(undefined); setMode('cases'); guideChanged('cases')}}><Network size={15}/>{t('Vakalar')}</Button>
    </div>
    {captures.isPending ? <Loading/> : captures.error ? <Placeholder error title={t('Veri alınamadı')}/> :
      mode === 'compare' ? <Compare captures={ready} openEvidence={setOpen} activeEvidence={open}/> : <Cases captures={ready}/>}
    {open && <InvestigationEvidence item={open} filename={ready.find(capture => capture.id === open.capture_id)?.filename}
      close={() => setOpen(undefined)}/>}
  </div>
}

function Compare({captures, openEvidence, activeEvidence}: {
  captures: Capture[]; openEvidence: (ref: Evidence) => void; activeEvidence?: Evidence;
}) {
  const {t, number, language} = useLanguage()
  const [left, setLeft] = useState(captures[0]?.id ?? 0)
  const [right, setRight] = useState(captures[1]?.id ?? 0)
  const [bounds, setBounds] = useState(comparisonDefaults)
  const [section, setSection] = useState('protocols')
  const [changes, setChanges] = useState(true)
  const [target, setTarget] = useState('')
  const [clickedRow, setClickedRow] = useState<string>()
  const {viewed, markDetail} = useDetailRows(`comparison:${target}:${section}`)
  const data = useQuery({queryKey: ['comparison', target], enabled: !!target,
    queryFn: ({signal}) => api<Comparison>(target, {signal}), retry: false})
  const assistant = useQuery({queryKey: ['investigation-assistant'], queryFn: ({signal}) => api<{enabled: boolean}>('/v1/assistant', {signal})})
  const insights = useMutation({mutationFn: (url: string) => {
    const [base, scope] = url.split('?')
    return api<(Change & {reason: string})[]>(`${base}/prioritize?${scope}`, {method: 'POST'})
  }})
  const reasons: Record<string, string> = {volume: 'Kayıt sayısı değişti.', latency: 'Ölçülen DNS gecikmesi değişti.',
    presence: 'Gözlem yalnızca bir yakalamada bulundu.'}
  const selections = captures.map(c => <option key={c.id} value={c.id}>{c.filename} · #{c.id}</option>)
  const validPair = !!left && !!right && left !== right
  function changeCapture(side: 'left' | 'right', id: number) {
    if (side === 'left') setLeft(id)
    else setRight(id)
    setTarget('')
    setSection('protocols')
    setClickedRow(undefined)
    insights.reset()
  }
  const run = ({start, end} = bounds) => {
    if (!validPair || (end && Number(end) <= Number(start))) return
    const query = new URLSearchParams({start})
    if (end) query.set('end', end)
    const next = `/v1/captures/${left}/compare/${right}?${query}`
    insights.reset()
    if (next === target) void data.refetch()
    else setTarget(next)
  }
  function show(ref: Evidence, rowKey: string) {
    openEvidence(ref)
    markDetail(rowKey)
  }
  const entry = data.data?.sections[section]
  const rows = (entry?.rows ?? []).filter(row => !changes || row.delta || row.latency_delta)
  const format = (value?: number) => value == null ? '—' : number(value)
  return <>
    <form className="panel investigation-form" onSubmit={e => {e.preventDefault(); run()}}>
      <label>{t('Referans yakalama')}<select value={left} onChange={e => changeCapture('left', Number(e.target.value))}>{selections}</select></label>
      <label>{t('Karşılaştırılan yakalama')}<select value={right} onChange={e => changeCapture('right', Number(e.target.value))}>{selections}</select></label>
      <Button type="button" disabled={!validPair} aria-label={t('Yakalamaları değiştir')} title={t('Yakalamaları değiştir')}
        onClick={() => {changeCapture('left', right); changeCapture('right', left)}}><ArrowLeftRight size={16}/></Button>
      <CompareTimeFilter bounds={bounds} change={next => {setBounds(next); if (target) run(next)}}/>
      <Button variant="primary" disabled={!validPair || data.isFetching}>{t('Yakalamaları karşılaştır')}</Button>
    </form>
    {!validPair && <p role="status" className="muted">{t('İki farklı yakalama seçin.')}</p>}
    {data.isFetching && <Loading/>}
    {data.error && <p role="alert" className="form-error">{t(data.error.message)}</p>}
    {data.data && <section className="panel investigation-results" aria-label={t('Karşılaştırma sonuçları')}>
      <div className="dashboard-heading"><h2>{t('Karşılaştırma sonuçları')}</h2>
        <div className="chips">{['pdf', 'html', 'json'].map(kind => <a key={kind} className="btn secondary" download={`wirequarry.${kind}`}
          href={`${root}${target}&format=${kind}&language=${language}`}>{kind.toUpperCase()}</a>)}</div></div>
      <div className="investigation-snapshots">{[data.data.left, data.data.right].map((snapshot, i) => <div key={i}>
        <strong>{snapshot.filename}</strong><p>{t('{count} paket', {count: format(snapshot.packets)})} · {format(snapshot.duration)} s</p>
        {!!snapshot.skipped && <small>{t('Atlanan paketler')} {number(snapshot.skipped)}</small>}
        {!!snapshot.sampled_protocols.length && <small>{t('Sınırlı örneklem')} {snapshot.sampled_protocols.join(', ')}</small>}
      </div>)}</div>
      {assistant.data?.enabled && <div>
        <Button disabled={insights.isPending} onClick={() => insights.mutate(target)}>{t('Yerel modelle bulguları sırala')}</Button>
        {insights.error && <p role="alert">{t(insights.error.message)}</p>}
        {insights.variables === target && insights.data?.map((row, index) => <p className="chips" key={index}>
          <strong>{row.label}</strong> {t(reasons[row.reason])}
          {[row.left, row.right].map((fact, side) => fact && <Button variant="ghost" key={side}
            aria-haspopup={fact.evidence.kind === 'packet' ? undefined : 'dialog'} onClick={() => openEvidence(fact.evidence)}>#{fact.evidence.id}</Button>)}
        </p>)}
      </div>}
      <div className="chips">{Object.entries(sectionNames).map(([key,label]) => <Button aria-pressed={section === key} key={key}
        onClick={() => setSection(key)}>{t(label)}</Button>)}</div>
      <ChoiceFilter label="Gözlem filtresi" single value={changes ? 'changed' : undefined}
        options={[{value: 'changed', label: t('Yalnızca farkları göster')}]}
        change={value => setChanges(value === 'changed')}/>
      <div className="table-scroll"><table className="capture-hidden-table">
        <thead><tr>{['Gözlem','Referans','Karşılaştırılan','Fark','Dakikada A / B','DNS Gecikmesi Farkı (ms)'].map(label => <th key={label}>{t(label)}</th>)}</tr></thead>
        <tbody>{rows.map(row => <tr key={row.key} className="stateful-row"
          data-selected={clickedRow === `${target}:${section}:${row.key}` || undefined}
          data-detail={viewed?.has(row.key) || (activeEvidence != null && [row.left, row.right].some(fact =>
            fact?.evidence === activeEvidence || fact?.request === activeEvidence)) || undefined}
          onClick={() => setClickedRow(`${target}:${section}:${row.key}`)}><td>{row.label}</td>
          {[row.left, row.right].map((fact, index) => <td key={index}>{fact ? <div className="chips">{number(fact.count)}
            <Button variant="ghost" aria-haspopup={fact.evidence.kind === 'packet' ? undefined : 'dialog'} onClick={() => show(fact.evidence, row.key)}>#{fact.evidence.id}</Button>
            {fact.request && <Button variant="ghost" aria-haspopup={fact.request.kind === 'packet' ? undefined : 'dialog'} onClick={() => show(fact.request!, row.key)}>{t('İstek')} #{fact.request.id}</Button>}</div> : '—'}</td>)}
          <td>{format(row.delta)}</td><td>{format(row.left_per_min)} / {format(row.right_per_min)}</td><td>{format(row.latency_delta)}</td></tr>)}</tbody>
      </table></div>
      {!rows.length && <p>{t('Bu bölümde fark bulunamadı.')}</p>}
      {entry && entry.total > entry.rows.length && <p>{t('En büyük farklar gösteriliyor.')} {number(entry.rows.length)} / {number(entry.total)}</p>}
    </section>}
  </>
}

function Cases({captures}: {captures: Capture[]}) {
  const {t} = useLanguage()
  const qc = useQueryClient()
  const [id, setId] = useState<number>()
  const [token, setToken] = useState('')
  const [access, setAccess] = useState(false)
  const list = useQuery({queryKey: ['cases'], enabled: !token, queryFn: ({signal}) => api<Case[]>('/v1/cases', {signal})})
  const selected = useQuery({queryKey: ['case', id, token], enabled: !!id,
    queryFn: ({signal}) => api<Case>(`/v1/cases/${id}`, {signal, headers: token ? {Authorization: `Bearer ${token}`} : undefined}), retry: false})
  return <>
    <div className="panel investigation-form" data-tour="case-selection">
      <label>{t('Vaka')}<select value={token ? '' : id ?? ''} onChange={e => {setToken(''); setId(Number(e.target.value) || undefined)}}>
        <option value="">{t('Yeni vaka')}</option>{(list.data ?? []).map(row => <option key={row.id} value={row.id}>{row.name}</option>)}</select></label>
      <Button onClick={() => setAccess(true)}>{t('Vaka anahtarıyla aç')}</Button>
    </div>
    {selected.error && <p role="alert" className="form-error">{t(selected.error.message)}</p>}
    {id && selected.isPending && <Loading/>}
    {(!id || selected.data) && <CaseEditor key={`${id ?? ''}:${token}`} item={selected.data} token={token} captures={captures}
      saved={async caseId => {
        setId(caseId)
        await Promise.all([qc.invalidateQueries({queryKey: ['cases']}), qc.invalidateQueries({queryKey: ['case', caseId]}),
          qc.invalidateQueries({queryKey: ['case-graph', caseId]}), qc.invalidateQueries({queryKey: ['case-audit', caseId]})])
      }}/>}
    {access && <JoinCase close={() => setAccess(false)} join={(next, key) => {setId(next); setToken(key); setAccess(false)}}/>}
  </>
}

function JoinCase({close, join}: {close: () => void; join: (id: number, token: string) => void}) {
  const {t} = useLanguage()
  const [id,setId] = useState('')
  const [key,setKey] = useState('')
  return <Dialog title={t('Vaka anahtarıyla aç')} guide="case-access" close={close}><form className="investigation-form" onSubmit={e => {e.preventDefault(); join(Number(id),key.trim())}}>
    <label>{t('Vaka numarası')}<input type="number" min={1} required value={id} onChange={e => setId(e.target.value)}/></label>
    <label>{t('Vaka erişim anahtarı')}<input type="password" required value={key} onChange={e => setKey(e.target.value)}/></label>
    <Button variant="primary">{t('Aç')}</Button></form></Dialog>
}

function CaseEditor({item, token, captures, saved}: {item?: Case; token: string; captures: Capture[];
  saved: (id: number) => Promise<void>}) {
  const {t, number, time} = useLanguage()
  const [name, setName] = useState(item?.name ?? '')
  const [points, setPoints] = useState<CapturePoint[]>(item?.captures ?? [])
  const [aliases, setAliases] = useState<Record<number, string>>(() => Object.fromEntries((item?.captures ?? []).map(point => [
    point.session_id, (point.endpoint_aliases ?? []).map(row => [row.ip, row.port, row.canonical_ip, row.canonical_port].join(', ')).join('\n'),
  ])))
  const [showGraph, setShowGraph] = useState(false)
  const [caseEvidence, setCaseEvidence] = useState<Evidence>()
  const headers = token ? {Authorization: `Bearer ${token}`} : undefined
  const owner = !item || item.role === 'owner'
  const editor = owner || item?.role === 'editor'
  const mutation = useMutation({mutationFn: async () => {
    const inputs = points.map(point => ({...point, endpoint_aliases: (aliases[point.session_id] ?? '').split('\n')
      .map(line => line.trim()).filter(Boolean).map(line => {
        const fields = line.split(',').map(part => part.trim())
        const [ip, port, canonical_ip, canonicalPort] = fields
        if (fields.length !== 4 || !ip || !canonical_ip || !/^\d+$/.test(port) || !/^\d+$/.test(canonicalPort)
          || Number(port) > 65535 || Number(canonicalPort) > 65535) throw new Error('NAT eşlemesi IP, port, ortak IP, ortak port biçiminde olmalı.')
        return {ip, port: Number(port), canonical_ip, canonical_port: Number(canonicalPort)}
      })}))
    return api<Case>(`/v1/cases${item ? `/${item.id}` : ''}`, {
      ...json({name, captures: inputs}, item ? 'PUT' : 'POST'), headers: {'Content-Type': 'application/json', ...headers},
    })
  }, onSuccess: updated => saved(updated.id)})
  const graph = useQuery({queryKey: ['case-graph', item?.id, token], enabled: !!item && showGraph,
    queryFn: ({signal}) => api<CaseGraph>(`/v1/cases/${item!.id}/graph`, {signal, headers}), retry: false})
  const graphData = graph.data
  return <>
    <form className="panel investigation-form" data-tour="case-editor" onSubmit={e => {e.preventDefault(); mutation.mutate()}}>
      <label>{t('Vaka adı')}<input value={name} disabled={!editor} onChange={e => setName(e.target.value)} required maxLength={120}/></label>
      {item && <p>#{item.id} · {t(item.role ?? 'viewer')}</p>}
      {owner && <select aria-label={t('Vakaya yakalama ekle')} value="" disabled={points.length >= 12} onChange={e => {
        const selected = captures.find(c => c.id === Number(e.target.value))
        if (selected) setPoints(previous => [...previous, {session_id: selected.id, filename: selected.filename, sensor: '', offset_ms: 0}])
      }}><option value="">{t('Vakaya yakalama ekle')}</option>{captures.filter(c => !points.some(p => p.session_id === c.id))
        .map(c => <option key={c.id} value={c.id}>{c.filename} · #{c.id}</option>)}</select>}
      <div className="investigation-points">{points.map(p => <div key={p.session_id}><strong>{p.filename ?? `#${p.session_id}`}</strong>
        <label>{t('Gözlem noktası')}<input value={p.sensor} disabled={!editor} maxLength={120} onChange={e =>
          setPoints(current => current.map(row => row === p ? {...row, sensor: e.target.value} : row))}/></label>
        <label>{t('Saat düzeltmesi (ms)')}<input type="number" min={-86400000} max={86400000} value={p.offset_ms} disabled={!editor} onChange={e =>
          setPoints(current => current.map(row => row === p ? {...row, offset_ms: Number(e.target.value)} : row))}/></label>
        <label>{t('NAT eşlemeleri')}<textarea rows={2} placeholder={t('IP, port, ortak IP, ortak port')} maxLength={7000}
          value={aliases[p.session_id] ?? ''} disabled={!editor} onChange={e => setAliases(current => ({...current, [p.session_id]: e.target.value}))}/></label>
        {owner && <Button type="button" onClick={() => setPoints(current => current.filter(row => row !== p))}>{t('Vakadan çıkar')}</Button>}</div>)}</div>
      {editor && <Button variant="primary" disabled={points.length < 2 || mutation.isPending}>{t('Vakayı kaydet')}</Button>}
      {item && <Button type="button" data-tour="case-show-graph" onClick={() => showGraph ? void graph.refetch() : setShowGraph(true)}>{t('Vaka ilişki ağını göster')}</Button>}
      {mutation.error && <p role="alert" className="form-error">{t(mutation.error.message)}</p>}
    </form>
    {showGraph && graph.isPending && <Loading/>}
    {graph.error && <p role="alert" className="form-error">{t(graph.error.message)}</p>}
    {graphData && <section className="panel investigation-results" data-tour="case-graph" aria-label={t('Vaka ilişki ağı')}>
      <h2>{t('Vaka ilişki ağı')}</h2>
      <p>{t('Ortak gözlemler cihaz kimliğini tek başına doğrulamaz.')}</p>
      <div className="case-asset-graph">{graphData.assets.map(asset => <div className="case-asset" key={`${asset.kind}:${asset.key}`}>
        <strong>{asset.label}</strong><small>{t(sectionNames[asset.kind] ?? asset.kind)}</small>
        <div className="case-edges">{asset.links.map(ref => <Button key={ref.capture_id} variant="secondary"
          aria-haspopup={ref.kind === 'packet' ? undefined : 'dialog'} onClick={() => setCaseEvidence(ref)}>
          {graphData.captures.find(p => p.session_id === ref.capture_id)?.filename || `#${ref.capture_id}`} · #{ref.id}</Button>)}</div>
      </div>)}</div>
      {!graphData.total_assets && <p>{t('Ortak varlık gözlenmedi.')}</p>}
      {graphData.total_assets > graphData.assets.length && <p>{number(graphData.assets.length)} / {number(graphData.total_assets)}</p>}
      <h3>{t('Eşleşen TCP başlangıçları')}</h3>
      <p className="muted">{t('Eşleşme, NAT eşlemeleri uygulandıktan sonra yön, uç noktalar ve TCP sıra numarasına dayanır. Zamanlar girilen saat düzeltmesini içerir.')}</p>
      {!!graphData.sampled_path_captures.length && <p>{t('Sınırlı örneklem')} {graphData.sampled_path_captures.join(', ')}</p>}
      {graphData.path_matches.map((row, index) => <div className="case-asset" key={index}><strong>{row.source.join(':')} → {row.target.join(':')}</strong>
        <small>{number(row.elapsed_ms)} ms</small><div className="case-edges">{row.packets.map(ref => <Button key={ref.capture_id}
          aria-haspopup={ref.kind === 'packet' ? undefined : 'dialog'} onClick={() => setCaseEvidence(ref)}>{time(ref.corrected_ts)} · #{ref.id}</Button>)}</div></div>)}
      {!graphData.total_path_matches && <p>{t('Eşleşen başlangıç paketi bulunamadı.')}</p>}
    </section>}
    {item && owner && <CaseAccess id={item.id}/>}
    {caseEvidence && item && <InvestigationEvidence cid={item.id} token={token} item={caseEvidence}
      filename={graphData?.captures.find(capture => capture.session_id === caseEvidence.capture_id)?.filename}
      close={() => setCaseEvidence(undefined)}/>}
  </>
}

function CaseAccess({id}: {id: number}) {
  const {t, locale} = useLanguage()
  const qc = useQueryClient()
  const [name, setName] = useState('')
  const [role, setRole] = useState('viewer')
  const [issued, setIssued] = useState('')
  const keys = useQuery({queryKey: ['case-access', id], queryFn: ({signal}) => api<{id: number; name: string; role: string; revoked: boolean}[]>(`/v1/cases/${id}/access`, {signal})})
  const logs = useQuery({queryKey: ['case-audit', id], queryFn: ({signal}) => api<{id: number; actor: string; action: string; at: string; detail: string}[]>(`/v1/cases/${id}/audit`, {signal})})
  const refresh = () => Promise.all([qc.invalidateQueries({queryKey: ['case-access', id]}), qc.invalidateQueries({queryKey: ['case-audit', id]})])
  const grant = useMutation({mutationFn: () => api<{token: string}>(`/v1/cases/${id}/access`, json({name, role})),
    onSuccess: async value => {setIssued(value.token); setName(''); await refresh()}})
  const revoke = useMutation({mutationFn: (key: number) => api(`/v1/cases/${id}/access/${key}`, {method: 'DELETE'}), onSuccess: refresh})
  return <section className="panel investigation-results" data-tour="case-access"><h2>{t('Vaka erişimi')}</h2>
    <form className="investigation-form" onSubmit={e => {e.preventDefault(); grant.mutate()}}>
      <label>{t('Erişim adı')}<input required maxLength={120} value={name} onChange={e => setName(e.target.value)}/></label>
      <label>{t('Rol')}<select value={role} onChange={e => setRole(e.target.value)}><option value="viewer">{t('viewer')}</option><option value="editor">{t('editor')}</option></select></label>
      <Button disabled={!name.trim() || grant.isPending}>{t('Erişim anahtarı ver')}</Button>
    </form>
    {issued && <label>{t('Vaka erişim anahtarı')}<input readOnly value={issued} onFocus={e => e.currentTarget.select()}/></label>}
    {(grant.error || revoke.error || keys.error || logs.error) && <p role="alert">{t((grant.error ?? revoke.error ?? keys.error ?? logs.error)!.message)}</p>}
    {(keys.data ?? []).map(key => <div className="chips" key={key.id}>{key.name} · {t(key.role)}
      <Button disabled={key.revoked || revoke.isPending} onClick={() => {setIssued(''); revoke.mutate(key.id)}}>{t(key.revoked ? 'Erişim iptal edildi' : 'Erişimi iptal et')}</Button></div>)}
    <h3>{t('Denetim kaydı')}</h3>
    <ul>{(logs.data ?? []).map(row => <li key={row.id}>{new Date(row.at).toLocaleString(locale)} · {row.actor} · {t(row.action)} · {row.detail}</li>)}</ul>
  </section>
}
