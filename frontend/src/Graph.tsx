import {useEffect, useId, useRef, useState, type ReactNode} from 'react'
import {useQuery} from '@tanstack/react-query'
import cytoscape, {type Core, type ElementDefinition} from 'cytoscape'
import {Maximize, Minus, Pause, Play, Plus} from 'lucide-react'
import {api, captureTimeZone, download, path, type ColumnFilters, type Summary} from './api'
import DeviceMultiFilter, {deviceScope, type DeviceSelection} from './DeviceMultiFilter'
import {trafficDetailScope, useDetailRows} from './DetailRows'
import {FilterControl, FilterDialog, TextFilter, type FilterValue} from './FilterPicker'
import type {GraphLayout, GraphLayoutInput} from './graph-layout'
import {CaptureVisibility} from './NetworkReview'
import TrafficTable, {type EdgePacketScope, type Selection} from './TrafficTable'
import {useLanguage} from './i18n'
import {Button, Loading, Placeholder} from './ui'

type GraphNode = ElementDefinition & {data: {id: string; label: string}}
type GraphEdge = ElementDefinition & {data: {id: string; source: string; target: string; packet_count: number; byte_count?: number; protocols: string[]}}
type GraphData = {nodes: GraphNode[]; edges: GraphEdge[]; truncated: boolean}
function transportHint(observed?: {tls: boolean; clear: boolean}) {
  return observed?.tls && observed.clear ? 'Karma trafik' : observed?.tls ? 'TLS el sıkışması gözlendi' :
    observed?.clear ? 'Şifresiz HTTP gözlendi' : 'Şifreleme durumu belirsiz'
}

type TimeBounds = {start?: number; end?: number}

type Timeline = TimeBounds & {origin?: number; frame?: number}

function advance(bounds: Timeline, first: number, last: number): Timeline {
  const restart = bounds.end === undefined || bounds.end >= last
  const start = restart ? first : bounds.end ?? first
  const origin = restart ? first : bounds.origin ?? start
  const frame = restart ? 1 : (bounds.frame ?? 0) + 1
  // Calculate each boundary from the same origin to avoid cumulative timestamp drift.
  const end = frame >= 20 ? last : Math.min(last, origin + (last - first) * frame / 20)
  return {start, end, origin, frame}
}

function localDateTime(timestamp?: number) {
  if (timestamp === undefined) return ''
  const date = new Date(Math.round(timestamp * 1000))
  return new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, -1)
}

function TimeBoundary({label, sliderLabel, timestamp, position, active, disabled, changeTime, changePosition}: {
  label: string; sliderLabel: string; timestamp?: number; position: number; active: boolean; disabled: boolean;
  changeTime: (timestamp?: number) => void; changePosition: (position: number) => void;
}) {
  const {t} = useLanguage()
  const id = useId()
  const displayed = localDateTime(timestamp)
  return <div className="graph-time-filter" data-filter-active={active}>
    <label htmlFor={id}>{t(label)}</label>
    <input key={displayed} id={id} type="datetime-local" step="0.001" defaultValue={displayed} disabled={disabled}
      onBlur={event => {
        const input = event.currentTarget
        if (input.valueAsNumber === Date.parse(displayed + 'Z')) return
        if (input.validity.badInput) {
          input.value = displayed
          return
        }
        const selected = input.value ? Date.parse(input.value) / 1000 : undefined
        input.value = displayed
        if (selected === undefined || Number.isFinite(selected)) changeTime(selected)
      }}
      onKeyDown={event => {if (event.key === 'Enter') {event.preventDefault(); event.currentTarget.blur()}}}/>
    <input type="range" min={0} max={100} step="any" aria-valuetext={displayed.replace('T', ' ')} aria-label={t(sliderLabel)} disabled={disabled}
      value={position} onChange={event => changePosition(event.currentTarget.valueAsNumber)}/>
  </div>
}

function TimeFilterDialog({title, first, last, bounds, close, apply}: {
  title: string; first: number; last: number; bounds: TimeBounds; close: () => void; apply: (bounds: TimeBounds) => void
}) {
  const [draft, setDraft] = useState(bounds)
  const duration = last - first
  const start = draft.start ?? first
  const end = draft.end ?? last
  function changeStart(value = first) {
    const next = Math.max(first, Math.min(value, end))
    setDraft({...draft, start: next === first ? undefined : next})
  }
  function changeEnd(value = last) {
    const next = Math.min(last, Math.max(value, start))
    setDraft({...draft, end: next === last ? undefined : next})
  }
  return <FilterDialog title={title} close={close} apply={() => apply(draft)} clear={() => setDraft({})}
    clearDisabled={draft.start === undefined && draft.end === undefined}>
    <TimeBoundary label="Başlangıç" sliderLabel="Başlangıç Kaydırıcısı" timestamp={start}
      position={100 * (start - first) / duration} active={draft.start !== undefined} disabled={false}
      changeTime={changeStart} changePosition={position => changeStart(first + duration * position / 100)}/>
    <TimeBoundary label="Bitiş" sliderLabel="Bitiş Kaydırıcısı" timestamp={end}
      position={100 * (end - first) / duration} active={draft.end !== undefined} disabled={false}
      changeTime={changeEnd} changePosition={position => changeEnd(first + duration * position / 100)}/>
  </FilterDialog>
}

export default function Graph({session, scopeControls, hidden, protocol, deviceId, selectedDevices, initialPair, changeDevices, summary, select, selectTraffic, activeTrafficId}: {
  session: number; scopeControls: ReactNode; hidden: boolean; protocol?: FilterValue; deviceId?: number; summary: Summary; select: (id: number) => void;
  selectTraffic: (record?: Selection) => void; activeTrafficId?: number;
  selectedDevices: DeviceSelection; changeDevices: (devices: DeviceSelection) => void;
  initialPair?: [number, number];
}) {
  const {t, number} = useLanguage()
  const {viewed} = useDetailRows(trafficDetailScope(session, 'devices'))
  const [minimum, setMinimum] = useState(1)
  const [bounds, setBounds] = useState<Timeline>({})
  const [edgeId, setEdgeId] = useState<string>()
  const [table, setTable] = useState<'packets' | 'flows'>('packets')
  const [columns, setColumns] = useState<ColumnFilters>({})
  const [playing, setPlaying] = useState(false)
  const [saving, setSaving] = useState(false)
  const [exportError, setExportError] = useState('')
  const positions = useRef<GraphLayout['positions']>({})
  function chooseEdge(id: string) {
    setEdgeId(id)
    setColumns({})
    setExportError('')
  }
  const canvas = useRef<HTMLDivElement>(null)
  const graph = useRef<Core | null>(null)
  const [rendered, setRendered] = useState<GraphData>()
  const selectRef = useRef(select)
  selectRef.current = select
  const first = summary.start_ts ?? 0
  const last = summary.end_ts ?? first
  const duration = last - first
  const clamp = (timestamp: number) => Math.min(last, Math.max(first, timestamp))
  const start = duration > 0 && bounds.start !== undefined ? clamp(bounds.start) : undefined
  const end = duration > 0 && bounds.end !== undefined ? clamp(bounds.end) : undefined
  const {deviceIds = [], excludedDeviceIds} = deviceScope(selectedDevices)
  const query = useQuery({
    queryKey: ['session', session, 'graph', hidden, protocol, deviceId, deviceIds, excludedDeviceIds, minimum, start, end],
    queryFn: ({signal}) => api<GraphData>(path(session, 'graph', {
      include_hidden: hidden, protocol, min_packets: minimum, start, end, device_id: deviceId,
      device_ids: deviceIds, excluded_device_ids: excludedDeviceIds,
    }), {signal}),
  })
  const edge = query.data?.edges.find(({data}) => edgeId !== undefined ? data.id === edgeId :
    initialPair?.includes(Number(data.source)) && initialPair.includes(Number(data.target)))?.data
  const connected = (id: string) => query.data?.nodes.find(node => node.data.id === id)?.data.label ?? id
  const pair: EdgePacketScope | undefined = edge ? {edge_a: Number(edge.source), edge_b: Number(edge.target), start, end} : undefined
  const trafficScope = JSON.stringify([edgeId, table, start, end, minimum, selectedDevices])
  const previousScope = useRef(trafficScope)
  useEffect(() => {
    if (previousScope.current !== trafficScope) selectTraffic()
    previousScope.current = trafficScope
  }, [trafficScope, selectTraffic])
  const transport = useQuery({
    queryKey: ['session', session, 'edge-transport', pair, protocol, hidden], enabled: !!pair,
    queryFn: ({signal}) => api<{tls: boolean; clear: boolean}>(path(session, 'graph/transport', {
      ...pair, protocol, include_hidden: hidden,
    }), {signal}),
  })
  async function saveEdge() {
    if (!pair) return
    setSaving(true)
    setExportError('')
    try {
      await download(path(session, 'export'), {...pair, format: 'pcapng', protocol, include_hidden: hidden,
        ...(table === 'flows' ? {traffic: {table, column_filters: columns, time_zone: captureTimeZone}}
          : {column_filters: columns, time_zone: captureTimeZone})}, (edge?.byte_count ?? 0) > 64 * 1024 ** 2)
    } catch (error) {
      if ((error as Error).name !== 'AbortError') setExportError((error as Error).message)
    } finally {
      setSaving(false)
    }
  }

  useEffect(() => {
    const container = canvas.current
    const data = query.data
    if (!container || !data?.nodes.length) return
    const focus = deviceId?.toString()
    const nodes = data.nodes.map(node => node.data.id === focus ? {...node, classes: 'focused-device'} : node)
    const elements = [...nodes, ...data.edges]
    const worker = new Worker(new URL('./graph-layout.ts', import.meta.url), {type: 'module'})
    const resize = new ResizeObserver(() => graph.current?.resize())
    const mount = (layout?: GraphLayout) => {
      const view = cytoscape({
        container,
        elements,
        layout: layout ? {name: 'preset', positions: {...layout.positions, ...positions.current}, padding: 54} : {name: 'grid', padding: 54},
        minZoom: .18, maxZoom: 4, wheelSensitivity: .2,
        style: [
          {selector: 'node', style: {'background-color': 'data(color)', 'width': 'data(size)', 'height': 'data(size)',
            label: 'data(label)', 'font-family': 'Inter, sans-serif', 'font-size': 13, 'font-weight': 600,
            'text-margin-y': 10, 'text-valign': 'bottom', color: '#9b94c7', 'text-outline-color': '#171a2b', 'text-outline-width': 1.5}},
          {selector: 'edge', style: {'line-color': 'data(color)',
            width: layout?.dense ? 'mapData(width, 1, 12, 1, 4)' : 'data(width)',
            opacity: layout?.dense ? .35 : .85, 'curve-style': 'bezier'}},
          {selector: ':selected', style: {'border-width': 3, 'border-color': '#e4dcff'}},
          {selector: 'node.focused-device', style: {'border-width': 4, 'border-color': '#5eead4'}},
        ],
      })
      graph.current = view
      view.on('tap', 'node', event => selectRef.current(Number(event.target.id())))
      view.on('tap', 'edge', event => chooseEdge(event.target.id()))
      positions.current = {...positions.current, ...Object.fromEntries(view.nodes().map(node => [node.id(), node.position()]))}
      view.on('dragfree', 'node', event => {positions.current[event.target.id()] = event.target.position()})
      resize.observe(container)
      setRendered(data)
    }
    worker.onmessage = (event: MessageEvent<GraphLayout>) => {mount(event.data); worker.terminate()}
    worker.onerror = () => {mount(); worker.terminate()}
    worker.postMessage({elements, focus} satisfies GraphLayoutInput)
    return () => {worker.terminate(); resize.disconnect(); graph.current?.destroy(); graph.current = null}
  }, [query.data, deviceId])
  const graphReady = rendered === query.data && !!query.data?.nodes.length

  const frameStart = localDateTime(start ?? first)
  const frameEnd = localDateTime(end ?? last)
  const frameReady = graphReady || query.data?.nodes.length === 0
  useEffect(() => {
    if (!playing) return
    if (query.error || end === last || duration <= 0) {
      setPlaying(false)
      return
    }
    if (!frameReady || query.isFetching) return
    const timer = window.setTimeout(() => setBounds(previous => advance(previous, first, last)), 1100)
    return () => window.clearTimeout(timer)
  }, [playing, frameReady, query.isFetching, query.error, duration, end, first, last])

  function zoom(delta: number) {
    const view = graph.current
    if (view) view.zoom({level: view.zoom() * delta, renderedPosition: {x: view.width() / 2, y: view.height() / 2}})
  }

  return <section className="panel graph-panel">
    <div className="graph-filters">
      <DeviceMultiFilter session={session} hidden={hidden} selected={selectedDevices} change={changeDevices}
        title="İlişki ağı için cihaz seç" hint="Ağda yalnızca seçtiğiniz cihazlar arasındaki bağlantılar gösterilir."/>
      {scopeControls}
      <TextFilter label={t('Minimum paket')} value={minimum > 1 ? String(minimum) : ''} type="number" min={1}
        placeholder="1" change={value => setMinimum(Number(value) || 1)}/>
      <FilterControl label={t('Zaman aralığı')} active={start !== undefined || end !== undefined}
        disabled={duration <= 0} onOpen={() => setPlaying(false)} clear={() => {setPlaying(false); setBounds({})}}>
        {close => <TimeFilterDialog title={t('Zaman aralığı')} first={first} last={last} bounds={{start, end}}
          close={close} apply={next => {setPlaying(false); setBounds(next); close()}}/>}
      </FilterControl>
      <CaptureVisibility session={session} hidden={hidden}/>
      {summary.start_ts != null && <div className="graph-timeline">
        <Button aria-pressed={playing} disabled={duration <= 0} onClick={() => {
          if (!playing) setBounds(previous => advance(previous, first, last))
          setPlaying(!playing)
        }}>{playing ? <Pause size={15}/> : <Play size={15}/>}{t(playing ? 'Zamanı duraklat' : 'Zamanı oynat')}</Button>
        <div className="graph-clock" role="group" aria-label={t('Zaman aralığı')}>
          <time dateTime={frameStart}><small>{frameStart.slice(0, 10)}</small>{frameStart.slice(11)}</time>
          <span aria-hidden="true">→</span>
          <time dateTime={frameEnd}><small>{frameEnd.slice(0, 10)}</small>{frameEnd.slice(11)}</time>
        </div>
        {duration > 0 && <div className="graph-track" aria-hidden="true">
          <span style={{left: ((start ?? first) - first) / duration * 100 + '%',
            right: (last - (end ?? last)) / duration * 100 + '%'}}/>
        </div>}
      </div>}
    </div>
    <div className="graph-space">
      {query.isPending ? <Loading/> : query.error ? <Placeholder error title={t('Grafik yüklenemedi')} message={t(query.error.message)}/> :
        !query.data?.nodes.length ? <Placeholder title={t('Eşleşen cihaz bağlantısı bulunamadı')}/> : <>
          <div className="graph-canvas" ref={canvas} aria-label={t('Etkileşimli cihaz ilişki ağı')}/>
          {!graphReady && <Loading/>}
          <div className="zoom">
            <Button className="icon-btn" aria-label={t('Yakınlaştır')} disabled={!graphReady} onClick={() => zoom(1.25)}><Plus size={17}/></Button>
            <Button className="icon-btn" aria-label={t('Uzaklaştır')} disabled={!graphReady} onClick={() => zoom(.8)}><Minus size={17}/></Button>
            <Button className="icon-btn" aria-label={t('Ağı ekrana sığdır')} disabled={!graphReady} onClick={() => graph.current?.fit(undefined, 50)}><Maximize size={16}/></Button>
          </div>
        </>}
    </div>
    {query.data && <div className="graph-footer"><span>{t('{devices} cihaz · {links} bağlantı', {devices: number(query.data.nodes.length), links: number(query.data.edges.length)})}</span>
      <span><i className="risk-dot critical"/> {t('Kritik')} <i className="risk-dot high"/> {t('Yüksek')} <i className="risk-dot medium"/> {t('Orta')} <i className="risk-dot low"/> {t('Düşük')}</span>
    </div>}
    {query.data?.truncated && <p className="graph-limit">{t('En yoğun bağlantılar gösteriliyor. Daha küçük bir ağ için filtreleri daraltın.')}</p>}
    {!!deviceIds.length && query.data?.nodes.length && !query.data.edges.length ?
      <p className="graph-limit">{t('Seçili cihazlar arasında bu filtrelerle bağlantı yok.')}</p> : null}
    {!!query.data?.edges.length && <label className="field graph-edge-picker">{t('Bağlantı ayrıntısı')}
      <select value={edge?.id ?? ''} onChange={event => chooseEdge(event.target.value)}>
        <option value="">{t('Bağlantı seçin')}</option>
        {query.data.edges.map(({data}) => <option key={data.id} value={data.id}>
          {connected(data.source)} ↔ {connected(data.target)} · {number(data.packet_count)}
        </option>)}
      </select>
    </label>}
    {edge && pair && <section className="alert-detail-section" aria-label={t('Bağlantı kanıtı')}>
      <h2>{connected(edge.source)} ↔ {connected(edge.target)}</h2>
      <p>{t('{count} görünür paket', {count: number(edge.packet_count)})} · {transport.isPending ? t('Yükleniyor') : t(transportHint(transport.data))}</p>
      <div className="chips">
        <Button aria-pressed={table === 'packets'} onClick={() => {setTable('packets'); setColumns({})}}>{t('Paketlerini göster')}</Button>
        <Button aria-pressed={table === 'flows'} onClick={() => {setTable('flows'); setColumns({})}}>{t('Akışlarını göster')}</Button>
        <Button disabled={saving} onClick={() => void saveEdge()}>{t('Bağlantı PCAPNG dosyasını indir')}</Button>
      </div>
      {exportError && <p className="form-error" role="alert">{t(exportError)}</p>}
      <TrafficTable key={table} tab={table} session={session} filter="" hidden={hidden} protocol={protocol}
        edge={pair} alertView="active" columnFilters={columns} changeColumnFilters={setColumns}
        scopeControls={null} select={selectTraffic} activeId={activeTrafficId}/>
    </section>}
    {deviceId !== undefined && !!query.data?.edges.length && <section className="device-graph-neighbors" aria-label={t('Doğrudan bağlantılar')}>
      <h2>{t('Doğrudan bağlantılar')}</h2>
      <ul>{query.data.edges.map(({data}) => {
        const neighbor = data.source === String(deviceId) ? data.target : data.source
        const label = query.data?.nodes.find(node => node.data.id === neighbor)?.data.label ?? neighbor
        return <li key={data.id} className="stateful-row" data-detail={viewed?.has(Number(neighbor)) || undefined}>
          <button type="button" onClick={() => select(Number(neighbor))}>{label}</button>
          <span>{data.protocols.join(', ')}</span><span>{t('{count} paket', {count: number(data.packet_count)})}</span>
        </li>
      })}</ul>
    </section>}
  </section>
}
