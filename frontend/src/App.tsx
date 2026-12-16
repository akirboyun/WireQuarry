import {ClassificationMeter} from './ClassificationMeter'
import {lazy, Suspense, useCallback, useEffect, useRef, useState} from 'react'
import {useMutation, useQuery, useQueryClient} from '@tanstack/react-query'
import {
  Activity, ChevronDown, CircleHelp, Compass, Database, Download, FileUp, Filter,
  ListTree, Menu, Moon, Search, Radio, RefreshCw, ShieldAlert, Sun, Tags, UploadCloud, X,
} from 'lucide-react'
import {api, captureTimeZone, csrfHeader, download, hostlistKey, json, path, root, requestLibraryUpdate, type Alert, type AlertAction, type AlertView, type ColumnFilters, type Device, type DeviceProfile, type HostlistStatus, type WebClassificationStatus, type Mode, type Page, type Progress, type Reanalysis, type Rule, type SensitiveRecord, type Session, type Severity, type Summary, type WebMatchType} from './api'
import {AccountControls, captureViewKey, type Account} from './Accounts'
import {useLanguage} from './i18n'
import LanguageSelector from './LanguageSelector'
import type {AdminGuidePage, GuidePage, WorkbenchGuidePage} from './pageTours'
import AlertDetail, {type AlarmPacketScope} from './AlertDetail'
import {ProtocolFilter} from './ColumnFilterBar'
import DeviceMultiFilter, {deviceScope, type DeviceSelection} from './DeviceMultiFilter'
import HttpFacetFilter, {type WebFilterSelection} from './HttpFacetFilter'
import SavedFilters from "./SavedFilters"
import DeviceRail from './DeviceRail'
import Details, {type Detail} from './Details'
import DeviceTypesPage from './DeviceTypesPage'
import {trafficDetailScope, useDetailRows} from './DetailRows'
import type {DomainDetailsState} from './DomainDetailsPage'
import {ChoiceFilter, TextFilter, choicesOf, compactChoice, type FilterValue} from './FilterPicker'
import TrafficTable, {type DataTab} from './TrafficTable'
import {alertStatusNames, colorFor, modeNames, nameOf, severityNames} from './format'
import {useSensitiveScan, type SensitiveFindingFilter} from './sensitiveData'
import {Button, Dialog, Loading, Placeholder} from './ui'
import {webCategoryNames, webMatchNames} from './WebMatches'
import WorkspaceNavigation, {navigationLabel, workspacePageFromHash, workspacePaths, type NavigationPage} from './WorkspaceNavigation'

const Dashboard = lazy(() => import('./Dashboard'))
const AnalysisWorkbench = lazy(() => import('./AnalysisWorkbench').then(module => ({default: module.AnalysisWorkbench})))
const NetworkReview = lazy(() => import('./NetworkReview').then(module => ({default: module.NetworkReview})))
const Graph = lazy(() => import('./Graph'))
const AlertRulesPage = lazy(() => import('./AlertRulesPage'))
const CapturesPage = lazy(() => import('./CapturesPage'))
const DomainGraph = lazy(() => import('./DomainGraph'))
const DomainDetailsPage = lazy(() => import('./DomainDetailsPage'))
const InvestigationsPage = lazy(() => import('./InvestigationsPage'))
const SensitiveFindingsPage = lazy(() => import('./SensitiveFindingsPage'))
const CaptureRulesPage = lazy(() => import('./CaptureRulesPage'))
const AdministrationPage = lazy(() => import('./AdministrationPage'))
const IoTReview = lazy(() => import('./IoTReview'))
const IntroTour = lazy(() => import('./IntroTour'))

type Tab = NavigationPage | 'domain-graph' | 'domain-detail' | 'investigations'
type HttpListState = {
  hasSensitiveFindings?: boolean;
  protocol?: FilterValue; flagged: boolean; webMatch?: FilterValue<WebMatchType>; webCategory?: FilterValue;
  httpServers?: WebFilterSelection; httpMethods?: WebFilterSelection;
  devices: DeviceSelection; search: string; filter: string; columns: ColumnFilters; page: number;
}
export type SavedFilter = {
  id?: string; captureId?: number; severity?: FilterValue<Severity>; alertView?: FilterValue<AlertView>; flagged?: boolean;
  httpServers?: WebFilterSelection; httpMethods?: WebFilterSelection;
  flowRisk?: FilterValue<Severity>; hasSensitiveFindings?: boolean;
  name: string; query: string; protocol?: FilterValue; hidden: boolean; tab?: DataTab; columns?: ColumnFilters; deviceId?: number; flowId?: number;
  webMatch?: FilterValue<WebMatchType>; webCategory?: FilterValue; trafficDevices?: DeviceSelection;
}
const administrationHash = '#kullanici-yonetimi'
const descriptions: Partial<Record<Tab, string>> = {
  devices: 'Yakalamada görülen cihazları, adreslerini ve trafiğini inceleyin.',
  packets: 'Yakalama paketlerini kaynak, hedef ve protokole göre inceleyin.',
  flows: 'Çift yönlü akışların uç noktalarını ve risk seviyelerini inceleyin.',
  graph: 'Cihazlar arasındaki trafiği keşfetmek için bir düğüm seçin.',
  http: 'HTTP işlemlerini ve TLS ClientHello sunucu adlarını inceleyin.',
  alerts: 'Pasif trafik analizinin ürettiği risk sinyallerini inceleyin.',
  protocol: 'Seçilen protokolün paketlerini ve başlık bilgilerini inceleyin.',
}
const isWorkspacePage = (tab: Tab) => tab === 'network-review' || tab === 'analytics'

const deviceFilterTitles: Partial<Record<Tab, string>> = {
  packets: 'Paket listesi için cihaz seç', flows: 'Akışlar için cihaz seç',
  http: 'HTTP / HTTPS için cihaz seç', alerts: 'Alarmlar için cihaz seç', protocol: 'Protokol detayı için cihaz seç',
}
const hasDeviceFilter = (tab: Tab) => Boolean(deviceFilterTitles[tab])
const isHttpView = (tab: Tab) => tab === 'http' || tab === 'domain-detail' || tab === 'domain-graph'
const catalogHashes = {alerts: '#alarm-kurallari', devices: '#cihaz-turleri', 'sensitive-data': '#yakalama-kurallari'} as const
type Catalog = keyof typeof catalogHashes

function catalogFromHash(): Catalog | undefined {
  return (Object.keys(catalogHashes) as Catalog[]).find(key => window.location.hash === catalogHashes[key])
}

const reanalysisKey = (session: number) => ['session', session, 'reanalysis']
const isReanalysing = (job?: Reanalysis | null) => job?.status === 'queued' || job?.status === 'running' || job?.status === 'merging'
const initialDomainDetails: DomainDetailsState = {mode: 'packets', devices: [], filters: {packets: {columns: {}}, http: {columns: {}}}}

function takeLegacyFilters(): SavedFilter[] {
  try {
    const stored = localStorage.getItem('packetlens.filters')
    localStorage.removeItem('packetlens.filters')
    const parsed = JSON.parse(stored ?? '[]')
    return Array.isArray(parsed) ? parsed.slice(0, 100) : []
  } catch {return []}
}

let legacyFilters = takeLegacyFilters()

export default function App({account, accountChanged}: {account: Account; accountChanged: (account: Account | null) => void}) {
  const admin = account.role === 'admin'
  const currentCatalog = () => admin ? catalogFromHash() : undefined
  const sessionKey = `wirequarry.session.${account.id}`
  const tourKey = `wirequarry.tour.v3.${account.id}`
  const [tourDismissed, setTourDismissed] = useState(() => localStorage.getItem(tourKey) === 'seen')
  const [openGuide, setOpenGuide] = useState<GuidePage>()
  const [adminGuide, setAdminGuide] = useState<AdminGuidePage>('administration')
  const [workbenchGuide, setWorkbenchGuide] = useState<WorkbenchGuidePage>('analytics')
  const [investigationGuide, setInvestigationGuide] = useState<'investigations' | 'cases'>('investigations')
  const [alarmRulesGuide, setAlarmRulesGuide] = useState<'alarm-rules' | 'alarm-rule-editor'>('alarm-rules')
  const {language, t, number} = useLanguage()
  const qc = useQueryClient()
  const [sessionId, setSessionId] = useState(() => Number(sessionStorage.getItem(sessionKey) ?? sessionStorage.getItem(`packetlens.session.${account.id}`)) || 0)
  const lastTab=sessionKey+'.tab'
  const savedTab=sessionStorage.getItem(lastTab) as Tab|null
  const resume=savedTab && (savedTab==='investigations'||(savedTab!=='administration'&&navigationLabel(savedTab)))
  const [tab, setTab] = useState<Tab>(() => admin && window.location.hash === administrationHash ? 'administration' :
    workspacePageFromHash(window.location.hash) ?? currentCatalog() ?? (resume && savedTab ? savedTab : 'dashboard'))
  useEffect(()=>{
    sessionStorage.setItem(lastTab,tab==='domain-detail'||tab==='domain-graph'?'http':tab)
  },[lastTab,tab])
  const administration = tab === 'administration'
  const workspacePage = isWorkspacePage(tab)
  const activeTab = useRef(tab)
  activeTab.current = tab
  const domainDetail = tab === 'domain-detail'
  const activeNavTab = tab === 'investigations' ? 'captures' : tab === 'domain-graph' || domainDetail ? 'http' : tab
  const [openCatalog, setOpenCatalog] = useState(currentCatalog)
  const [search, setSearch] = useState('')
  const [filter, setFilter] = useState('')
  const [columnFilters, setColumnFilters] = useState<ColumnFilters>({})
  const [iotOpen, setIoTOpen] = useState(false)
  const [hidden, setHidden] = useState(false)
  const [protocol, setProtocol] = useState<FilterValue>()
  const [severity, setSeverity] = useState<FilterValue<Severity>>()
  const [flowRisk, setFlowRisk] = useState<FilterValue<Severity>>()
  const [hasSensitiveFindings, setHasSensitiveFindings] = useState<boolean>()
  const [alertView, setAlertView] = useState<FilterValue<AlertView>>('active')
  const [flagged, setFlagged] = useState(false)
  const [webMatch, setWebMatch] = useState<FilterValue<WebMatchType>>()
  const [webCategory, setWebCategory] = useState<FilterValue>()
  const [httpServers, setHttpServers] = useState<WebFilterSelection>()
  const [httpMethods, setHttpMethods] = useState<WebFilterSelection>()
  const [domain, setDomain] = useState<string>()
  const [domainDetails, setDomainDetails] = useState(initialDomainDetails)
  const httpList = useRef<HttpListState | undefined>(undefined)
  const [httpPage, setHttpPage] = useState(1)
  const [tableVisit, setTableVisit] = useState(0)
  const [flowId, setFlowId] = useState<number>()
  const [trafficDevices, setTrafficDevices] = useState<DeviceSelection>([])
  const deviceFilterTitle = deviceFilterTitles[tab]
  const trafficScope = deviceScope(deviceFilterTitle ? trafficDevices : undefined)
  const [graphDevice, setGraphDevice] = useState<Pick<Device, 'id'> & {label: string}>()
  const [graphDevices, setGraphDevices] = useState<DeviceSelection>([])
  const [graphPair, setGraphPair] = useState<[number, number]>()
  const [selection, setSelection] = useState<Detail>()
  const [viewedFinding, setViewedFinding] = useState<SensitiveRecord>()
  const [sensitiveFilter, setSensitiveFilter] = useState<SensitiveFindingFilter>()
  const [alertDetail, setAlertDetail] = useState<Alert>()
  const [alarmPacketSearch, setAlarmPacketSearch] = useState('')
  const [alarmPacketScope, setAlarmPacketScope] = useState<AlarmPacketScope>()
  const [drawer, setDrawer] = useState<'devices' | 'protocols' | 'filters'>('devices')
  const [dialog, setDialog] = useState<'import' | 'export' | 'help'>()
  const [light, setLight] = useState(() => (localStorage.getItem('wirequarry.theme') ?? localStorage.getItem('packetlens.theme')) === 'light')
  const [mobile, setMobile] = useState(false)
  const mobileMenuButton = useRef<HTMLButtonElement>(null)
  const sidebar = useRef<HTMLElement>(null)
  const mobileWasOpen = useRef(false)
  useEffect(() => {
    if (!mobile) {
      if (mobileWasOpen.current) mobileMenuButton.current?.focus()
      mobileWasOpen.current = false
      return
    }
    mobileWasOpen.current = true
    sidebar.current?.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]')?.focus()
    const desktop = window.matchMedia('(min-width: 861px)')
    const dismissOnDesktop = () => {if (desktop.matches) setMobile(false)}
    desktop.addEventListener('change', dismissOnDesktop)
    return () => desktop.removeEventListener('change', dismissOnDesktop)
  }, [mobile])
  const [captureSearch, setCaptureSearch] = useState<string>()
  useEffect(() => {
    if (captureSearch === undefined) return
    function dismiss(e: PointerEvent) {
      if (!(e.target as Element).closest('.session-control')) setCaptureSearch(undefined)
    }
    document.addEventListener('pointerdown', dismiss)
    return () => document.removeEventListener('pointerdown', dismiss)
  }, [captureSearch])
  const [progress, setProgress] = useState<Progress>()
  const [notice, setNotice] = useState('')
  const demoStarted = useRef(false)
  const demoAutostarted = useRef(false)
  const maskedHexVisit = useRef(0)

  const savedFilterKey = ['saved-filters', account.id]
  const savedQuery = useQuery({
    queryKey: savedFilterKey,
    queryFn: async ({signal}) => {
      const stored = await api<SavedFilter[]>('/auth/filters', {signal})
      if (!admin || !legacyFilters.length) return stored
      const merged = [...stored, ...legacyFilters.filter(value => !stored.some(item => item.name === value.name))].slice(0, 100)
      let updated = stored
      for (const value of merged.slice(stored.length)) {
        updated = await api<SavedFilter[]>('/auth/filters', {...json({value}, 'PATCH'), signal})
      }
      legacyFilters = []
      return updated
    },
  })
  const saved = savedQuery.data ?? []
  const sessions = useQuery({queryKey: ['sessions'], queryFn: () => api<{sessions: Session[]; sample_available: boolean; has_own_capture: boolean; tour_seen: boolean}>('/workspace')})
  const captures = sessions.data?.sessions ?? []
  const allowDemo = sessions.data?.sample_available === true
  const active = captures.find(s => s.id === sessionId) ?? captures.find(s => s.status === 'ready' || s.status === 'importing') ?? captures[0]
  const sid = active?.id ?? 0
  const isReady = active?.status === 'ready'
  const guidePage: GuidePage = openCatalog === 'devices' ? 'device-types' : openCatalog === 'alerts' ? alarmRulesGuide :
    openCatalog === 'sensitive-data' ? 'capture-rules' : selection && selection.kind !== 'alert' ? `${selection.kind}-detail` :
    alertDetail ? 'alert-detail' : tab === 'administration' ? adminGuide :
    tab === 'analytics' ? workbenchGuide : tab === 'investigations' ? investigationGuide :
    tab === 'graph' && graphDevice ? 'device-graph' : tab
  const activeGuide = !isReady && tab !== 'captures' && tab !== 'administration' && tab !== 'investigations' ? 'empty-capture' : guidePage
  const TourIcon = activeGuide.endsWith('-detail') ? CircleHelp : Compass
  const inviteTour = !!sessions.data && !sessions.data.tour_seen && !tourDismissed

  useEffect(() => {
    setOpenGuide(current => current === activeGuide ? current : undefined)
  }, [activeGuide])

  function rememberWelcome() {
    setTourDismissed(true)
    localStorage.setItem(tourKey, 'seen')
    void api('/workspace/tour', {method: 'POST'}).then(() => qc.invalidateQueries({queryKey: ['sessions']}),
      () => setNotice('Tur tercihi yalnızca bu tarayıcıya kaydedildi.'))
  }

  function startPageTour() {
    if (inviteTour) rememberWelcome()
    setOpenGuide(activeGuide)
  }
  const {markDetail: markDeviceDetail} = useDetailRows(trafficDetailScope(sid, 'devices'))
  useSensitiveScan(sid, isReady && ['flows', 'packets', 'protocol', 'http', 'domain-detail', 'alerts', 'graph', 'network-review'].includes(tab))
  const summary = useQuery({
    queryKey: ['session', sid, 'summary', hidden], enabled: isReady,
    queryFn: ({signal}) => api<Summary>(path(sid, 'summary', {include_hidden: hidden}), {signal}),
  })
  const rules = useQuery({
    queryKey: ['session', sid, 'rules'], enabled: isReady,
    queryFn: ({signal}) => api<Rule[]>(path(sid, 'protocol-rules'), {signal}),
  })
  const reanalysis = useQuery({
    queryKey: reanalysisKey(sid), enabled: isReady && tab === 'alerts',
    queryFn: ({signal}) => api<Reanalysis | null>(path(sid, 'alerts/reanalysis'), {signal}),
    refetchInterval: query => isReanalysing(query.state.data) ? 750 : false,
    retry: false,
  })
  const reanalysisJob = reanalysis.data
  const hostlists = useQuery({queryKey: hostlistKey, enabled: admin,
    queryFn: ({signal}) => api<HostlistStatus>('/libraries/hostlists', {signal}),
    refetchInterval: query => query.state.data?.phase === 'idle' ? 3000 : 800,
  })
  const library = admin ? hostlists.data : undefined
  const sessionClassification = useQuery({
    queryKey: ['session', sid, 'web-classification'], enabled: !admin && isReady,
    queryFn: ({signal}) => api<WebClassificationStatus>(path(sid, 'web-classification'), {signal}),
    refetchInterval: query => query.state.data?.classification ? 800 : 3000,
  })
  const activeProgress = admin ? (library?.phase === 'classifying' && library.classification) : sessionClassification.data?.classification
  const revision = admin ? library?.web_revision : sessionClassification.data?.revision
  const updateLibrary = useMutation({
    mutationFn: () => requestLibraryUpdate(sid),
    onSettled: () => qc.invalidateQueries({queryKey: hostlistKey}),
  })
  const updatingLibrary = Boolean(updateLibrary.isPending || (library && (library.phase !== 'idle' || library.queued)))
  const libraryActivity = library?.phase === 'scanning' ? 'DNS sorguları taranıyor…' :
    library?.phase === 'counting' ? 'Paketlerdeki alan adları sayılıyor…' :
    library?.phase === 'classifying' ? 'HTTP/HTTPS kayıtları eşleştiriliyor…' : 'Kütüphaneler güncelleniyor…'
  const checkedAt = [library?.checked_at, library?.web_checked_at, library?.categories_checked_at, library?.ut1_checked_at, library?.v2fly_checked_at, library?.curlie_checked_at]
    .filter((date): date is string => !!date).sort().at(-1)
  const lastLibraryUpdate = checkedAt ? new Date(checkedAt).toLocaleString(language === 'tr' ? 'tr-TR' : 'en-US') : undefined
  const rescan = useMutation({
    mutationFn: (session: number) => api<Reanalysis>(path(session, 'alerts/reanalysis'), {method: 'POST'}),
    onMutate: session => qc.cancelQueries({queryKey: reanalysisKey(session)}),
    onSuccess: job => qc.setQueryData(reanalysisKey(job.session_id), job),
    onError: (error, session) => {
      void qc.invalidateQueries({queryKey: reanalysisKey(session)})
      if (session === sid) setNotice(error.message)
    },
  })
  const refreshAlerts = useCallback(async () => {
    await qc.invalidateQueries({predicate: ({queryKey}) => queryKey[0] === 'session' &&
      (queryKey[2] === 'summary' || queryKey[2] === 'devices' ||
        (queryKey[2] === 'grid' && (queryKey[3] === 'alerts' || queryKey[3] === 'devices')))})
  }, [qc])
  useEffect(() => {
    if (reanalysisJob?.status === 'completed') void refreshAlerts()
  }, [reanalysisJob?.run_id, reanalysisJob?.status, refreshAlerts])
  useEffect(() => {
    if (library?.finished && library.added_alerts) void refreshAlerts()
  }, [library?.finished, library?.added_alerts, refreshAlerts])
  useEffect(() => {
    if (revision != null) void qc.invalidateQueries({predicate: ({queryKey}) => queryKey[0] === 'session' && (admin || queryKey[1] === sid) &&
      (['http-detail', 'summary', 'domain-devices'].includes(String(queryKey[2])) || (queryKey[2] === 'grid' && queryKey[3] === 'http'))})
  }, [revision, admin, sid, qc])

  useEffect(() => {
    document.documentElement.dataset.theme = light ? 'light' : 'dark'
    localStorage.setItem('wirequarry.theme', light ? 'light' : 'dark')
  }, [light])
  useEffect(() => {
    function syncRoute() {
      if (admin && window.location.hash === administrationHash) {
        activeTab.current = 'administration'
        setOpenCatalog(undefined)
        setTab('administration')
        setSelection(undefined)
        setAlertDetail(undefined)
        return
      }
      const open = admin ? catalogFromHash() : undefined
      setOpenCatalog(open)
      const workspace = workspacePageFromHash(window.location.hash)
      if (workspace || (isWorkspacePage(activeTab.current) && !open)) {
        const next = workspace ?? 'dashboard'
        activeTab.current = next
        setTab(next)
        setSelection(undefined)
        setAlertDetail(undefined)
        setSearch(''); setFilter('')
        setMobile(false)
        return
      }
      if (open) {
        setTab(open)
        setSelection(undefined)
        setAlertDetail(undefined)
      }
    }
    window.addEventListener('hashchange', syncRoute)
    return () => window.removeEventListener('hashchange', syncRoute)
  }, [admin])

  useEffect(() => {
    if (active?.status !== 'importing') return
    let stream: EventSource | undefined
    let cancelled = false
    const handler = (event: MessageEvent<string>) => {
      if (cancelled) return
      const data: Progress = JSON.parse(event.data)
      setProgress(data)
      if (data.status !== 'importing') {
        stream?.close()
        void qc.invalidateQueries({queryKey: ['sessions']})
      }
    }
    const scheme = location.protocol === 'https:' ? 'wss:' : 'ws:'
    const ws = new WebSocket(`${scheme}//${location.host}${root}${path(sid, 'progress/ws')}`)
    ws.onmessage = handler
    ws.onclose = () => {
      if (cancelled) return
      stream = new EventSource(root + path(sid, 'progress'))
      stream.onmessage = handler
    }
    return () => {cancelled = true; ws.close(); stream?.close()}
  }, [active?.status, sid, qc])

  useEffect(() => {
    function onKey(event: KeyboardEvent) {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        document.getElementById('global-search')?.click()
      }
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [])

  function switchSession(id: number, next: Tab = 'dashboard') {
    setSessionId(id)
    sessionStorage.setItem(sessionKey, String(id))
    setProgress(undefined); setNotice(''); setHidden(false); setSearch(''); setFilter('')
    navigate(next)
  }

  async function demo(automatic = false) {
    if (!allowDemo || demoStarted.current) return
    demoStarted.current = true
    try {
      const item = await api<{session_id: number}>('/sessions/demo', {method: 'POST'})
      if (!automatic && activeTab.current !== 'administration') {
        switchSession(item.session_id, isWorkspacePage(activeTab.current) ? activeTab.current : 'dashboard')
        setDialog(undefined)
      }
      await qc.invalidateQueries({queryKey: ['sessions']})
    } catch (e) {setNotice((e as Error).message); void qc.invalidateQueries({queryKey: ['sessions']})}
    finally {demoStarted.current = false}
  }

  useEffect(() => {
    if (sessions.data && !sessions.data.has_own_capture && allowDemo && !demoAutostarted.current && !captures.some(item => item.is_demo)) {
      demoAutostarted.current = true
      void demo(true)
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sessions.data, administration])

  function showCatalog(target: Catalog) {
    if (!admin) return
    setSelection(undefined)
    setAlarmRulesGuide('alarm-rules')
    window.history.pushState({...window.history.state, wirequarryCatalog: target}, '', catalogHashes[target])
    setOpenCatalog(target)
  }

  function closeCatalog() {
    setOpenCatalog(undefined)
    const target = catalogFromHash()
    if (!target) return
    if (window.history.state?.wirequarryCatalog === target) window.history.back()
    else window.history.replaceState(window.history.state, '', window.location.pathname + window.location.search)
  }

  function navigate(next: Tab) {
    if (next === 'administration' && !admin) return
    activeTab.current = next
    if (next === 'analytics' && tab !== 'analytics') setWorkbenchGuide('analytics')
    if (next === 'investigations' && tab !== 'investigations') setInvestigationGuide('investigations')
    const returningToHttp = next === 'http' && tab !== 'http' && isHttpView(tab)
    const list = returningToHttp ? httpList.current : undefined
    if (!isHttpView(next) || (next === 'http' && !returningToHttp)) {
      httpList.current = undefined
      setDomain(undefined)
      setDomainDetails(initialDomainDetails)
    }
    if (next === 'administration') {
      setOpenCatalog(undefined)
      if (!administration) setAdminGuide('administration')
      window.history.replaceState(null, '', administrationHash)
    } else if (next === 'network-review' || next === 'analytics') {
      setOpenCatalog(undefined)
      window.history.replaceState(null, '', workspacePaths[next])
    } else if (window.location.hash === administrationHash || workspacePageFromHash(window.location.hash)) {
      window.history.replaceState(null, '', window.location.pathname + window.location.search)
    } else if (openCatalog) closeCatalog()

    setTab(next); setProtocol(list?.protocol); setSeverity(undefined); setAlertView('active'); setFlagged(list?.flagged ?? false)
    setFlowRisk(undefined); setHasSensitiveFindings(list?.hasSensitiveFindings)
    setFlowId(undefined); setWebMatch(list?.webMatch); setWebCategory(list?.webCategory)
    setHttpPage(list?.page ?? 1); setTableVisit(value => value + 1)
    if (list) {
      setTrafficDevices(list.devices)
      setSearch(list.search)
      setFilter(list.filter)
    } else if (!hasDeviceFilter(tab) || !hasDeviceFilter(next)) setTrafficDevices([])
    if (next === 'dashboard' || isWorkspacePage(next)) {setSearch(''); setFilter('')}
    setColumnFilters(list?.columns ?? {}); setSelection(undefined); setViewedFinding(undefined); setMobile(false)
    setSensitiveFilter(undefined)
    setHttpServers(list?.httpServers)
    setHttpMethods(list?.httpMethods)
    setAlertDetail(undefined)
    setGraphDevice(undefined)
    setGraphDevices([])
    setGraphPair(undefined)
  }

  async function packetHidden() {
    setSelection(undefined)
    await Promise.all([qc.invalidateQueries({queryKey: ['session', sid]}), qc.invalidateQueries({queryKey: ['captures']})])
  }

  function selectRecord(record?: Detail) {
    if (!record) {setSelection(undefined); return}
    if (record.kind !== 'alert') {
      if (record.kind === 'device') markDeviceDetail(record.item.id)
      setSelection(record)
      return
    }
    setSelection(undefined)
    setAlarmPacketSearch('')
    setAlarmPacketScope(undefined)
    setAlertDetail(record.item)
  }

  function openProtocol(value: string) {
    navigate('protocol')
    setProtocol(value)
  }

  function openDomainView(next: 'domain-detail' | 'domain-graph', name: string) {
    if (tab === 'http') {
      httpList.current = {protocol, hasSensitiveFindings, flagged, webMatch, webCategory, httpServers, httpMethods,
        devices: trafficDevices, search, filter, columns: columnFilters, page: httpPage}
    }
    navigate(next)
    if (name !== domain) setDomainDetails(initialDomainDetails)
    setDomain(name)
    if (next === 'domain-detail') {setSearch(''); setFilter('')}
  }

  async function changeRule(rule: Rule, mode: Mode) {
    setNotice('')
    setSelection(undefined)
    try {
      await api(path(sid, 'protocol-rules'), json({protocol: rule.protocol, mode, reason: rule.reason}, 'PUT'))
      const scope = {queryKey: ['session', sid]}
      await qc.cancelQueries(scope)
      await qc.invalidateQueries(scope)
    } catch (e) {setNotice((e as Error).message)}
  }

  async function updateAlert(alert: Alert, action: AlertAction | 'view') {
    const updated = await api<Alert>(path(sid, `alerts/${alert.id}`, {include_hidden: hidden}), json({action}, 'PATCH'))
    setAlertDetail(current => current?.id === alert.id ? updated : current)
    if (action === 'view' && updated.status === 'viewed') {
      const queryKey = ['session', sid, 'grid', 'alerts'] as const
      qc.setQueriesData<Page<Alert>>({queryKey, predicate: query => !query.meta?.viewChangesScope},
        page => page && {...page, items: page.items.map(item => item.id === updated.id ? updated : item)})
      await Promise.all([
        qc.invalidateQueries({queryKey, predicate: query => Boolean(query.meta?.viewChangesScope)}),
        qc.invalidateQueries({queryKey: ['session', sid, 'summary']}),
      ])
      return
    }
    await refreshAlerts()
  }

  async function updateDevice(device: Device, profile: DeviceProfile) {
    await api<DeviceProfile>(path(sid, `devices/${device.id}`), json(profile, 'PATCH'))
    await refreshDevices()
  }

  async function refreshDevices() {
    await qc.invalidateQueries({predicate: ({queryKey}) => queryKey[0] === 'session' &&
      (['devices', 'summary', 'graph', 'flow-detail', 'packet-count', 'packet'].includes(String(queryKey[2])) ||
        queryKey[2] === 'sensitive-data' ||
        (queryKey[2] === 'grid' && ['devices', 'packets', 'flows', 'protocol'].includes(String(queryKey[3]))))})
  }

  function selectDevice(id: number) {
    selectRecord({kind: 'device', item: {id}})
    setMobile(false)
  }

  function renderDetails(record: Exclude<Detail, {kind: 'alert'}>, close: () => void, embedded = false) {
    return <Details
      key={`${sid}:${record.kind}:${record.item.id}:${record.kind === 'packet' ? record.maskedHex?.visit ?? '' : ''}`}
      selection={record} session={sid} hidden={hidden} close={close} embedded={embedded}
      deviceProtocol={tab === 'devices' ? activeProtocol : undefined}
      openFlow={alertDetail && record.kind === 'packet' ? undefined : id => {
        navigate('packets'); setSearch(''); setFilter(''); setTrafficDevices([]); setFlowId(id)
      }}
      openDevice={(id, target) => {
        navigate(target); setSearch(''); setFilter(''); setTrafficDevices([{id}])
        if (tab === 'devices') setProtocol(activeProtocol)
      }} openGraph={device => {
        navigate('graph'); setSearch(''); setFilter('')
        setGraphDevice({id: device.id, label: nameOf(device)})
      }} openDomainGraph={name => openDomainView('domain-graph', name)}
      packetHidden={embedded ? async () => {close(); await packetHidden()} : packetHidden}
      updateDevice={updateDevice} onHexShown={tab === 'sensitive-data' ? setViewedFinding : undefined}/>
  }

  const activeProtocol = tab === 'http' ? compactChoice(choicesOf(protocol).filter(item => item === 'HTTP' || item === 'HTTPS')) : protocol
  const progressInfo = progress?.session_id === sid ? progress : undefined
  const sample = Boolean(active?.is_demo)
  const severityTotal = summary.data ? Object.values(summary.data.alerts).reduce((n, count) => n + count, 0) : 0

  const protocols = tab === 'http' ? ['HTTP', 'HTTPS'] : summary.data?.protocols.map(item => item.protocol) ?? []
  for (const item of choicesOf(activeProtocol)) if (!protocols.includes(item)) protocols.push(item)

  const alertStatuses = Object.keys(alertStatusNames) as (keyof typeof alertStatusNames)[]
  const selectedAlertViews: FilterValue<AlertView> | undefined = alertView === 'active' ? undefined
    : alertView === 'all' ? alertStatuses : alertView === 'open' ? ['new', 'viewed', 'in_review'] : alertView
  const searchInput = alertDetail ? alarmPacketSearch : search
  const saveTable: DataTab = alertDetail || !['devices','packets','flows','http','alerts','protocol'].includes(tab)
    ? 'packets' : tab as DataTab
  const currentFilter: SavedFilter = {
    name: '', hidden, tab: saveTable,
    ...(alertDetail ? {query: alarmPacketSearch, protocol: alarmPacketScope?.protocol, columns: alarmPacketScope?.columnFilters,
      trafficDevices: alarmPacketScope?.trafficDevices, flowId: alertDetail.flow_id} :
      {query: search, protocol: activeProtocol, columns: columnFilters, flowId, trafficDevices: deviceFilterTitle ? trafficDevices : undefined}),
    ...(saveTable === 'alerts' ? {severity, alertView} : {}),
    ...(saveTable === 'http' ? {flagged, hasSensitiveFindings, webMatch, webCategory, httpServers, httpMethods} : {}),
    ...(saveTable === 'flows' ? {flowRisk, hasSensitiveFindings} : {}),
    ...(tab === 'packets' || tab === 'protocol' ? {hasSensitiveFindings} : {}),
  }
  const summaryItems = [
    search, ...choicesOf(activeProtocol), ...Object.values(columnFilters), ...choicesOf(severity).map(v => t(severityNames[v])),
    ...alertStatuses.filter(v => choicesOf(selectedAlertViews).includes(v)).map(v => t(alertStatusNames[v])), ...choicesOf(flowRisk).map(v => t(severityNames[v])),
    ...choicesOf(webMatch).map(v => t(webMatchNames[v])), ...choicesOf(webCategory).map(v => t(webCategoryNames[v])),
    flagged && t('Yalnızca şüpheli URL'), hidden && t('Gizli trafiği göster'), flowId && '#' + flowId,
    hasSensitiveFindings !== undefined && t(hasSensitiveFindings ? 'Hassas veri var' : 'Hassas veri yok'),
    ...[httpMethods,httpServers].flatMap(value => Array.isArray(value) ? value : value?.excluded.map(item => '− ' + item) ?? []),
    ...(Array.isArray(trafficDevices) ? trafficDevices.map(v => v.label ?? '#' + v.id) :
      trafficDevices === 'all' ? [t('Tüm cihazlar seçili')] : trafficDevices.excluded.map(v => '− ' + (v.label ?? '#' + v.id))),
  ].filter(Boolean)
  const resetFilters = () => {
    navigate(tab)
    setTrafficDevices([])
    setHidden(false)
    setSearch('')
    setFilter('')
  }
  const scopeControls = <>
    {deviceFilterTitle && <DeviceMultiFilter session={sid} hidden={hidden} selected={trafficDevices}
      title={deviceFilterTitle} hint="Seçilen cihazlardan herhangi birinin kaynak veya hedef olduğu kayıtlar gösterilir."
      change={devices => {setTrafficDevices(devices); setSelection(undefined)}}/>}
    <ProtocolFilter protocols={protocols} value={activeProtocol}
      change={value => {
        setProtocol(value); setSelection(undefined)
        if (tab === 'http' && value === 'HTTPS') setWebMatch(current => compactChoice(choicesOf(current).filter(item => item !== 'request')))
      }}/>
    {tab === 'alerts' && <ChoiceFilter label="Önem filtresi" value={severity}
      options={(Object.keys(severityNames) as Severity[]).map(value => ({value, label: t(severityNames[value])}))}
      change={value => {setSeverity(value); setSelection(undefined)}}/>}
    {tab === 'flows' &&
      <ChoiceFilter label="Risk düzeyi" value={flowRisk}
        options={(Object.keys(severityNames) as Severity[]).map(value => ({value, label: t(severityNames[value])}))}
        change={value => {
          setFlowRisk(value)
          setSelection(undefined)
          if (columnFilters.risk_level) {
            const next = {...columnFilters}
            delete next.risk_level
            setColumnFilters(next)
          }
        }}/>}
    {(tab === 'flows' || tab === 'packets' || tab === 'protocol' || tab === 'http') &&
      <ChoiceFilter id={tab === 'http' ? 'http-findings-filter' : undefined} label="Hassas veri" single value={hasSensitiveFindings === undefined ? undefined : hasSensitiveFindings ? 'with' : 'without'}
        options={[{value: 'with', label: t('Bulgu var')}, {value: 'without', label: t('Bulgu yok')}]}
        change={value => {setHasSensitiveFindings(value === undefined ? undefined : value === 'with'); setSelection(undefined)}}/>}
    {tab === 'http' && <>
      <HttpFacetFilter facet="server" session={sid} hidden={hidden} protocol={activeProtocol} devices={trafficDevices}
        selected={httpServers} change={value => {setHttpServers(value); setSelection(undefined)}}/>
      <HttpFacetFilter facet="method" session={sid} hidden={hidden} protocol={activeProtocol} devices={trafficDevices}
        selected={httpMethods} change={value => {setHttpMethods(value); setSelection(undefined)}}/>
      <ChoiceFilter label="Web eşleşme filtresi" value={webMatch}
        options={(Object.keys(webMatchNames) as WebMatchType[]).filter(value => activeProtocol !== 'HTTPS' || value !== 'request')
          .map(value => ({value, label: t(webMatchNames[value])}))}
        change={value => {setWebMatch(value); setSelection(undefined)}}/>
      <ChoiceFilter label="Web kategorisi" value={webCategory}
        options={Object.entries(webCategoryNames).map(([value, label]) => ({value, label: t(label)}))}
        change={value => {setWebCategory(value); setSelection(undefined)}}/>
      <ChoiceFilter label="URL durumu" value={flagged ? 'flagged' : undefined} single
        options={[{value: 'flagged', label: t('Yalnızca şüpheli URL')}]}
        change={value => {setFlagged(value === 'flagged'); setSelection(undefined)}}/>
    </>}
    {tab === 'alerts' && <ChoiceFilter label="Alarm durumu" value={selectedAlertViews}
      options={alertStatuses.map(value => ({value, label: t(alertStatusNames[value])}))}
      change={value => {setAlertView(value ?? 'active'); setSelection(undefined)}}/>}
    {!!flowId && <TextFilter label={t('Akış #{id}', {id: flowId})} type="number" min={1} value={String(flowId)}
      change={value => {setFlowId(value ? Number(value) : undefined); setSelection(undefined)}}/>}
  </>

  return <div className={administration ? 'shell administration-view' : 'shell'}>
    {mobile && <button className="mobile-overlay" tabIndex={-1} aria-label={t('Menüyü kapat')} onClick={() => setMobile(false)}/>}
    <aside id="workspace-sidebar" ref={sidebar} className={`sidebar ${mobile ? 'mobile-visible' : ''}`}
      onKeyDown={event => {if (mobile && event.key === 'Escape') {event.stopPropagation(); setMobile(false)}}}>
      <div className="brand"><div className="brand-mark"><Activity size={24} strokeWidth={2.4}/></div>
        <div><strong>Wire<span>Quarry</span></strong><small>{t('PCAP Analizi')}</small></div>
      </div>
      <div className="sidebar-inner">
        <WorkspaceNavigation active={activeNavTab} admin={admin} alarms={severityTotal} navigate={navigate}/>
        {!administration && <div className="workspace-sidebar">
          <div className="sidebar-caption">{t('Çalışma alanı')}</div>
          <div className="rail-tabs">
            <button title={t('Cihazlar')} aria-label={t('Cihazlar')} aria-pressed={drawer === 'devices'} onClick={() => setDrawer('devices')}><Radio size={16}/></button>
            <button title={t('Protokoller')} aria-label={t('Protokol kuralları')} aria-pressed={drawer === 'protocols'} onClick={() => setDrawer('protocols')}><ListTree size={16}/></button>
            <button title={t('Kayıtlı filtreler')} aria-label={t('Kayıtlı filtreler')} aria-pressed={drawer === 'filters'} onClick={() => setDrawer('filters')}><Filter size={16}/></button>
          </div>
          {drawer === 'devices' && <DeviceRail key={`${sid}:${hidden}:${filter}`} session={sid} ready={isReady}
            hidden={hidden} filter={filter} select={selectDevice}/>}
          {drawer === 'protocols' && <>
            <div className="rail-heading"><span>{t('Protokol kuralları')}</span></div>
            <div className="rail-list">{(rules.data ?? []).map(rule => <label className="rail-rule" key={rule.protocol}>
              <span><i style={{backgroundColor: colorFor(rule.protocol)}}/>{rule.protocol}</span>
              <select aria-label={t('{protocol} takip modu', {protocol: rule.protocol})} value={rule.mode} onChange={e => void changeRule(rule, e.target.value as Mode)}>
                {Object.entries(modeNames).map(([key, text]) => <option key={key} value={key}>{t(text)}</option>)}
              </select>
            </label>)}</div>
          </>}
          {drawer === 'filters' && <SavedFilters key={sid} session={sid} account={account.id} filters={saved}
            current={tab === 'sensitive-data' || domainDetail ? undefined : currentFilter}
            apply={item => {
              const tab = item.tab ?? 'packets'
              navigate(tab); setSearch(item.query); setFilter(item.query); setProtocol(item.protocol); setHidden(item.hidden)
              setColumnFilters(item.columns ?? {})
              if (hasDeviceFilter(tab)) {
                const single = item.deviceId === undefined ? [] : [{id: item.deviceId}]
                setTrafficDevices(item.trafficDevices ?? single)
              }
              if (tab === 'alerts') {setSeverity(item.severity); setAlertView(item.alertView ?? 'active')}
              if (tab === 'http') {
                setFlagged(!!item.flagged)
                setWebMatch(item.webMatch); setWebCategory(item.webCategory)
                setHttpServers(item.httpServers); setHttpMethods(item.httpMethods)
              }
              if (tab === 'flows') {
                setFlowRisk(item.flowRisk)
              }
              if (tab === 'packets' || tab === 'protocol' || tab === 'flows' || tab === 'http') setHasSensitiveFindings(item.hasSensitiveFindings)
              if (tab === 'packets') setFlowId(item.flowId)
            }}/>}
        </div>}
      </div>
      <div className="sidebar-footer"><div className="local-icon"><ShieldAlert size={15}/></div>
        <div><strong>{t('WireQuarry çalışma alanı')}</strong><small>{t('Veriler WireQuarry sunucusunda saklanır.')}</small></div>
        <Button variant="ghost" className="icon-btn" aria-label={t('Yardım')} onClick={() => setDialog('help')}><CircleHelp size={16}/></Button>
      </div>
    </aside>

    <div className="workspace" inert={mobile}>
      <header className="topbar">
        <div className="session-control">
          <Button ref={mobileMenuButton} variant="ghost" className="icon-btn menu-button" aria-label={t('Menüyü aç')}
            aria-expanded={mobile} aria-controls="workspace-sidebar" onClick={() => setMobile(true)}><Menu size={20}/></Button>
          {!administration && <><div className="capture-icon"><Activity size={18}/></div>
          <div className="session-name"><label htmlFor="session-choice">{t('Yakalama oturumu')}</label>
            <div><select id="session-choice" value={sid} onChange={e => switchSession(Number(e.target.value), workspacePage ? tab : 'dashboard')}>
              {!sid && <option value="0">{t('Yakalama seçilmedi')}</option>}
              {captures.map(item => <option key={item.id} value={item.id}>{item.filename}</option>)}
            </select><ChevronDown size={12}/></div>
          </div>
          {captures.length > 1 && <Button className="icon-btn" variant="ghost" aria-label={t('Yakalama ara')}
            onClick={() => setCaptureSearch(captureSearch === undefined ? '' : undefined)}><Search size={15}/></Button>}
          {captureSearch !== undefined && <div className="capture-search panel">
            <input autoFocus aria-label={t('Dosya adı ara')} placeholder={t('Dosya adı ara')} value={captureSearch}
              onKeyDown={e => {if (e.key === 'Escape') setCaptureSearch(undefined)}} onChange={e => setCaptureSearch(e.target.value)}/>
            {!captures.some(c => c.filename.toLowerCase().includes(captureSearch.toLowerCase())) && <small>{t('Eşleşen yakalama yok.')}</small>}
            {captures.filter(c => c.filename.toLowerCase().includes(captureSearch.toLowerCase())).map(c =>
              <button key={c.id} onClick={() => {setCaptureSearch(undefined); switchSession(c.id, workspacePage ? tab : 'dashboard')}}>{c.filename} · #{c.id}</button>)}
          </div>}
          {sample && <span className="sample-tag">{t('Örnek')}</span>}</>}
        </div>
        <div className="top-actions">
          <Button id="workspace-tour-start" variant="ghost" className="workspace-tour-start" aria-label={t('Sayfa turu')}
            title={t('Sayfa turu')} onClick={startPageTour}><TourIcon size={17} aria-hidden="true"/><span>{t('Tur')}</span></Button>
          {!openCatalog && !workspacePage && tab !== 'sensitive-data' && tab !== 'administration' && <TextFilter id="global-search" label={t('Genel arama')}
            placeholder={t('Tüm sütunlarda ara…')} value={searchInput} change={value => {
              if (alertDetail) {setAlarmPacketSearch(value); setSelection(undefined)}
              else {
                if (value && (tab === 'dashboard' || tab === 'graph')) navigate('packets')
                setSelection(undefined)
                setSearch(value); setFilter(value)
              }
            }}/>}
          {admin && !administration && <Button className="library-update-button" aria-label={t('Kütüphaneleri güncelle')}
            title={library?.network_enabled === false ? t('Kütüphane indirmeleri kapalı.') :
              lastLibraryUpdate ? t('Son güncelleme {time}', {time: lastLibraryUpdate}) : t('Kütüphaneler henüz güncellenmedi')}
            disabled={updatingLibrary || !library?.network_enabled} onClick={() => updateLibrary.mutate()}>
            {updatingLibrary ? <RefreshCw size={16}/> : <Database size={16}/>}<span>{t('Kütüphaneleri güncelle')}</span>
          </Button>}
          <LanguageSelector/>
          <Button variant="ghost" className="icon-btn theme-button" aria-label={t(light ? 'Koyu temaya geç' : 'Açık temaya geç')} onClick={() => setLight(!light)}>{light ? <Moon size={18}/> : <Sun size={18}/>}</Button>
          {!administration && <Button variant="primary" className="import-button" aria-label={t('PCAP içe aktar')} onClick={() => setDialog('import')}><FileUp size={17}/><span>{t('PCAP içe aktar')}</span></Button>}
          <AccountControls account={account} changed={accountChanged}/>
        </div>
      </header>
      {!administration && <div className="session-toolbar">
        <div>{isReady ? <span className="session-status"><i/> {t('Analiz hazır')}</span> : <span className="session-status inactive"><i/> {t(active?.status === 'importing' ? 'İçe aktarılıyor' : 'Yakalama bekleniyor')}</span>}
          {summary.data && <span className="toolbar-count">{t('{count} görünür paket', {count: number(summary.data.visible_packets ?? summary.data.total_packets)})}</span>}
        </div>
        <div>
          <ChoiceFilter label="Trafik görünürlüğü" single disabled={!isReady} value={hidden ? 'hidden' : undefined}
            options={[{value: 'visible', label: t('Yalnızca görünür trafik')}, {value: 'hidden', label: t('Gizli trafiği göster')}]}
            change={value => {setHidden(value === 'hidden'); setSelection(undefined)}}/>
          {tab !== 'sensitive-data' && !domainDetail && <Button className="export-button" disabled={!isReady} onClick={() => setDialog('export')}>
            <Download size={15}/><span>{t('Dışa aktar')}</span></Button>}
        </div>
      </div>}
      {!administration && (activeProgress || updatingLibrary || checkedAt || !!library?.errors.length || updateLibrary.isError) &&
        <div className="library-update-status" role="status">
          {activeProgress ? <ClassificationMeter progress={activeProgress}/> : updatingLibrary ? t(libraryActivity) :
            (updateLibrary.isError ? t(updateLibrary.error.message) : library?.errors.map(error => t(error)).join(' ')) ||
            (library && checkedAt && t('{security} güvenlik listesi ve {web} reklam/takip listesi yerelde hazır. Son kontrol {time}.', {
              security: number(library.sources.length), web: number(library.web_sources?.length ?? 0),
              time: new Date(checkedAt).toLocaleString(language === 'tr' ? 'tr-TR' : 'en-US'),
            }))}
          {!updatingLibrary && !!library?.added_alerts && ' ' + t('{count} yeni DNS alarmı.', {count: number(library.added_alerts)})}
          {!updatingLibrary && !!library?.category_sources?.length && ' ' + t('{count} kategori kaynağı yerelde hazır.', {count: number(library.category_sources.length)})}
        </div>}
      <div className={`content-shell ${selection && isReady ? selection.kind === 'http' ? 'with-detail with-http-detail' : 'with-detail' : ''}`}>
        <main id="analysis-panel" role="tabpanel" aria-labelledby={`tab-${activeNavTab}`} className="content">
          {notice && <div className="notice" role="alert">{t(notice)}<button aria-label={t('Uyarıyı kapat')} onClick={() => setNotice('')}><X size={16}/></button></div>}
          {admin && tab === 'administration' ? <Suspense fallback={<Loading/>}>
            <AdministrationPage openCapture={id => switchSession(id, 'packets')} guideChanged={setAdminGuide}
              library={library} libraryError={hostlists.error ?? updateLibrary.error}
              retryLibrary={() => void hostlists.refetch()} refreshingLibrary={updatingLibrary} refreshLibrary={() => updateLibrary.mutate()} sessionId={sid}/>
          </Suspense> :
            sessions.error ? <Placeholder error title={t('{brand} hizmetine bağlanılamadı', {brand: 'WireQuarry'})} message={t(sessions.error.message)}><Button onClick={() => sessions.refetch()}>{t('Tekrar dene')}</Button></Placeholder> :
            sessions.isPending ? <Loading/> : tab === 'captures' ? <Suspense fallback={<Loading/>}>
              <CapturesPage admin={admin} open={switchSession} upload={() => setDialog('import')} openInvestigations={() => navigate('investigations')}/></Suspense> :
            tab === 'investigations' ? <Suspense fallback={<Loading/>}><InvestigationsPage guideChanged={setInvestigationGuide}/></Suspense> :
            tab === 'domain-graph' && domain && isReady ? <Suspense fallback={<Loading/>}>
              <DomainGraph key={`${sid}:${domain}`} session={sid} hidden={hidden} domain={domain}
                devices={domainDetails.devices} select={selectDevice} activeId={selection?.kind === 'device' ? selection.item.id : undefined}/></Suspense> :
            domainDetail && domain && isReady ? <Suspense fallback={<Loading/>}>
              <DomainDetailsPage key={`${sid}:${domain}`} session={sid} hidden={hidden} domain={domain} filter={filter}
                state={domainDetails} changeState={setDomainDetails} select={setSelection} selected={selection}
                openGraph={() => openDomainView('domain-graph', domain)}/>
              </Suspense> :
            active?.status === 'importing' ? <div className="panel progress-panel">
              <div className="placeholder-icon"><UploadCloud size={27}/></div><h1>{t('Yakalama içe aktarılıyor')}</h1><p>{active.filename}</p>
              <progress max="1" value={progressInfo?.progress ?? 0}/>
              <p className="mono">{Math.round((progressInfo?.progress ?? 0) * 100)}% · {t('{count} paket', {count: number(progressInfo?.processed_packets ?? 0)})}
                {progressInfo?.skipped ? ` · ${t('{count} atlandı', {count: number(progressInfo.skipped)})}` : ''}</p>
              <Button disabled={progressInfo?.status === 'cancelled'} onClick={async () => {
                try {await api(path(sid, 'cancel'), {method: 'POST'})} catch (e) {setNotice((e as Error).message)}
              }}>{t('İçe aktarmayı iptal et')}</Button>
            </div> : !isReady ? <Placeholder title={t(active?.status === 'error' ? 'Yakalama işlenemedi' :
              active?.status === 'cancelled' ? 'İçe aktarma iptal edildi' : 'İlk yakalamanızı içe aktarın')}
              error={active?.status === 'error'} message={t(progressInfo?.error || 'Bir PCAP veya PCAPNG dosyası açarak trafik analizine başlayın.')}>
              <div className="chips"><Button variant="primary" onClick={() => setDialog('import')}><FileUp size={16}/> {t('Dosya seç')}</Button>
                {allowDemo && <Button onClick={() => void demo()}>{t('Örnek yakalamayı aç')}</Button>}</div>
            </Placeholder> : tab === 'sensitive-data' ? <Suspense fallback={<Loading/>}>
              <div hidden={openCatalog === 'sensitive-data'}>
                <SensitiveFindingsPage key={sid} session={sid} storageKey={captureViewKey(account, sid)} hidden={hidden} protocols={protocols} initialFilter={sensitiveFilter}
                  openRules={admin ? () => showCatalog('sensitive-data') : undefined}
                  closePacket={() => {setSelection(undefined); setViewedFinding(undefined)}} viewedFinding={viewedFinding}
                  activeDetectionId={selection?.kind === 'packet' ? selection.maskedHex?.record.detection_id : undefined}
                  openPacket={(packet, record, autoOpen) => selectRecord({kind: 'packet', item: packet, maskedHex: {
                    visit: ++maskedHexVisit.current, record, autoOpen,
                  }})}/>
              </div>
              {openCatalog === 'sensitive-data' && <CaptureRulesPage key={sid} session={sid} close={closeCatalog}/>}
              </Suspense> :
              tab === 'analytics' ? <Suspense fallback={<Loading/>}>
                <AnalysisWorkbench key={sid} session={sid} hidden={hidden} captures={captures} guideChanged={setWorkbenchGuide}
                  renderEvidence={(record, close) => renderDetails(record, close, true)}/>
              </Suspense> : tab === 'network-review' ? <Suspense fallback={<Loading/>}>
                <NetworkReview key={sid} session={sid} hidden={hidden} captures={captures}
                  openDevice={selectDevice} selectTraffic={selectRecord}
                  openPair={pair => {navigate('graph'); setGraphDevices(pair.map(id => ({id}))); setGraphPair(pair)}}/>
              </Suspense> :
              summary.isPending ? <Loading/> : summary.error || !summary.data ? <Placeholder error title={t('Oturum özeti alınamadı')} message={summary.error && t(summary.error.message)}/> :
              tab === 'dashboard' ? <Suspense fallback={<Loading/>}><Dashboard summary={summary.data} hidden={hidden}
                selectDevice={selectDevice} openProtocol={openProtocol}
                openTab={target => {navigate(target); if (target === 'alerts') setAlertView('all')}}
                webCategory={category => {navigate('http'); setWebCategory(category)}}
                openSensitive={filter => {navigate('sensitive-data'); setSensitiveFilter(filter)}}
                severityFilter={level => {navigate('alerts'); setSeverity(level); setAlertView('open')}}
                statusFilter={state => {navigate('alerts'); setAlertView(state)}}/></Suspense> : <>
                <div hidden={Boolean(alertDetail) || !!openCatalog}>
                <div className="dashboard-heading"><div><h1>{t(navigationLabel(tab))}{tab === 'protocol' && activeProtocol ? ` · ${choicesOf(activeProtocol).join(', ')}` : ''}{tab === 'graph' && graphDevice ? ` · ${graphDevice.label}` : ''}</h1>
                  {descriptions[tab] && <p>{t(descriptions[tab])}</p>}</div>
                  {tab === 'alerts' && <div className="chips" data-tour="alert-actions">
                    <Button onClick={() => {setNotice(''); rescan.mutate(sid)}}
                      disabled={rescan.isPending || isReanalysing(reanalysisJob)}>
                      <RefreshCw size={16}/>{t('Yeniden analiz et')}
                    </Button>
                    {admin && <Button onClick={() => showCatalog('alerts')}><ShieldAlert size={16}/>{t('Alarm kuralları')}</Button>}
                  </div>}
                  {tab === 'devices' && <div className="chips">
                    <Button data-tour="iot-open" onClick={()=>setIoTOpen(true)}><Radio size={16}/>{t('IoT incelemesi')}</Button>
                    {iotOpen && <Suspense fallback={<Loading/>}><IoTReview key={sid} sid={sid} hidden={hidden} close={()=>setIoTOpen(false)}/></Suspense>}
                    {admin && <Button data-tour="device-types-open" onClick={() => showCatalog('devices')}><Tags size={16}/>{t('Cihaz türleri')}</Button>}</div>}
                </div>
                {tab === 'alerts' && reanalysisJob && <div className="reanalysis-status"
                  role={reanalysisJob.status === 'failed' ? 'alert' : 'status'}>
                  {reanalysisJob.status === 'queued' ? t('Yeniden analiz sırada.')
                    : reanalysisJob.status === 'running' ? t('{processed} / {total} paket yeniden analiz edildi.', {
                      processed: number(reanalysisJob.processed_packets), total: number(reanalysisJob.total_packets),
                    }) : reanalysisJob.status === 'merging' ? t('Paket taraması tamamlandı. Eşleşen alarmlar birleştiriliyor.')
                      : reanalysisJob.status === 'failed' ? t(reanalysisJob.error ?? 'Yakalama yeniden analiz edilemedi.')
                      : t('Yeniden analiz tamamlandı. {count} yeni alarm eklendi.', {count: number(reanalysisJob.added_alerts)})}
                  {reanalysisJob.status === 'completed' && reanalysisJob.skipped_packets > 0 &&
                    ' ' + t('{count} paket okunamadı.', {count: number(reanalysisJob.skipped_packets)})}
                </div>}
                {!!summaryItems.length && tab !== 'graph' && <div className="chips filter-recap">
                  <span>{t('Etkin filtreler')} · {summaryItems.join(' · ')}</span>
                  <Button variant="ghost" onClick={resetFilters}>{t('Tüm filtreleri temizle')}</Button>
                </div>}
                {tab === 'graph' ? <Suspense fallback={<Loading/>}><Graph key={`${sid}:${graphDevice?.id ?? ''}`}
                    session={sid} scopeControls={<>
                      {graphDevice && <ChoiceFilter label="Cihaz odağı" single value="focused"
                        options={[{value: 'focused', label: graphDevice.label}, {value: 'all', label: t('Tüm cihazların ilişkilerini göster')}]}
                        change={value => {if (value !== 'focused') setGraphDevice(undefined)}}/>}
                      {scopeControls}
                    </>}
                    hidden={hidden} protocol={protocol} deviceId={graphDevice?.id} selectedDevices={graphDevices} initialPair={graphPair}
                    changeDevices={devices => {setGraphDevice(undefined); setGraphPair(undefined); setGraphDevices(devices)}}
                    summary={summary.data} select={selectDevice} selectTraffic={selectRecord}
                    activeTrafficId={selection?.kind === 'packet' || selection?.kind === 'flow' ? selection.item.id : undefined}/></Suspense> :
                  <TrafficTable key={`${sid}:${tab}:${tableVisit}`} tab={tab as DataTab} session={sid}
                    filter={filter} hidden={hidden} protocol={activeProtocol}
                    severity={severity} alertView={alertView} flagged={flagged} webMatch={webMatch} webCategory={webCategory}
                    flowRisk={tab === 'flows' ? flowRisk : undefined}
                    hasSensitiveFindings={tab === 'flows' || tab === 'packets' || tab === 'protocol' || tab === 'http' ? hasSensitiveFindings : undefined}
                    flowId={flowId} {...trafficScope} httpServers={tab === 'http' ? httpServers : undefined}
                    httpMethods={tab === 'http' ? httpMethods : undefined}
                    initialPage={tab === 'http' ? httpPage : 1} reportPage={tab === 'http' ? setHttpPage : undefined}
                    columnFilters={columnFilters} scopeControls={scopeControls} changeColumnFilters={next => {
                      setColumnFilters(next)
                      setSelection(undefined)
                    }}
                    select={selectRecord} alertsChanged={refreshAlerts} devicesChanged={refreshDevices}
                    openDomain={tab === 'http' ? name => openDomainView('domain-detail', name) : undefined}
                    activeId={(tab === 'devices') === (selection?.kind === 'device') ? selection?.item.id : undefined}/>}
                </div>
                {openCatalog === 'alerts' && <Suspense fallback={<Loading/>}><AlertRulesPage key={sid} session={sid} close={closeCatalog} changed={refreshAlerts}
                  guideChanged={setAlarmRulesGuide}/></Suspense>}
                {openCatalog === 'devices' && <DeviceTypesPage close={closeCatalog}/>}
                {alertDetail && <AlertDetail key={alertDetail.id} alert={alertDetail} session={sid} hidden={hidden}
                  close={() => {setAlertDetail(undefined); setSelection(undefined)}} update={updateAlert}
                  search={alarmPacketSearch} reportScope={setAlarmPacketScope}
                  selectRecord={setSelection} activePacketId={selection?.kind === 'packet' ? selection.item.id : undefined}/>}
              </>}
        </main>
        {selection && selection.kind !== 'alert' && isReady && renderDetails(selection, () => setSelection(undefined))}
      </div>
    </div>
    {dialog === 'import' && <ImportDialog admin={admin} active={isReady ? active : undefined} close={() => setDialog(undefined)} demo={allowDemo ? () => demo() : undefined}
      done={id => {switchSession(id); setDialog(undefined); void qc.invalidateQueries({queryKey: ['sessions']})}}/>}
    {dialog === 'export' && <ExportDialog traffic={!alertDetail && (tab === 'flows' || tab === 'devices' || tab === 'alerts') ? {
      table: tab, column_filters: columnFilters, time_zone: captureTimeZone,
      ...(tab === 'flows' ? {risk_level: choicesOf(flowRisk), has_sensitive_findings: hasSensitiveFindings} : {}),
      ...(tab === 'alerts' ? {severity: choicesOf(severity), state: choicesOf(alertView)} : {}),
    } : undefined} web={tab === 'http' ? {
      flagged, has_sensitive_findings: hasSensitiveFindings, match: choicesOf(webMatch), category: choicesOf(webCategory), column_filters: columnFilters, time_zone: captureTimeZone,
      servers: Array.isArray(httpServers) ? httpServers : [], excluded_servers: !Array.isArray(httpServers) ? httpServers?.excluded : undefined,
      methods: Array.isArray(httpMethods) ? httpMethods : [], excluded_methods: !Array.isArray(httpMethods) ? httpMethods?.excluded : undefined,
    } : undefined} size={summary.data?.total_bytes ?? 0} session={sid} close={() => setDialog(undefined)}
      filter={alertDetail ? alarmPacketScope?.filter ?? '' : tab === 'dashboard' ? '' : filter}
      protocol={alertDetail ? alarmPacketScope?.protocol : tab === 'dashboard' ? undefined : activeProtocol}
      flowId={alertDetail?.flow_id ?? flowId}
      hasSensitiveFindings={tab === 'packets' || tab === 'protocol' ? hasSensitiveFindings : undefined}
      {...(alertDetail ? deviceScope(alarmPacketScope?.trafficDevices) : trafficScope)}
      columnFilters={alertDetail ? alarmPacketScope?.columnFilters ?? {} : tab === 'packets' || tab === 'protocol' ? columnFilters : {}}/>}
    <Suspense fallback={null}>{!dialog && openGuide === activeGuide ?
      <IntroTour key={activeGuide} admin={admin} page={activeGuide} start={startPageTour} close={() => setOpenGuide(undefined)} never={rememberWelcome}/> :
      !dialog && inviteTour && <IntroTour key="welcome" admin={admin} start={startPageTour}
        close={() => setTourDismissed(true)} never={rememberWelcome}/>}</Suspense>
    {dialog === 'help' && <Dialog title="WireQuarry" close={() => setDialog(undefined)}>
      <p>{t(allowDemo ? 'Bir yakalama dosyası açın veya örnek oturumla başlayın. Protokol kuralları her oturuma özeldir.' : 'Protokol kuralları her oturuma özeldir.')}</p>
      <dl className="help-list"><div><dt>{t('Tam takip')}</dt><dd>{t('Paketler kaydedilir, analiz edilir ve görünür.')}</dd></div>
        <div><dt>{t('Yalnızca kayıt')}</dt><dd>{t('Analiz sürer. Paketleri görmek veya dışa aktarmak için gizli trafiği açıkça dahil edin.')}</dd></div>
        <div><dt>{t('Yoksay')}</dt><dd>{t('Mevcut oturumda protokolün görünürlüğü kapanır. Kuralı devralan yeni içe aktarmada eşleşen paketler kaydedilmez.')}</dd></div>
      </dl>
      <div className="chips">
        <Button onClick={() => {startPageTour(); setDialog(undefined)}}>{t('Sayfa turu')}</Button>
        <a className="btn secondary" href={`${root}/api-reference?lang=${language}`}>{t('API kılavuzu')}</a>
        {allowDemo && <Button onClick={() => void demo()}>{t('Örnek yakalamayı aç')}</Button>}
      </div>
    </Dialog>}
  </div>
}

function ImportDialog({active, admin, close, done, demo}: {active?: Session; admin: boolean; close: () => void; done: (id: number) => void; demo?: () => Promise<void>}) {
  const {t, number} = useLanguage()
  const [file, setFile] = useState<File>()
  const [inherit, setInherit] = useState(false)
  const [preset, setPreset] = useState('')
  const presets = useQuery({queryKey: ['protocol-rule-presets'], enabled: admin,
    queryFn: ({signal}) => api<{preset_id: number; rules: number}[]>('/protocol-rule-presets', {signal})})
  const [busy, setBusy] = useState(false)
  const [upload, setUpload] = useState(0)
  const [error, setError] = useState('')
  const [drag, setDrag] = useState(false)
  const input = useRef<HTMLInputElement>(null)
  const transfer = useRef<XMLHttpRequest | undefined>(undefined)
  function pick(value?: File) {
    if (!value) return
    if (!/\.pcap(ng)?$/i.test(value.name)) {setError('Bir .pcap veya .pcapng dosyası seçin.'); return}
    if (value.size > 5 * 1024 ** 3) {setError('Yakalama boyutu 5 GiB sınırını aşıyor.'); return}
    setError(''); setFile(value)
  }
  function send() {
    if (!file) return
    setBusy(true); setError('')
    const data = new FormData()
    data.append('file', file)
    if (inherit && active) data.append('rules_session_id', String(active.id))
    if (preset) data.append('rules_preset_id', preset)
    const xhr = new XMLHttpRequest()
    transfer.current = xhr
    xhr.open('POST', root + '/sessions/import')
    xhr.setRequestHeader(csrfHeader, '1')
    xhr.responseType = 'json'
    xhr.upload.onprogress = e => {if (e.lengthComputable) setUpload(e.loaded / e.total)}
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) done(xhr.response.session_id)
      else {setBusy(false); setError(xhr.response?.detail || 'Dosya yüklenemedi.')}
    }
    xhr.onerror = () => {setBusy(false); setError('İçe aktarma hizmetine bağlanılamadı.')}
    xhr.onabort = () => {setBusy(false); setUpload(0)}
    xhr.send(data)
  }
  return <Dialog title={t('Yakalama içe aktar')} guide="import" close={() => {if (busy) transfer.current?.abort(); close()}}>
    <button className={`dropzone ${drag ? 'dragging' : ''}`} disabled={busy} onClick={() => input.current?.click()}
      onDragOver={e => {e.preventDefault(); setDrag(true)}} onDragLeave={() => setDrag(false)}
      onDrop={e => {e.preventDefault(); setDrag(false); if (!busy) pick(e.dataTransfer.files[0])}}>
      <span className="placeholder-icon"><UploadCloud size={24}/></span>
      <strong>{file?.name ?? t('Dosya seçin veya buraya sürükleyin')}</strong><small>{t('PCAP ve PCAPNG · En fazla 5 GiB')}</small>
    </button>
    <input ref={input} className="sr-only" tabIndex={-1} aria-label={t('Yakalama dosyası')} type="file" accept=".pcap,.pcapng" onChange={e => {pick(e.target.files?.[0]); e.target.value = ''}}/>
    {active && <label className="check"><input type="checkbox" checked={inherit} disabled={busy}
      onChange={e => {setInherit(e.target.checked); if (e.target.checked) setPreset('')}}/> {t('Bu oturumun protokol kurallarını kullan')}</label>}
    {!!presets.data?.length && <label className="field">{t('Arşivlenen protokol kural seti')}
      <select value={preset} disabled={busy} onChange={e => {setPreset(e.target.value); if (e.target.value) setInherit(false)}}>
        <option value="">{t('Kural seti seçilmedi')}</option>
        {presets.data.map(item => <option key={item.preset_id} value={item.preset_id}>
          {t('Kural seti {id} · {count} kural', {id: number(item.preset_id), count: number(item.rules)})}
        </option>)}
      </select>
    </label>}
    {busy && <div className="upload-progress"><progress value={upload} max={1}/><span>{Math.round(upload * 100)}%</span></div>}
    {error && <p className="form-error" role="alert">{t(error)}</p>}
    <div className="dialog-actions">
      {busy ? <Button onClick={() => transfer.current?.abort()}>{t('Yüklemeyi iptal et')}</Button> :
        demo && <Button onClick={() => void demo()}>{t('Örnek yakalamayı aç')}</Button>}
      <Button variant="primary" disabled={!file || busy} onClick={send}><FileUp size={16}/>{t(busy ? 'Yükleniyor…' : 'İçe aktar')}</Button>
    </div>
  </Dialog>
}

function ExportDialog({traffic, web, size, session, close, filter, protocol, flowId, deviceIds, allDevices, excludedDeviceIds, columnFilters, hasSensitiveFindings}: {
  traffic?: {table: 'alerts' | 'devices' | 'flows'} & Record<string, unknown>;
  web?: Record<string, unknown>; size: number; session: number; close: () => void; filter: string; protocol?: FilterValue; flowId?: number;
  deviceIds?: number[]; allDevices?: boolean; excludedDeviceIds?: number[];
  columnFilters: ColumnFilters;
  hasSensitiveFindings?: boolean;
}) {
  const {t, language} = useLanguage()
  const [format, setFormat] = useState('csv')
  const [include, setInclude] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [scope, setScope] = useState(web ? 'records' : 'filtered')
  const request = {format, language, include_hidden: include, ...(scope === 'capture' ? {} : {
    filter, protocol, flow_id: flowId, device_ids: deviceIds, all_devices: allDevices, excluded_device_ids: excludedDeviceIds,
    has_sensitive_findings: hasSensitiveFindings, column_filters: columnFilters, time_zone: captureTimeZone,
    traffic, web, records: scope === 'records',
  })}
  const preview = useQuery({
    queryKey: ['export-preview', session, request], retry: false,
    queryFn: ({signal}) => api<{count: number; estimated_bytes: number; missing: number}>(path(session, 'export'),
      {...json({...request, preview: true}), signal}),
  })
  async function save() {
    setBusy(true); setError('')
    try {
      const outputBytes = scope === 'records' ? preview.data?.estimated_bytes ?? size : size
      await download(path(session, 'export'), request, outputBytes > 64 * 1024 ** 2 && format !== 'pdf')
      close()
    } catch (e) {
      if ((e as Error).name !== 'AbortError') setError((e as Error).message)
    } finally {setBusy(false)}
  }
  return <Dialog title={t('Yakalamayı dışa aktar')} guide="export" close={close}>
    <label className="field">{t('Dışa aktarma kapsamı')}
      <select value={scope} disabled={busy} onChange={event => {setScope(event.target.value); setFormat('csv'); setError('')}}>
        {web && <option value="records">{t('Filtrelenmiş HTTP / HTTPS kayıtları')}</option>}
        <option value="filtered">{t(web ? 'Kayıtlara bağlı paketler' : traffic ? {flows: 'Filtrelenen akışların paketleri', alerts: 'Filtrelenen alarmların kanıt paketleri', devices: 'Filtrelenen cihazların paketleri'}[traffic.table] : 'Paket filtrelerini uygula')}</option>
        <option value="capture">{t('Yakalamanın tamamı')}</option>
      </select>
    </label>
    <p role="status">{preview.isFetching ? t('Hesaplanıyor…') : preview.error ? t(preview.error.message) : preview.data &&
      t('{count} kayıt · yaklaşık {size} KB', {count: preview.data.count.toLocaleString(language), size: Math.ceil(preview.data.estimated_bytes / 1024).toLocaleString(language)})}</p>
    {!!preview.data?.missing && <p role="alert">{t('Paketleri doğrulanamayan {count} kayıt atlandı.', {count: preview.data.missing})}</p>}
    <label className="field">{t('Dosya biçimi')}<select value={format} onChange={e => setFormat(e.target.value)} disabled={busy}>
      <option value="csv">CSV</option><option value="json">JSON</option>{scope !== 'records' && <><option value="pcap">PCAP</option><option value="pcapng">PCAPNG</option><option value="masked-pcapng">{t('Tespit edilen alanları maskeleyen PCAPNG')}</option><option value="pdf">{t('PDF rapor')}</option></>}
    </select></label>
    {format === 'masked-pcapng' && <p className="muted">{t('Doğrulanabilen Ethernet TCP ve UDP paketleri paylaşılır. Tanınmayan hassas alanlar içerikte kalabilir.')}</p>}
    <label className="check"><input type="checkbox" checked={include} onChange={e => setInclude(e.target.checked)} disabled={busy}/> {t('Gizli trafiği çıktıya dahil et')}</label>
    {error && <p className="form-error" role="alert">{t(error)}</p>}
    <div className="dialog-actions"><Button onClick={close}>{t('Vazgeç')}</Button><Button variant="primary" disabled={busy || preview.isFetching || !preview.data || !!preview.error} onClick={() => void save()}>
      <Download size={16}/>{t(busy ? 'Hazırlanıyor…' : 'İndir')}</Button></div>
  </Dialog>
}
