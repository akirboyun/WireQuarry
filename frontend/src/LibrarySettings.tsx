import {ClassificationMeter} from './ClassificationMeter'
import {useMutation, useQueryClient} from '@tanstack/react-query'
import {ChevronDown, Link2, RefreshCw} from 'lucide-react'
import {api, hostlistKey, json, requestLibraryUpdate, type HostlistStatus, type LibraryName} from './api'
import {useLanguage} from './i18n'
import {Button, Loading, Placeholder} from './ui'

const catalogs = [
  {id: 'dns', title: 'DNS güvenlik listeleri',
    description: 'DNS sorgularını zararlı yazılım, kimlik avı ve dolandırıcılık listeleriyle yerelde eşleştirir.',
    timestamp: 'checked_at'},
  {id: 'web', title: 'HTTP/HTTPS reklam ve takip listeleri',
    description: 'HTTP isteklerinin URL’sini ve HTTP/HTTPS trafiğinde görülen alan adlarını reklam ve takip kurallarıyla eşleştirir.',
    timestamp: 'web_checked_at'},
  {id: 'categories', title: 'AdGuard Services',
    description: 'Alan adlarını hizmet sağlayıcı ve web kategorisiyle eşleştirir.',
    timestamp: 'categories_checked_at'},
  {id:'ut1',title:'UT1 · Toulouse Capitole',
    description:'Bankacılık, oyun, sohbet, webmail, VPN ve eğitim oyunları dahil on kategoriyi yerelde eşleştirir. CC BY-SA 4.0.',
    timestamp:'ut1_checked_at'},
  {id:'v2fly',title:'V2Fly',
    description:'Servis ve kategori listelerindeki alan adlarını eşleştirir. Güncellemeden önce SHA-256 özeti doğrulanır. MIT.',
    timestamp:'v2fly_checked_at'},
  {id:'curlie', title:'Curlie', description:'Dizindeki ana sayfaları kategoriyle eşleştirir. İndirme yaklaşık 170 MiB. CC BY 3.0.', timestamp:'curlie_checked_at'},
] as const

export default function LibrarySettings({library, error, retry, refreshing, refresh, sessionId}: {
  library?: HostlistStatus; error: Error | null; retry: () => void; refreshing: boolean; refresh: () => void; sessionId?: number;
}) {
  const {t} = useLanguage()
  const client = useQueryClient()
  const save = useMutation({
    mutationFn: (settings: {library: LibraryName; network_enabled: boolean}) =>
      api<HostlistStatus>('/libraries/hostlists/settings', json(settings, 'PUT')),
    onSettled: () => client.invalidateQueries({queryKey: hostlistKey}),
  })
  const cardErrors = Object.values(library?.library_updates ?? {}).flatMap(update =>
    update.state === 'error' ? [update.error] : [])
  return <section className="library-settings" aria-labelledby="library-settings-title">
    <header className="panel library-access-panel" data-tour="library-access">
      <div className="library-heading">
        <h2 id="library-settings-title">{t('Kütüphaneler')}</h2>
        <Button type="button" onClick={() => refresh()} disabled={!library?.network_enabled || refreshing || save.isPending}>
          <RefreshCw size={15} aria-hidden="true"/>{t('Kütüphaneleri güncelle')}
        </Button>
      </div>
      {library ? <>
        <p id="library-network-help" className="muted">
          {t(library.network_locked ? 'Kütüphane indirmeleri dağıtım ayarından kapatılmış.' :
            library.automatic_enabled ? 'İndirmesi açık listeler 24 saatte bir kontrol edilir. Manuel güncelleme de aynı listeleri kullanır.' :
            library.network_enabled ? 'İndirmesi açık listeler elle güncellenebilir.' :
            'Otomatik ve manuel indirme kapalı. Kaydedilmiş listeler analizde kullanılmaya devam eder.')}
        </p>
        {save.isPending && <small role="status" className="muted">{t('Kütüphane ayarı kaydediliyor…')}</small>}
        {library.classification && <ClassificationMeter progress={library.classification}/>}
        {(!library.classification || library.phase !== 'classifying') && ['scanning', 'classifying', 'counting'].includes(library.phase) &&
          <small role="status" className="muted">{t('Kütüphane işlemi sürüyor…')}</small>}
      </> : error ? <Placeholder error title={t('Veri alınamadı')} message={t(error.message)}>
        <Button onClick={retry}>{t('Tekrar dene')}</Button>
      </Placeholder> : <Loading/>}
      {save.error && <p role="alert" className="form-error">{t(save.error.message)}</p>}
      {library && error && <p role="alert" className="form-error">{t(error.message)}</p>}
      {library?.errors.filter(message => !cardErrors.includes(message)).map(message => <p role="status" className="muted" key={message}>{t(message)}</p>)}
    </header>
    <p className="muted library-download-note">
      {t('WireQuarry liste dosyalarını HTTPS üzerinden indirir ve yerelde saklar. Eşleştirme sunucuda yapılır. PCAP dosyaları ve yakalanan trafik liste sağlayıcılarına gönderilmez.')}
    </p>
    <p className="muted library-download-note"><a href="https://www.trabis.gov.tr/content/gerekliBelgeler" target="_blank" rel="noreferrer">TRABİS</a> · {t('gov.tr alan adları indirme gerektirmeden Kamu olarak etiketlenir.')}</p>
    <div className="library-catalogs" data-tour="library-sources">
      {catalogs.map(catalog => <LibraryCard key={catalog.id} catalog={catalog} library={library}
        sessionId={sessionId} saving={save.isPending}
        save={network_enabled => save.mutate({library: catalog.id, network_enabled})}/>)}
    </div>
  </section>
}

function LibraryCard({catalog, library, sessionId, saving, save}: {
  catalog: typeof catalogs[number]; library?: HostlistStatus; sessionId?: number; saving: boolean;
  save: (enabled: boolean) => void;
}) {
  const {t, locale} = useLanguage()
  const client = useQueryClient()
  const update = useMutation({
    mutationFn: () => requestLibraryUpdate(sessionId, catalog.id),
    onSettled: () => client.invalidateQueries({queryKey: hostlistKey}),
  })
  const status = library?.library_updates?.[catalog.id]
  const sending = update.isPending && status?.state !== 'queued' && status?.state !== 'updating'
  const state = sending ? 'sending' : status?.state ?? 'idle'
  const updating = state === 'sending' || state === 'queued' || state === 'updating' || state === 'processing'
  const requestError = updating ? null : update.error?.message
  const message = requestError ?? (status?.state === 'error' && !sending ? status.error : {
    idle: '', sending: 'Güncelleme isteği gönderiliyor…', queued: 'Güncelleme sırada',
    updating: 'Liste indiriliyor…',
    processing: catalog.id === 'dns' && library?.phase === 'scanning' ? 'DNS sorguları taranıyor…' :
      catalog.id !== 'dns' && library?.phase === 'classifying' ? 'HTTP/HTTPS kayıtları eşleştiriliyor…' : 'Liste indirildi. Eşleştirme bekleniyor…',
    success: 'Liste güncellendi', error: 'Liste güncellenemedi',
  }[state])
  const checkedAt = library?.[catalog.timestamp]
  const format = new Intl.DateTimeFormat(locale, {dateStyle: 'medium', timeStyle: 'short'})
  return <article className="panel library-catalog" data-tour={`library-${catalog.id}`}>
    <div className="library-heading">
      <h3>{t(catalog.title)}</h3>
      <Button type="button" data-tour="library-refresh" onClick={() => update.mutate()}
        aria-label={t('Güncelle · {library}', {library: t(catalog.title)})}
        disabled={!library?.downloads_enabled[catalog.id] || updating || saving}>
        <RefreshCw size={14} aria-hidden="true"/>{t('Güncelle')}
      </Button>
    </div>
    <p>{t(catalog.description)}</p>
    {library && <label className="library-switch">
      <input type="checkbox" role="switch" checked={library.downloads_enabled[catalog.id]}
        disabled={library.network_locked || saving}
        onChange={event => save(event.target.checked)}
        aria-label={t('Dış kaynaktan indir · {library}', {library: t(catalog.title)})}/>
      {t('Dış kaynaktan indir')}
    </label>}
    <div data-tour="library-update-status" className="library-update"
      data-state={requestError ? 'error' : state}>
      <span role="status">{message && t(message)}</span>
      {state === 'updating' && <progress aria-label={t('İndirme ilerlemesi · {library}', {library: t(catalog.title)})}/>}
    </div>
    <dl>
      <dt>{t('Son kontrol')}</dt><dd>{checkedAt ?
        <time dateTime={checkedAt}>{format.format(new Date(checkedAt))}</time> : t('Yerel liste yok')}</dd>
    </dl>
    {library && <details className="library-sources">
      <summary data-tour="library-source-urls">
        <Link2 size={16} aria-hidden="true"/>
        <span>{t('Kaynak URL')}</span>
        <span className="library-count">{library.download_sources[catalog.id].length}</span>
        <ChevronDown size={16} aria-hidden="true"/>
      </summary>
      <ul className="library-source-urls">
        {library.download_sources[catalog.id].map(source => <li key={source.url}>
          <a href={source.url} target="_blank" rel="noopener noreferrer">
            <span>{source.name}</span>
            <small>{source.url}</small>
          </a>
        </li>)}
      </ul>
    </details>}
  </article>
}
