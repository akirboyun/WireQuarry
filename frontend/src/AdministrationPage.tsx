import UserRangeFilter, {inUserRange, type UserRange} from './UserRangeFilter'
import {useEffect, useState} from 'react'
import {useMutation, useQuery, useQueryClient} from '@tanstack/react-query'
import {ArrowLeft, ClipboardList, Copy, Database, KeyRound, Mail, Plus, Shield, Users} from 'lucide-react'
import {api, json, type Capture, type HostlistStatus} from './api'
import {passwordLinkFragment, type Account} from './Accounts'
import {FactorCodeField} from './AccountSecurity'
import {ChoiceFilter, choicesOf, TextFilter, type FilterValue} from './FilterPicker'
import {useLanguage} from './i18n'
import TablePagination from './TablePagination'
import SmtpSettings, {type MailState} from './SmtpSettings'
import RegistrationSettings from './RegistrationSettings'
import LibrarySettings from './LibrarySettings'
import {countryLabel, positionLabel, ProfileLocationAndPosition, ProfileSelect} from './ProfileSelect'
import type {AdminGuidePage} from './pageTours'
import {Button, Dialog, Loading, Placeholder} from './ui'

type Profile = {first_name: string; last_name: string; email: string; organization: string; country: string; position: string; locale: 'tr' | 'en'}
type User = Account & {[K in keyof Profile]: Profile[K] | null} & {
  created_at: string; removed_at: string | null; suspended_at: string | null; last_login_at: string | null;
  capture_count: number; packet_count: number; active_sessions: number;
  email_verified: boolean | null;
}
type PasswordLink = {token: string; expires_at: number}
type UserPage<T> = {items: T[]; has_more: boolean}
type Audit = {id: number; action: string; at: string; actor: string; target?: string}
type SecurityAction = 'suspend' | 'activate' | 'require_mfa' | 'optional_mfa' | 'reset_mfa'
type Action = 'create' | 'edit' | 'link' | 'remove' | 'sessions' | 'mail' | 'mail-test' | SecurityAction
type AdminTab = 'users' | 'security' | 'audit' | 'smtp' | 'libraries'
const securityLabels: Record<SecurityAction, string> = {
  suspend: 'Hesabı askıya al', activate: 'Hesabı yeniden aç', require_mfa: 'İki adımlı doğrulamayı zorunlu kıl',
  optional_mfa: 'İki adımlı doğrulamayı isteğe bağlı yap', reset_mfa: 'İki adımlı doğrulamayı sıfırla',
}
const isSecurityAction = (action: Action): action is SecurityAction => Object.hasOwn(securityLabels, action)
const adminTabs = [{id: 'users', label: 'Kullanıcılar', icon: Users}, {id: 'security', label: 'Güvenlik', icon: Shield},
  {id: 'audit', label: 'Denetim kayıtları', icon: ClipboardList}, {id: 'smtp', label: 'E-posta / SMTP', icon: Mail},
  {id: 'libraries', label: 'Kütüphaneler', icon: Database}] as const
const usersKey = ['administration', 'users'] as const
const auditLabels: Record<string, string> = {
  bootstrap: 'Yönetici hesabı oluşturuldu', login: 'Başarılı giriş', create_user: 'Hesap oluşturuldu',
  self_registration: 'Kullanıcı kaydoldu', registration_settings_saved: 'Kayıt ayarları güncellendi',
  library_downloads_enabled: 'Kütüphane indirmeleri açıldı', library_downloads_disabled: 'Kütüphane indirmeleri kapatıldı',
  password_policy_saved: 'Parola politikası kaydedildi.',
  change_password: 'Parola değiştirildi', reset_admin: 'Yönetici parolası sıfırlandı',
  issue_password_link: 'Parola bağlantısı oluşturuldu', complete_password_link: 'Bağlantıyla parola belirlendi',
  revoke_sessions: 'Oturumlar sonlandırıldı', remove_user: 'Erişim kaldırıldı', revoke_one_session: 'Oturum sonlandırıldı',
  update_profile: 'Profil güncellendi', suspend: 'Hesap askıya alındı', activate: 'Hesap yeniden açıldı',
  enable_mfa: 'İki adımlı doğrulama açıldı', disable_mfa: 'İki adımlı doğrulama kapatıldı',
  require_mfa: 'İki adımlı doğrulama zorunlu kılındı', optional_mfa: 'İki adımlı doğrulama isteğe bağlı yapıldı',
  reset_mfa: 'İki adımlı doğrulama sıfırlandı', use_recovery_code: 'Kurtarma kodu kullanıldı',
  rotate_recovery_codes: 'Kurtarma kodları yenilendi', smtp_test_requested: 'SMTP testi başlatıldı',
  smtp_test_sent: 'SMTP test e-postası gönderildi', smtp_settings_saved: 'SMTP ayarları kaydedildi.',
  smtp_test_failed: 'SMTP testi başarısız oldu', password_mail_requested: 'Hesap e-postası istendi',
  password_mail_sent: 'Hesap e-postası gönderildi',
  login_rejected: 'Başarısız giriş', mfa_rejected: 'Başarısız ikinci doğrulama',

}

const textColumns = {username: 'Kullanıcı adı', name: 'Ad soyad', email: 'E-posta'} as const
const rangeColumns = {last_login_at: 'Son başarılı giriş', capture_count: 'Yakalamalar', packet_count: 'Yüklenen paketler', active_sessions: 'Etkin oturumlar'} as const
const textKeys = Object.keys(textColumns) as (keyof typeof textColumns)[]
const rangeKeys = Object.keys(rangeColumns) as (keyof typeof rangeColumns)[]
const emptyText = {username: '', name: '', email: ''}
const normalizeSearch = (s: string) => s.trim().toLowerCase().replace(/i\u0307|ı/g, 'i')
const fullName = (user: User) => [user.first_name, user.last_name].filter(Boolean).join(' ')

const status = (user: User) => user.removed_at ? 'Erişimi kaldırılmış' : user.suspended_at ? 'Askıda' : user.must_change_password ? 'Parola kurulumu bekleniyor' : 'Etkin'

export default function AdministrationPage({openCapture, guideChanged, library, libraryError,
  retryLibrary, refreshingLibrary, refreshLibrary, sessionId}: {
  openCapture: (id: number) => void; guideChanged: (page: AdminGuidePage) => void;
  library?: HostlistStatus; libraryError: Error | null; retryLibrary: () => void;
  refreshingLibrary: boolean; refreshLibrary: () => void; sessionId?: number;
}) {
  const {t, number, locale, language} = useLanguage()
  const dateFormat = new Intl.DateTimeFormat(locale, {dateStyle: 'medium', timeStyle: 'short'})
  const date = (value: string | null) => value ? dateFormat.format(new Date(value)) : '—'
  const cache = useQueryClient()
  const [tab, setTab] = useState<AdminTab>('users')
  const [selectedId, setSelectedId] = useState<number>()
  const [action, setAction] = useState<Action>()
  const [text, setText] = useState(emptyText)
  const [ranges, setRanges] = useState<Partial<Record<keyof typeof rangeColumns, UserRange>>>({})
  const [search, setSearch] = useState('')
  const [state, setState] = useState<FilterValue>()
  const [role, setRole] = useState<FilterValue>()
  const [page, setPage] = useState(1)
  const [size, setSize] = useState(20)
  const [notice, setNotice] = useState('')
  const users = useQuery({queryKey: usersKey, queryFn: ({signal}) => api<User[]>('/auth/users?include_removed=true', {signal}),
    refetchOnWindowFocus: 'always'})
  const mailState = useQuery({queryKey: ['administration', 'mail'], queryFn: () => api<MailState>('/auth/users/mail')})
  const all = users.data ?? []
  const administrator = all.find(user => user.role === 'admin')

  const selected = all.find(user => user.id === selectedId)
  const guidePage: AdminGuidePage = tab === 'users' ? selected ? 'admin-profile' : 'administration' : `admin-${tab}`
  useEffect(() => guideChanged(guidePage), [guidePage, guideChanged])
  const states = choicesOf(state)
  const roles = choicesOf(role)
  const filterLabel = (name: string) => t('{name} sütun filtresi', {name: t(name)})
  const active = search || states.length || roles.length || textKeys.some(key => text[key]) || rangeKeys.some(key => ranges[key])
  function clearFilters() {
    setSearch('')
    setText(emptyText)
    setRanges({})
    setState(undefined)
    setRole(undefined)
    setPage(1)
  }
  const query = normalizeSearch(search)
  const matches = all.filter(user => {
    if (states.length ? !states.includes(status(user)) : user.removed_at !== null) return false
    if (roles.length && !roles.includes(user.role)) return false
    const fields = {username: user.username, name: fullName(user), email: user.email ?? ''}
    if (query && ![...Object.values(fields), user.organization ?? ''].some(value => normalizeSearch(value).includes(query))) return false
    return textKeys.every(key => !text[key] || normalizeSearch(fields[key]).includes(normalizeSearch(text[key]))) &&
      rangeKeys.every(key => inUserRange(user[key], ranges[key]))
  })
  const current = Math.min(page, Math.max(1, Math.ceil(matches.length / size)))
  const total = all.reduce((sum, user) => sum + user.packet_count, 0)
  const uploads = all.reduce((sum, user) => sum + user.capture_count, 0)
  function openUser(id: number) {
    setNotice('')
    setTab('users')
    setSelectedId(id)
    void users.refetch()
  }
  function applied(message: string) {
    setNotice(message)
    void cache.invalidateQueries({queryKey: usersKey})
    void cache.invalidateQueries({queryKey: ['administration', 'details']})
    void cache.invalidateQueries({queryKey: ['administration', 'mail']})
    void cache.invalidateQueries({queryKey: ['administration', 'events']})
  }
  return <article className="administration-page">
    <header className="dashboard-heading">
      <div><h1>{t('Yönetim paneli')}</h1></div>
      {tab === 'users' && <Button data-tour="admin-add-user" variant="primary" onClick={() => {setNotice(''); setAction('create')}}><Plus size={16}/>{t('Kullanıcı ekle')}</Button>}
    </header>
    <nav aria-label={t('Yönetim bölümleri')} className="chips administration-nav">
      {adminTabs.map(({id, label, icon: Icon}) => <Button key={id} data-tour={`admin-${id}`} aria-pressed={tab === id}
        variant={tab === id ? 'primary' : 'secondary'} onClick={() => {setTab(id); setSelectedId(undefined); setNotice('')}}><Icon size={16}/>{t(label)}</Button>)}
    </nav>
    {!!notice && <p role="status" className="notice">{t(notice)}</p>}
    {tab === 'libraries' ? <LibrarySettings library={library} error={libraryError} retry={retryLibrary}
      refreshing={refreshingLibrary} refresh={refreshLibrary} sessionId={sessionId}/> : tab === 'audit' ? <GlobalAudit/> : tab === 'smtp' ?
      <SmtpSettings state={mailState.data} error={mailState.error?.message} retry={() => void mailState.refetch()}
        applied={applied} actorFactor={administrator?.mfa_enabled === true} test={() => setAction('mail-test')}/> : users.isPending ? <Loading/> : users.error ? <Placeholder error title={t('Veri alınamadı')} message={t(users.error.message)}>
      <Button onClick={() => void users.refetch()}>{t('Tekrar dene')}</Button>
    </Placeholder> : tab === 'security' ?
      <SecurityOverview users={all} openUser={openUser} actorFactor={administrator?.mfa_enabled === true}/> : selected ? <>
      <Button variant="ghost" onClick={() => {setSelectedId(undefined); setNotice('')}}><ArrowLeft size={16}/>{t('Kullanıcılara dön')}</Button>
      <section className="panel administration-profile">
        <header className="administration-profile-heading">
          <div><h2>{selected.username}</h2><span className="alert-state">{t(status(selected))}</span></div>
          {!selected.removed_at && <div className="chips">
            <Button onClick={() => setAction('edit')}>{t('Profili düzenle')}</Button>
            {selected.role === 'user' && <>
              {!selected.suspended_at && <>
                <Button onClick={() => setAction('link')}><KeyRound size={16}/>{t(selected.must_change_password ? 'Yeni davet bağlantısı oluştur' : 'Parolayı sıfırla')}</Button>
                {mailState.data?.links_enabled && selected.email && selected.email_verified !== false &&
                  <Button onClick={() => setAction('mail')}>{t('Parola bağlantısını e-postala')}</Button>}
                <Button onClick={() => setAction('sessions')} disabled={users.isFetching || !selected.active_sessions}>{t('Oturumları sonlandır')}</Button>
              </>}
              <Button onClick={() => setAction(selected.suspended_at ? 'activate' : 'suspend')}>
                {t(securityLabels[selected.suspended_at ? 'activate' : 'suspend'])}</Button>
              <Button onClick={() => setAction(selected.mfa_required ? 'optional_mfa' : 'require_mfa')}>
                {t(securityLabels[selected.mfa_required ? 'optional_mfa' : 'require_mfa'])}</Button>
              {selected.mfa_enabled && <Button onClick={() => setAction('reset_mfa')}>{t(securityLabels.reset_mfa)}</Button>}
              <Button variant="ghost" onClick={() => setAction('remove')}>{t('Erişimi kaldır')}</Button>
            </>}
          </div>}
        </header>
        <dl className="administration-metrics">
          <div><dt>{t('Ad soyad')}</dt><dd>{[selected.first_name, selected.last_name].filter(Boolean).join(' ') || '—'}</dd></div>
          <div><dt>{t('E-posta')}</dt><dd>{selected.email || '—'}</dd>
            {selected.email && selected.email_verified !== null &&
              <small className="muted">{t(selected.email_verified ? 'E-posta doğrulandı' : 'E-posta doğrulanmadı')}</small>}
          </div>
          <div><dt>{t('Ülke')}</dt><dd>{selected.country ? countryLabel(selected.country, language) : '—'}</dd></div>
          <div><dt>{t('Pozisyon')}</dt><dd>{selected.position ? positionLabel(selected.position, language) : '—'}</dd></div>
          <div><dt>{t('Kurum')}</dt><dd>{selected.organization || '—'}</dd></div>
          <div><dt>{t('E-posta dili')}</dt><dd>{t(selected.locale === 'en' ? 'İngilizce' : 'Türkçe')}</dd></div>
          <div><dt>{t('İki adımlı doğrulama')}</dt><dd>{t(factorStatus(selected))}</dd></div>
          <div><dt>{t('Rol')}</dt><dd>{t(selected.role === 'admin' ? 'Yönetici' : 'Kullanıcı')}</dd></div>
          <div><dt>{t('Oluşturulma zamanı')}</dt><dd>{date(selected.created_at)}</dd></div>
          <div><dt>{t('Son başarılı giriş')}</dt><dd>{date(selected.last_login_at)}</dd></div>
          {selected.removed_at && <div><dt>{t('Erişim kapanış zamanı')}</dt><dd>{date(selected.removed_at)}</dd></div>}
          <div><dt>{t('Etkin oturumlar')}</dt><dd>{number(selected.active_sessions)}</dd></div>
          <div><dt>{t('Tamamlanan yakalamalar')}</dt><dd>{number(selected.capture_count)}</dd></div>
          <div><dt>{t('Yüklenen paketler')}</dt><dd>{number(selected.packet_count)}</dd></div>
        </dl>
      </section>
      <AccountDetails key={selected.id} user={selected} openCapture={openCapture}/>
    </> : <>
      <dl className="administration-metrics administration-overview">
        <div className="panel"><dt>{t('Açık hesaplar')}</dt><dd>{number(all.filter(user => !user.removed_at).length)}</dd></div>
        <div className="panel"><dt>{t('Tamamlanan yakalamalar')}</dt><dd>{number(uploads)}</dd></div>
        <div className="panel"><dt>{t('Yüklenen paketler')}</dt><dd>{number(total)}</dd></div>
      </dl>
      <div className="chips administration-filters">
        <TextFilter label={t('Kullanıcı ara')} value={search} change={value => {setSearch(value); setPage(1)}}/>
        {!!active && <Button variant="ghost" onClick={clearFilters}>{t('Tüm filtreleri temizle')}</Button>}
      </div>
      <section className="panel administration-table admin-users">
        <div className="administration-scroll">
          <table aria-label={t('Kullanıcılar')}>
            <thead><tr>
              {textKeys.map(key => <th scope="col" key={key} aria-label={t(textColumns[key])}>
                <div className="column-filter" data-filter-active={!!text[key]}>
                  <span>{t(textColumns[key])}</span>
                  <TextFilter compact label={filterLabel(textColumns[key])} value={text[key]}
                    change={value => {setText({...text, [key]: value}); setPage(1)}}/>
                </div>
              </th>)}
              <th scope="col" aria-label={t('Rol')}>
                <div className="column-filter" data-filter-active={!!roles.length}>
                  <span>{t('Rol')}</span>
                  <ChoiceFilter compact label={filterLabel('Rol')} value={role}
                    options={[{value: 'admin', label: t('Yönetici')}, {value: 'user', label: t('Kullanıcı')}]}
                    change={value => {setRole(value); setPage(1)}}/>
                </div>
              </th>
              <th scope="col" aria-label={t('Hesap durumu')}>
                <div className="column-filter" data-filter-active={!!states.length}>
                  <span>{t('Hesap durumu')}</span>
                  <ChoiceFilter compact label={filterLabel('Hesap durumu')} value={state}
                    options={['Etkin', 'Parola kurulumu bekleniyor', 'Askıda', 'Erişimi kaldırılmış'].map(value => ({value, label: t(value)}))}
                    change={value => {setState(value); setPage(1)}}/>
                </div>
              </th>
              {rangeKeys.map(key => <th scope="col" key={key} aria-label={t(rangeColumns[key])}>
                <div className="column-filter" data-filter-active={!!ranges[key]}>
                  <span>{t(rangeColumns[key])}</span>
                  <UserRangeFilter date={key === 'last_login_at'} label={filterLabel(rangeColumns[key])} value={ranges[key]}
                    change={value => {setRanges({...ranges, [key]: value}); setPage(1)}}/>
                </div>
              </th>)}
              <th scope="col">{t('İşlemler')}</th>
            </tr></thead>
            <tbody>{matches.slice((current - 1) * size, current * size).map(user =>
              <tr key={user.id}>
                <th scope="row"><button className="device-cell-button" onClick={() => openUser(user.id)}>{user.username}</button></th>
                <td>{fullName(user) || '—'}</td>
                <td>{user.email || '—'}</td>
                <td>{t(user.role === 'admin' ? 'Yönetici' : 'Kullanıcı')}</td>
                <td><span className="alert-state">{t(status(user))}</span></td>
                <td>{date(user.last_login_at)}</td>
                <td>{number(user.capture_count)}</td>
                <td>{number(user.packet_count)}</td>
                <td>{number(user.active_sessions)}</td>
                <td><Button variant="ghost" onClick={() => openUser(user.id)}
                  aria-label={t('{name} hesap ayrıntısı', {name: user.username})}>{t('Ayrıntı')}</Button></td>
              </tr>)}</tbody>
          </table>
        </div>
        {!matches.length && <Placeholder title={t('Eşleşen kayıt bulunamadı')}/>}
        <TablePagination total={matches.length} page={current} size={size} sizes={[20, 50, 100]} hasMore={current * size < matches.length}
          changePage={setPage} changeSize={value => {setSize(value); setPage(1)}}/>
      </section>
    </>}
    {action && <UserAction key={action} action={action} user={selected} testRecipient={mailState.data?.test_destination ?? ''} actorFactor={administrator?.mfa_enabled === true} close={() => setAction(undefined)} applied={applied}/>}
  </article>
}

function AccountDetails({user, openCapture}: {user: User; openCapture: (id: number) => void}) {
  const {t, number, bytes, locale} = useLanguage()
  const [tab, setTab] = useState<'captures' | 'audit'>('captures')
  const [page, setPage] = useState(1)
  const [size, setSize] = useState(20)
  const query = useQuery({queryKey: ['administration', 'details', user.id, tab, page, size], queryFn: ({signal}) =>
    api<UserPage<Capture | Audit>>(`/auth/users/${user.id}/${tab}?number=${page}&size=${size}`, {signal})})
  const date = (value: string) => value ? new Intl.DateTimeFormat(locale, {dateStyle: 'medium', timeStyle: 'short'}).format(new Date(value)) : '—'
  const labels: Record<string, string> = {ready: 'Analiz hazır', importing: 'İçe aktarılıyor', cancelled: 'İptal edildi', error: 'Hata'}
  const items = query.data?.items ?? []
  return <section className="panel administration-table" aria-label={t('Hesap kayıtları')}>
    <div className="chips administration-filters">
      <Button aria-pressed={tab === 'captures'} onClick={() => {setPage(1); setTab('captures')}}>{t('Yakalamalar')}</Button>
      <Button aria-pressed={tab === 'audit'} onClick={() => {setPage(1); setTab('audit')}}>{t('Hesap geçmişi')}</Button>
    </div>
    {query.isPending ? <Loading/> : query.error ? <Placeholder error title={t('Veri alınamadı')} message={t(query.error.message)}/> :
      <div className="administration-scroll">
        {tab === 'captures' ? <table aria-label={t('Kullanıcının yakalamaları')}>
          <thead><tr>{['Dosya adı', 'Yükleme zamanı', 'Durum', 'Paket', 'Boyut', 'İşlemler'].map(label =>
            <th key={label} scope="col">{t(label)}</th>)}</tr></thead>
          <tbody>{(items as Capture[]).map(capture => <tr key={capture.id}>
            <th scope="row">{capture.filename}</th><td>{date(capture.imported_at)}</td>
            <td>{t(labels[capture.status])}{capture.hidden_at && ` · ${t('Gizli')}`}</td>
            <td>{number(capture.total_packets ?? 0)}</td><td>{bytes(capture.file_size)}</td>
            <td>{capture.status === 'ready' && !capture.hidden_at &&
              <Button variant="ghost" onClick={() => openCapture(capture.id)}>{t('Paket listesini aç')}</Button>}</td>
          </tr>)}</tbody>
        </table> : <table aria-label={t('Hesap geçmişi')}>
          <thead><tr>{['İşlem', 'İşlemi yapan', 'Zaman'].map(label => <th key={label} scope="col">{t(label)}</th>)}</tr></thead>
          <tbody>{(items as Audit[]).map(event => <tr key={event.id}>
            <td>{t(auditLabels[event.action] ?? event.action)}</td><td>{event.actor}</td><td>{date(event.at)}</td>
          </tr>)}</tbody>
        </table>}
        {!items.length && <Placeholder title={t('Eşleşen kayıt bulunamadı')}/>}
      </div>}
    <TablePagination page={page} size={size} sizes={[20, 50, 100]} hasMore={!!query.data?.has_more}
      changePage={setPage} changeSize={value => {setSize(value); setPage(1)}}/>
  </section>
}

function UserAction({action, user, testRecipient, actorFactor, close, applied}: {
  action: Action; user?: User; testRecipient: string; actorFactor: boolean; close: () => void; applied: (message: string) => void;
}) {
  const {t, locale} = useLanguage()
  const [username, setUsername] = useState('')
  const [recipient, setRecipient] = useState(testRecipient)
  const {language} = useLanguage()
  const [profile, setProfile] = useState<Profile>({first_name: user?.first_name ?? '', last_name: user?.last_name ?? '',
    email: user?.email ?? '', organization: user?.organization ?? '', country: user?.country ?? '',
    position: user?.position ?? '', locale: user?.locale ?? language})
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [requireFactor, setRequireFactor] = useState(false)
  const reauthenticate = (action === 'edit' && profile.email.trim() !== (user?.email ?? '')) ||
    action === 'link' || action === 'mail' || action === 'mail-test' || isSecurityAction(action) ||
    (actorFactor && (action === 'sessions' || action === 'remove'))
  const [link, setLink] = useState<PasswordLink>()
  const [copied, setCopied] = useState(false)
  const mutation = useMutation({
    gcTime: 0,
    mutationFn: async () => {
      if (action === 'create') return (await api<{password_link: PasswordLink}>('/auth/users',
        json({username, ...profile, mfa_required: requireFactor}))).password_link
      const credentials = reauthenticate ? {current_password: password, ...(actorFactor && {code})} : {}
      if (action === 'mail-test') return api<void>('/auth/users/mail/test', json({...credentials, recipient}))
      const target = `/auth/users/${user!.id}`
      if (action === 'edit') return api<void>(target, json({...profile, ...credentials}, 'PATCH'))
      if (action === 'link') return api<PasswordLink>(target + '/password-link', json(credentials))
      if (action === 'mail') return api<void>(target + '/mail', json(credentials))
      if (isSecurityAction(action)) return api<void>(target + '/security', json({...credentials, operation: action}))
      if (action === 'remove') return api<void>(target, reauthenticate ? json(credentials, 'DELETE') : {method: 'DELETE'})
      return api<void>(target + '/revoke-sessions', reauthenticate ? json(credentials) : {method: 'POST'})
    },
    onSuccess: result => {
      setPassword('')
      setCode('')
      if (result && result.token) setLink(result)
      else close()
      applied({create: 'Hesap oluşturuldu', edit: 'Profil güncellendi', link: 'Parola bağlantısı oluşturuldu',
        remove: 'Erişim kaldırıldı', sessions: 'Oturumlar sonlandırıldı', mail: 'Hesap e-postası gönderildi',
        'mail-test': 'SMTP test e-postası gönderildi', suspend: 'Hesap askıya alındı', activate: 'Hesap yeniden açıldı',
        require_mfa: 'İki adımlı doğrulama zorunlu kılındı', optional_mfa: 'İki adımlı doğrulama isteğe bağlı yapıldı',
        reset_mfa: 'İki adımlı doğrulama sıfırlandı'}[action])
    },
  })
  const title = isSecurityAction(action) ? securityLabels[action] :
    {create: 'Kullanıcı ekle', edit: 'Profili düzenle', link: user?.must_change_password ? 'Yeni davet bağlantısı oluştur' : 'Parolayı sıfırla',
      remove: 'Erişimi kaldır', sessions: 'Oturumları sonlandır', mail: 'Parola bağlantısını e-postala',
      'mail-test': 'Test e-postası gönder'}[action]
  const url = link ? window.location.origin + window.location.pathname + passwordLinkFragment + link.token : ''
  return <Dialog title={t(link ? 'Tek kullanımlık hesap bağlantısı' : title)} close={close} dismissible={!mutation.isPending}
    guide={link ? 'invitation' : action === 'create' || action === 'edit' ? 'user-editor' : undefined}>
    {link ? <div className="account-form" data-tour="account-link">
      <p>{t('Bağlantıyı kimliğini doğruladığınız kullanıcıyla güvenli bir kanaldan paylaşın.')}</p>
      <label>{t('Hesap bağlantısı')}<input readOnly value={url} onFocus={event => event.target.select()}/></label>
      <small>{t('Son geçerlilik zamanı')} · {new Intl.DateTimeFormat(locale, {dateStyle: 'medium', timeStyle: 'short'}).format(link.expires_at * 1000)}</small>
      <Button onClick={() => {void navigator.clipboard?.writeText(url).then(() => setCopied(true), () => setCopied(false))}}>
        <Copy size={16}/>{t(copied ? 'Kopyalandı' : 'Bağlantıyı kopyala')}
      </Button>
    </div> : <form className="account-form" onSubmit={event => {event.preventDefault(); if (!mutation.isPending) mutation.mutate()}}>
      {action === 'create' && <label>{t('Kullanıcı adı')}<input required minLength={3} maxLength={64} autoComplete="off" autoCapitalize="none"
        value={username} onChange={event => setUsername(event.target.value)}/></label>}
      {(action === 'create' || action === 'edit') && <ProfileFields value={profile} change={setProfile}/>}
      {action === 'create' && <label className="inline-check"><input type="checkbox" checked={requireFactor}
        onChange={event => setRequireFactor(event.target.checked)}/>{t('İki adımlı doğrulama zorunlu')}</label>}
      {isSecurityAction(action) && <p>{t(securityHelp[action])}</p>}
      {action === 'mail' && <p>{t('Parola bağlantısı {email} adresine gönderilecek.', {email: user?.email ?? ''})}</p>}
      {action === 'mail-test' && <label>{t('Test alıcısı')}<input type="email" required maxLength={254}
        value={recipient} onChange={event => setRecipient(event.target.value)}/></label>}
      {reauthenticate && <label>{t('Yönetici parolanız')}<input type="password" required maxLength={256} autoComplete="current-password"
        value={password} onChange={event => setPassword(event.target.value)}/></label>}
      {reauthenticate && actorFactor && <FactorCodeField value={code} change={setCode}/>}
      {action === 'remove' && <p>{t('{name} kullanıcısının erişimi kaldırılacak. Yüklediği yakalamalar yönetici için saklanacak.', {name: user!.username})}</p>}
      {action === 'sessions' && <p>{t('{name} kullanıcısının açık oturumları sonlandırılacak.', {name: user!.username})}</p>}
      {mutation.error && <p role="alert" className="form-error">{t(mutation.error.message)}</p>}
      <div className="dialog-actions">
        <Button type="button" onClick={close} disabled={mutation.isPending}>{t('Vazgeç')}</Button>
        <Button variant="primary" disabled={mutation.isPending}>{t(action === 'link' ? 'Bağlantı oluştur' : action === 'edit' ? 'Kaydet' : title)}</Button>
      </div>
    </form>}
  </Dialog>
}

const securityHelp: Record<SecurityAction, string> = {
  suspend: 'Hesabın açık oturumları kapanır. Yakalamalar ve hesap geçmişi saklanır.',
  activate: 'Kullanıcı mevcut parolasıyla yeniden giriş yapabilir.',
  require_mfa: 'Açık oturumlar kapanır. Kullanıcı bir sonraki girişte doğrulama uygulamasını kurar.',
  optional_mfa: 'Kullanıcı kendi hesabında iki adımlı doğrulamayı yönetebilir.',
  reset_mfa: 'Açık oturumlar, doğrulama anahtarı ve kurtarma kodları iptal edilir. Kullanıcı bir sonraki girişte yeniden kurulum yapar.',
}

function ProfileFields({value, change}: {value: Profile; change: (value: Profile) => void}) {
  const {t} = useLanguage()
  return <div className="admin-profile-fields">
    <label>{t('Ad')}<input autoComplete="off" maxLength={80} value={value.first_name}
      onChange={event => change({...value, first_name: event.target.value})}/></label>
    <label>{t('Soyad')}<input autoComplete="off" maxLength={80} value={value.last_name}
      onChange={event => change({...value, last_name: event.target.value})}/></label>
    <label>{t('E-posta')}<input type="email" autoComplete="off" maxLength={254} value={value.email}
      onChange={event => change({...value, email: event.target.value})}/></label>
    <label>{t('Kurum')}<input autoComplete="off" maxLength={120} value={value.organization}
      onChange={event => change({...value, organization: event.target.value})}/></label>
    <ProfileLocationAndPosition country={value.country} position={value.position}
      changeCountry={country => change({...value, country})}
      changePosition={position => change({...value, position})}/>
    <ProfileSelect label={t('E-posta dili')} value={value.locale}
      options={[{value: 'tr', label: 'Türkçe'}, {value: 'en', label: 'English'}]}
      change={locale => change({...value, locale: locale === 'en' ? 'en' : 'tr'})}/>
  </div>
}

function factorStatus(user: User) {
  if (user.mfa_enabled) return 'Açık'
  return user.mfa_required ? 'Kurulum gerekli' : 'Kapalı'
}

function SecurityOverview({users, openUser, actorFactor}: {users: User[]; openUser: (id: number) => void; actorFactor: boolean}) {
  const {t, number} = useLanguage()
  const [factorFilter, setFactorFilter] = useState<FilterValue>()
  const [page, setPage] = useState(1)
  const [size, setSize] = useState(20)
  const active = users.filter(user => !user.removed_at && !user.suspended_at)
  const factors = choicesOf(factorFilter)
  const matches = users.filter(user => !user.removed_at && (!factors.length || factors.includes(factorStatus(user))))
  const current = Math.min(page, Math.max(1, Math.ceil(matches.length / size)))
  return <>
    <dl className="administration-metrics administration-overview">
      <div className="panel"><dt>{t('İki adımlı doğrulama açık')}</dt><dd>{number(active.filter(user => user.mfa_enabled).length)}</dd></div>
      <div className="panel"><dt>{t('Doğrulama kurulumu bekleniyor')}</dt><dd>{number(active.filter(user => user.mfa_required && !user.mfa_enabled).length)}</dd></div>
      <div className="panel"><dt>{t('Askıdaki hesaplar')}</dt><dd>{number(users.filter(user => user.suspended_at && !user.removed_at).length)}</dd></div>
    </dl>
    <RegistrationSettings factor={actorFactor}/>
    <section className="panel administration-table admin-auxiliary">
      <div className="chips administration-filters">
        <ChoiceFilter label="İki adımlı doğrulama" value={factorFilter}
          options={['Açık', 'Kurulum gerekli', 'Kapalı'].map(value => ({value, label: t(value)}))}
          change={value => {setFactorFilter(value); setPage(1)}}/>
      </div>
      <div className="administration-scroll"><table aria-label={t('Kullanıcı güvenliği')}>
        <thead><tr>{['Kullanıcı adı', 'Hesap durumu', 'İki adımlı doğrulama', 'Etkin oturumlar', 'İşlemler'].map(label =>
          <th key={label} scope="col">{t(label)}</th>)}</tr></thead>
        <tbody>{matches.slice((current - 1) * size, current * size).map(user => <tr key={user.id}>
          <th scope="row">{user.username}</th><td>{t(status(user))}</td><td>{t(factorStatus(user))}</td>
          <td>{number(user.active_sessions)}</td><td><Button variant="ghost" onClick={() => openUser(user.id)}>{t('Ayrıntı')}</Button></td>
        </tr>)}</tbody>
      </table></div>
      {!matches.length && <Placeholder title={t('Eşleşen kayıt bulunamadı')}/>}
      <TablePagination total={matches.length} page={current} size={size} sizes={[20, 50, 100]} hasMore={current * size < matches.length}
        changePage={setPage} changeSize={value => {setSize(value); setPage(1)}}/>
    </section>
  </>
}

function GlobalAudit() {
  const {t, locale} = useLanguage()
  const [filter, setFilter] = useState('')
  const [user, setUser] = useState('')
  const [page, setPage] = useState(1)
  const [size, setSize] = useState(20)
  const params = new URLSearchParams({number: String(page), size: String(size), action: filter, username: user})
  const query = useQuery({queryKey: ['administration', 'events', params.toString()], queryFn: ({signal}) =>
    api<UserPage<Audit>>('/auth/users/events?' + params, {signal})})
  const date = new Intl.DateTimeFormat(locale, {dateStyle: 'medium', timeStyle: 'short'})
  const rows = query.data?.items ?? []
  return <section className="panel administration-table admin-auxiliary">
    <div className="chips administration-filters">
      <TextFilter label={t('Kullanıcı ara')} value={user} change={value => {setUser(value); setPage(1)}}/>
      <ChoiceFilter label="İşlem" single value={filter || undefined}
        options={Object.entries(auditLabels).map(([value, label]) => ({value, label: t(label)}))}
        change={value => {setFilter(typeof value === 'string' ? value : ''); setPage(1)}}/>
      <Button onClick={() => void query.refetch()}>{t('Yenile')}</Button>
    </div>
    {query.isPending ? <Loading/> : query.error ?
      <Placeholder error title={t('Veri alınamadı')} message={t(query.error.message)}/> : <>
      <div className="administration-scroll"><table aria-label={t('Denetim kayıtları')}>
        <thead><tr>{['Zaman', 'İşlem', 'İşlemi yapan', 'Etkilenen hesap'].map(label => <th key={label} scope="col">{t(label)}</th>)}</tr></thead>
        <tbody>{rows.map(event => <tr key={event.id}>
          <td>{date.format(new Date(event.at))}</td><td>{t(auditLabels[event.action] ?? event.action)}</td>
          <td>{event.actor}</td><td>{event.target ?? '—'}</td>
        </tr>)}</tbody>
      </table></div>
      {!rows.length && <Placeholder title={t('Eşleşen kayıt bulunamadı')}/>}
      <TablePagination page={page} size={size} sizes={[20, 50, 100]} hasMore={!!query.data?.has_more}
        changePage={setPage} changeSize={value => {setSize(value); setPage(1)}}/>
    </>}
  </section>
}
