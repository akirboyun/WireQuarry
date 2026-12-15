import {lazy, Suspense, useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode} from 'react'
import {QueryClient, QueryClientProvider, useMutation, useQuery} from '@tanstack/react-query'
import {Activity, Compass, KeyRound, LogOut, ShieldCheck} from 'lucide-react'
import {api, json, sessionExpiredEvent} from './api'
import AccountSecurity, {FactorCodeField, factorChallenge} from './AccountSecurity'
import {DetailRowsProvider} from './DetailRows'
import {useLanguage} from './i18n'
import LanguageSelector from './LanguageSelector'
import Turnstile from './Turnstile'
import {policyError, policySummary, usePasswordPolicy, type PasswordPolicy} from './passwordPolicy'
import type {RegistrationConfig} from './RegistrationSettings'
import {ProfileLocationAndPosition} from './ProfileSelect'
import {Button, Dialog, Loading, Placeholder} from './ui'

export interface Account {
  id: number
  username: string
  role: 'admin' | 'user'
  must_change_password: boolean
  mfa_required: boolean
  mfa_enabled: boolean
}

type AccountResponse = {account: Account | null; setup_required?: boolean}
const authChangeKey = 'wirequarry.account.change'
const captureViewsPrefix = 'wirequarry.capture-view.'
const AltchaCaptcha = lazy(() => import('./AltchaCaptcha'))
const IntroTour = lazy(() => import('./IntroTour'))

function clearCaptureViews() {
  for (const key of Object.keys(sessionStorage)) {
    if (key.startsWith(captureViewsPrefix)) sessionStorage.removeItem(key)
  }
}
for (const key of Object.keys(localStorage)) {
  if (key.startsWith('wirequarry.sensitive-findings.')) localStorage.removeItem(key)
}

export function captureViewKey(account: Account, session: number) {
  return `${captureViewsPrefix}${account.id}.${session}`
}
const passwordMax = 128
export const passwordLinkFragment = '#hesap-parolasi='

function initialPasswordLink() {
  const hash = window.location.hash
  const registrationFragment = '#kayit-onayla='
  if (hash.startsWith(registrationFragment)) return {token: hash.slice(registrationFragment.length), registration: true}
  if (hash.startsWith(passwordLinkFragment)) return {token: hash.slice(passwordLinkFragment.length), registration: false}
}

function announceChange() {
  localStorage.setItem(authChangeKey, String(Date.now()))
}

function AccountShell({children}: {children: ReactNode}) {
  const [client] = useState(() => new QueryClient({defaultOptions: {queries: {
    retry: 1, staleTime: 10_000, refetchOnWindowFocus: false,
  }}}))
  useEffect(() => () => client.clear(), [client])
  return <QueryClientProvider client={client}><DetailRowsProvider>
    {children}
  </DetailRowsProvider></QueryClientProvider>
}

export default function Accounts({renderApp}: {renderApp: (account: Account, change: (value: Account | null) => void) => ReactNode}) {
  const {t} = useLanguage()
  const [account, setAccount] = useState<Account | null>()
  const [setupRequired, setSetupRequired] = useState(false)
  const [setupSecurity, setSetupSecurity] = useState(false)
  const [passwordLink, setPasswordLink] = useState(initialPasswordLink)
  const [passwordSaved, setPasswordSaved] = useState(false)
  const [error, setError] = useState('')
  const [epoch, setEpoch] = useState(0)
  const verification = useRef(0)
  const currentId = useRef<number | undefined>(undefined)
  const verify = useCallback(async () => {
    const requested = ++verification.current
    try {
      const result = await api<AccountResponse>('/auth/me')
      if (requested !== verification.current) return
      if (!result.account || (currentId.current !== undefined && currentId.current !== result.account.id)) clearCaptureViews()
      currentId.current = result.account?.id
      setError('')
      setAccount(result.account)
      setSetupRequired(result.setup_required === true)
    } catch (failure) {
      if (requested !== verification.current) return
      setError((failure as Error).message)
      setAccount(previous => previous ?? null)
    }
  }, [])
  useEffect(() => {
    function capturePasswordLink() {
      const token = initialPasswordLink()
      if (token === undefined) return
      setPasswordSaved(false)
      setPasswordLink(token)
      window.history.replaceState(null, '', window.location.pathname + window.location.search)
    }
    capturePasswordLink()
    window.addEventListener('hashchange', capturePasswordLink)
    void verify()
    const timer = window.setInterval(() => void verify(), 15_000)
    const sync = (event: StorageEvent) => {
      if (event.key === authChangeKey) {
        clearCaptureViews()
        setAccount(undefined)
        setEpoch(value => value + 1)
        void verify()
      }
    }
    const refresh = () => {if (document.visibilityState === 'visible') void verify()}
    window.addEventListener('storage', sync)
    window.addEventListener(sessionExpiredEvent, verify)
    document.addEventListener('visibilitychange', refresh)
    return () => {
      window.clearInterval(timer)
      window.removeEventListener('hashchange', capturePasswordLink)
      window.removeEventListener('storage', sync)
      window.removeEventListener(sessionExpiredEvent, verify)
      document.removeEventListener('visibilitychange', refresh)
    }
  }, [verify])

  function changed(next: Account | null) {
    verification.current += 1
    if (!next || currentId.current !== next.id) clearCaptureViews()
    currentId.current = next?.id
    setError('')
    setAccount(next)
    setSetupRequired(false)
    setSetupSecurity(false)
    if (!next) window.history.replaceState(null, '', window.location.pathname + window.location.search)
    announceChange()
  }

  const needsFactor = account && !account.must_change_password && account.mfa_required && !account.mfa_enabled
  if (passwordLink === undefined && !passwordSaved && account && !account.must_change_password && !needsFactor && !setupSecurity) {
    return <AccountShell key={`${account.id}:${epoch}`}>{renderApp(account, changed)}</AccountShell>
  }
  return <main className="account-screen">
    <section className={`panel account-panel${setupRequired || setupSecurity ? " first-setup-panel" : ""}`}>
      <header className="account-heading">
        <div className="capture-icon"><Activity size={20}/></div>
        <h1>WireQuarry</h1>
        {!setupRequired && <LanguageSelector/>}
      </header>
      {setupRequired && !error ? <InitialSetup refresh={() => void verify()} done={next => {
        changed(next)
        setPasswordLink(undefined)
        setPasswordSaved(false)
        setSetupSecurity(true)
      }}/> : setupSecurity && account ? <AccountShell key={account.id}>
        <InitialSecurity done={() => setSetupSecurity(false)} changed={() => void verify()}/>
      </AccountShell> : passwordSaved ? <div className="account-form">
        <h2>{t('Parola kaydedildi')}</h2>
        <p role="status">{t('Yeni parolanızla giriş yapabilirsiniz.')}</p>
        <Button variant="primary" onClick={() => {setPasswordSaved(false); void verify()}}>{t('Girişe dön')}</Button>
      </div> : passwordLink !== undefined ? <PasswordLinkForm key={passwordLink.token} {...passwordLink}
        cancel={() => setPasswordLink(undefined)} done={() => {
          setPasswordLink(undefined); setPasswordSaved(true); announceChange(); void verify()
        }}/> : account === undefined ? <Loading/> : error ? <Placeholder error title={t('Veri alınamadı')} message={t(error)}>
        <Button onClick={() => void verify()}>{t('Tekrar dene')}</Button>
      </Placeholder> : needsFactor && account ? <AccountShell key={account.id}>
        <h2>{t('İki adımlı doğrulama')}</h2>
        <p>{t('Devam etmek için iki adımlı doğrulamayı kurun.')}</p>
        <AccountSecurity required changed={() => void verify()}/>
        <Logout done={changed}/>
      </AccountShell> : account ? <>
        <h2>{t('Parolanızı değiştirin')}</h2>
        {account.role === 'admin' && <p>{t('Kurulum dilini bayrak menüsünden seçin.')}</p>}
        <p className="muted">{t('Devam etmek için parolanızı değiştirin.')}</p>
        <PasswordForm done={changed} factor={account.mfa_enabled}/>
        <Logout done={changed}/>
      </> : <Login done={changed}/>}
    </section>
  </main>
}

function FormCaptcha({settings, action, onToken}: {
  settings: RegistrationConfig; action: 'login' | 'registration'; onToken: (token: string) => void;
}) {
  if (settings.captcha_provider === 'turnstile') {
    return <Turnstile siteKey={settings.site_key} action={action} onToken={onToken}/>
  }
  return <Suspense fallback={<Loading/>}><AltchaCaptcha action={action} onToken={onToken}/></Suspense>
}

function AuthFormTour({page, title}: {page: 'sign-in' | 'signup' | 'password-link' | 'initial-setup' | 'initial-security'; title: string}) {
  const {t} = useLanguage()
  const [open, setOpen] = useState(false)
  const toggle = useRef<HTMLButtonElement>(null)
  const close = () => {setOpen(false); toggle.current?.focus()}
  return <>
    <div className="auth-form-heading"><h2>{title}</h2>
      <Button type="button" ref={toggle} variant="ghost" className="icon-btn" aria-label={t('Form turu')}
        aria-pressed={open} title={t('Form turu')} onClick={() => open ? close() : setOpen(true)}><Compass size={17}/></Button>
    </div>
    {open && <Suspense fallback={null}><IntroTour inline admin={false} page={page}
      start={() => setOpen(true)} close={close} never={close}/></Suspense>}
  </>
}

function InitialSetup({done, refresh}: {done: (account: Account) => void; refresh: () => void}) {
  const {t, language} = useLanguage()
  const [token, setToken] = useState('')
  const [username, setUsername] = useState('')
  const [email, setEmail] = useState('')
  const [firstName, setFirstName] = useState('')
  const [lastName, setLastName] = useState('')
  const entry = usePasswordEntry()
  const setup = useMutation({
    gcTime: 0,
    mutationFn: () => api<{account: Account}>('/auth/setup', json({
      token: token.trim(), username, email, first_name: firstName, last_name: lastName, password: entry.password,
      locale: language,
    })),
    onSuccess: ({account}) => done(account),
    onError: error => {if (error.message === 'İlk kurulum tamamlanmış.') refresh()},
  })
  const error = entry.validation || setup.error?.message
  return <form className="account-form first-setup-form" onSubmit={event => {
    event.preventDefault()
    if (!setup.isPending && entry.validate()) setup.mutate()
  }}>
    <AuthFormTour page="initial-setup" title={t('İlk kurulum')}/>
    <div className="setup-language" data-tour="setup-language">
      <span>{t('Kurulum dili')}</span><LanguageSelector/>
    </div>
    <div className="setup-code" data-tour="setup-code">
      <label>{t('Kurulum kodu')}<input type="password" autoComplete="off" spellCheck={false}
        required minLength={43} maxLength={64} value={token} onChange={event => setToken(event.target.value)}/></label>
      <small>{t('Docker sunucusunda bu komutu çalıştırın. Kod 30 dakika geçerlidir.')}</small>
      <code>./docker/install.sh code</code>
    </div>
    <div className="setup-profile" data-tour="setup-profile">
      <label>{t('Ad')}<input autoComplete="given-name" required maxLength={80}
        value={firstName} onChange={event => setFirstName(event.target.value)}/></label>
      <label>{t('Soyad')}<input autoComplete="family-name" required maxLength={80}
        value={lastName} onChange={event => setLastName(event.target.value)}/></label>
      <label>{t('Kullanıcı adı')}<input autoComplete="username" autoCapitalize="none" spellCheck={false} required
        minLength={3} maxLength={64} value={username} onChange={event => setUsername(event.target.value)}/></label>
      <label>{t('E-posta')}<input type="email" autoComplete="email" required maxLength={254}
        value={email} onChange={event => setEmail(event.target.value)}/></label>
    </div>
    <div className="setup-password" data-tour="setup-password">
      <NewPasswordFields {...entry.fields}/>
    </div>
    {error && <p className="form-error" role="alert">{t(error)}</p>}
    <Button type="submit" data-tour="setup-submit" variant="primary" disabled={setup.isPending}>
      {t('Yönetici hesabını oluştur')}
    </Button>
  </form>
}

function InitialSecurity({done, changed}: {done: () => void; changed: () => void}) {
  const {t} = useLanguage()
  const [open, setOpen] = useState(false)
  return <div className="account-form">
    <AuthFormTour page="initial-security" title={t('Yönetici hesabı oluşturuldu')}/>
    <div data-tour="setup-2fa">
      <p>{t('İki adımlı doğrulamayı şimdi açabilir veya daha sonra hesap ayarlarından kurabilirsiniz.')}</p>
      {open ? <AccountSecurity changed={changed}/> :
        <Button type="button" onClick={() => setOpen(true)}>{t('İki adımlı doğrulamayı kur')}</Button>}
    </div>
    <Button type="button" variant="primary" data-tour="setup-done" onClick={done}>{t('Çalışma alanını aç')}</Button>
  </div>
}

function Login({done}: {done: (account: Account | null) => void}) {
  const {t} = useLanguage()
  const registration = useQuery({queryKey: ['public-registration'],
    queryFn: ({signal}) => api<RegistrationConfig>('/auth/registration', {signal})})
  const settings = registration.data
  const [showRegister, setShowRegister] = useState(false)
  const [captchaToken, setCaptchaToken] = useState('')
  const [captchaGeneration, setCaptchaGeneration] = useState(0)
  const challenge = settings && ['login', 'both'].includes(settings.captcha_mode)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [secondFactor, setSecondFactor] = useState(false)
  const login = useMutation({
    mutationFn: () => api<AccountResponse>('/auth/login', json({username, password, captcha_token: captchaToken, ...(secondFactor && {code})})),
    onError: error => {if (error.message === factorChallenge) setSecondFactor(true)},
    onSuccess: ({account}) => done(account),
    onSettled: () => {setCaptchaToken(''); setCaptchaGeneration(value => value + 1)},
  })
  if (showRegister && settings?.enabled) return <Register settings={settings} close={() => setShowRegister(false)}/>
  return <form className="account-form" onSubmit={event => {
    event.preventDefault()
    if (settings && !login.isPending && (!challenge || captchaToken)) login.mutate()
  }}>
    <AuthFormTour page="sign-in" title={t('Oturum aç')}/>
    <label>{t('Kullanıcı adı')}<input name="username" autoComplete="username" autoCapitalize="none" required
      maxLength={64} value={username} readOnly={secondFactor} onChange={event => setUsername(event.target.value)}/></label>
    <label>{t('Parola')}<input name="password" type="password" autoComplete="current-password" required
      maxLength={passwordMax * 2} value={password} readOnly={secondFactor} onChange={event => setPassword(event.target.value)}/></label>
    {secondFactor && <FactorCodeField value={code} change={setCode} recovery/>}
    {login.error && login.error.message !== factorChallenge && <p className="form-error" role="alert">{t(login.error.message)}</p>}
    {secondFactor && <Button type="button" variant="ghost" disabled={login.isPending} onClick={() => {
      setPassword(''); setCode(''); setSecondFactor(false); login.reset()
    }}>{t('Giriş bilgilerini değiştir')}</Button>}
    {registration.error && <p className="form-error" role="alert">{t(registration.error.message)}{' '}
      <Button type="button" onClick={() => void registration.refetch()}>{t('Tekrar dene')}</Button>
    </p>}
    {settings && challenge && <FormCaptcha key={captchaGeneration} settings={settings} action="login" onToken={setCaptchaToken}/>}
    <Button type="submit" variant="primary" disabled={!settings || login.isPending || Boolean(challenge && !captchaToken)}>{t('Oturum aç')}</Button>
    {settings?.enabled && <Button type="button" variant="ghost" onClick={() => {
      setCaptchaToken('')
      setShowRegister(true)
    }}>{t('Kayıt ol')}</Button>}
  </form>
}

function Register({settings, close}: {settings: RegistrationConfig; close: () => void}) {
  const {t, language} = useLanguage()
  const [username, setUsername] = useState('')
  const [email, setEmail] = useState('')
  const [profile, setProfile] = useState({first_name: '', last_name: '', country: '', position: ''})
  const [token, setToken] = useState('')
  const [generation, setGeneration] = useState(0)
  const requireEmail = settings.require_email_verification
  const entry = usePasswordEntry(!requireEmail)
  const challenge = ['registration', 'both'].includes(settings.captcha_mode)
  const register = useMutation({
    mutationFn: () => api<void>('/auth/register', json({
      username, email, ...profile, ...(!requireEmail && {password: entry.password}), locale: language, captcha_token: token,
    })),
    onSettled: () => {setToken(''); setGeneration(value => value + 1)},
  })
  const error = entry.validation || register.error?.message
  return <form className="account-form" onSubmit={event => {
    event.preventDefault()
    if (!register.isPending && !register.isSuccess && (!challenge || token) && (requireEmail || entry.validate())) register.mutate()
  }}>
    <AuthFormTour page="signup" title={t('Kayıt ol')}/>
    {register.isSuccess ? <p role="status">{t(requireEmail ? 'Kayıt isteği alındı. Doğrulama bağlantısı için e-postanı kontrol et.' :
      'Hesabın oluşturuldu. Şimdi giriş yapabilirsin.')}</p> : <>
      <label>{t('Kullanıcı adı')}<input required minLength={3} maxLength={64} autoComplete="username" autoCapitalize="none"
        value={username} onChange={event => setUsername(event.target.value)}/></label>
      <div className="admin-profile-fields">
        <label>{t('Ad')}<input autoComplete="given-name" maxLength={80} value={profile.first_name}
          onChange={event => setProfile({...profile, first_name: event.target.value})}/></label>
        <label>{t('Soyad')}<input autoComplete="family-name" maxLength={80} value={profile.last_name}
          onChange={event => setProfile({...profile, last_name: event.target.value})}/></label>
      </div>
      <label>{t('E-posta')}<input type="email" required maxLength={254} autoComplete="email" value={email}
        onChange={event => setEmail(event.target.value)}/></label>
      <div className="admin-profile-fields">
        <ProfileLocationAndPosition country={profile.country} position={profile.position}
          changeCountry={country => setProfile({...profile, country})}
          changePosition={position => setProfile({...profile, position})}/>
      </div>
      {!requireEmail && <NewPasswordFields {...entry.fields}/>}
      {challenge && <FormCaptcha key={generation} settings={settings} action="registration" onToken={setToken}/>}
      {error && <p className="form-error" role="alert">{t(error)}</p>}
      <Button type="submit" variant="primary" disabled={register.isPending || (challenge && !token)}>
        {t(requireEmail ? 'Doğrulama bağlantısı gönder' : 'Hesap oluştur')}
      </Button>
    </>}
    <Button type="button" variant="ghost" onClick={close}>{t('Girişe dön')}</Button>
  </form>
}

function NewPasswordFields({password, confirm, setPassword, setConfirm, policy}: {
  policy?: PasswordPolicy;
  password: string; confirm: string; setPassword: (value: string) => void; setConfirm: (value: string) => void;
}) {
  const {t} = useLanguage()
  return <>
    <label>{t('Yeni parola')}<input type="password" autoComplete="new-password" required minLength={policy?.minimum} maxLength={passwordMax * 2}
      value={password} onChange={event => setPassword(event.target.value)}/></label>
    <label>{t('Yeni parolayı doğrula')}<input type="password" autoComplete="new-password" required maxLength={passwordMax * 2}
      value={confirm} onChange={event => setConfirm(event.target.value)}/></label>
    {policy && <small className="muted" data-testid="password-requirements">{policySummary(policy, t)}</small>}
  </>
}

function usePasswordEntry(enabled = true) {
  const {data: policy} = usePasswordPolicy(enabled)
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [validation, setValidation] = useState('')
  function validate() {
    const message = (policy && policyError(password, policy)) ||
      (password.normalize('NFC') !== confirm.normalize('NFC') ? 'Yeni parolalar eşleşmiyor.' : '')
    setValidation(message)
    return !message
  }
  return {fields: {password, setPassword, confirm, setConfirm, policy}, password, validate, validation}
}

function PasswordForm({done, factor}: {done: (account: Account | null) => void; factor: boolean}) {
  const {t} = useLanguage()
  const [current, setCurrent] = useState('')
  const [code, setCode] = useState('')
  const entry = usePasswordEntry()
  const change = useMutation({
    mutationFn: () => api<AccountResponse>('/auth/password', json({current_password: current, new_password: entry.password, ...(factor && {code})})),
    onSuccess: ({account}) => done(account),
  })
  function submit(event: FormEvent) {
    event.preventDefault()
    if (entry.validate()) change.mutate()
  }
  const error = entry.validation || change.error?.message
  return <form className="account-form" onSubmit={submit}>
    <label>{t('Mevcut parola')}<input type="password" autoComplete="current-password" required maxLength={passwordMax * 2}
      value={current} onChange={event => setCurrent(event.target.value)}/></label>
    <NewPasswordFields {...entry.fields}/>
    {factor && <FactorCodeField value={code} change={setCode}/>}
    {error && <p className="form-error" role="alert">{t(error)}</p>}
    <Button variant="primary" disabled={change.isPending}>{t('Parolayı kaydet')}</Button>
  </form>
}

function PasswordLinkForm({token, registration, done, cancel}: {token: string; registration: boolean; done: () => void; cancel: () => void}) {
  const {t} = useLanguage()
  const entry = usePasswordEntry()
  const change = useMutation({
    mutationFn: () => api<void>(registration ? '/auth/register/confirm' : '/auth/password-link', json({token, new_password: entry.password})),
    onSuccess: done,
  })
  const invalid = !/^[A-Za-z0-9_-]{43}$/.test(token)
  const error = entry.validation || change.error?.message || (invalid ? 'Parola bağlantısı geçersiz veya süresi dolmuş.' : '')
  return <form className="account-form" onSubmit={event => {event.preventDefault(); if (!invalid && entry.validate()) change.mutate()}}>
    <AuthFormTour page="password-link" title={t('Parolanızı belirleyin')}/>
    <p>{t('Bağlantı tek kullanımlıktır. Parolanızı kaydettikten sonra giriş yapın.')}</p>
    {!invalid && <NewPasswordFields {...entry.fields}/>}
    {error && <p className="form-error" role="alert">{t(error)}</p>}
    <div className="dialog-actions">
      <Button type="button" onClick={cancel} disabled={change.isPending}>{t('Vazgeç')}</Button>
      <Button variant="primary" disabled={invalid || change.isPending}>{t('Parolayı kaydet')}</Button>
    </div>
  </form>
}

function Logout({done}: {done: (account: Account | null) => void}) {
  const {t} = useLanguage()
  const logout = useMutation({
    mutationFn: () => api<void>('/auth/logout', {method: 'POST'}),
    onSuccess: () => done(null),
  })
  return <>
    <Button type="button" variant="ghost" className="icon-btn" title={t('Oturumu kapat')} aria-label={t('Oturumu kapat')}
      disabled={logout.isPending} onClick={() => logout.mutate()}><LogOut size={17}/></Button>
    {logout.error && <p className="form-error" role="alert">{t(logout.error.message)}</p>}
  </>
}

export function AccountControls({account, changed}: {account: Account; changed: (account: Account | null) => void}) {
  const {t} = useLanguage()
  const [passwordOpen, setPasswordOpen] = useState(false)
  const [securityOpen, setSecurityOpen] = useState(false)
  const accountRefresh = useMutation({mutationFn: () => api<AccountResponse>('/auth/me'), onSuccess: result => changed(result.account)})

  return <div className="account-controls">
    <span className="account-name" title={account.username}>{account.username}</span>
    <Button variant="ghost" className="icon-btn" title={t('Parolayı değiştir')}
      aria-label={t('Parolayı değiştir')} onClick={() => setPasswordOpen(true)}><KeyRound size={17}/></Button>
    <Button variant="ghost" className="icon-btn" title={t('Hesap güvenliği')}
      aria-label={t('Hesap güvenliği')} onClick={() => setSecurityOpen(true)}><ShieldCheck size={17}/></Button>
    <Logout done={changed}/>
    {securityOpen && <Dialog title={t('Hesap güvenliği')} guide="account-security" close={() => setSecurityOpen(false)}>
      <AccountSecurity changed={() => accountRefresh.mutate()}/>
    </Dialog>}
    {passwordOpen && <Dialog title={t('Parolayı değiştir')} guide="change-password" close={() => setPasswordOpen(false)}>
      <PasswordForm factor={account.mfa_enabled} done={next => {changed(next); setPasswordOpen(false)}}/>
    </Dialog>}
  </div>
}

