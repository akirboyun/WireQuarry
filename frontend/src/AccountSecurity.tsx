import {useState} from 'react'
import {useMutation, useQuery, useQueryClient} from '@tanstack/react-query'
import {api, json} from './api'
import {useLanguage} from './i18n'
import {Button, Loading} from './ui'

export const factorChallenge = 'İkinci doğrulama kodunu girin.'
type FactorStatus = {enabled: boolean; required: boolean; recovery_remaining: number}
type Enrollment = {secret: string; qr: string}
type BrowserSession = {id: string; is_current: boolean; created_at: string | null; expires_at: number; user_agent: string | null}
type Operation = 'enroll' | 'confirm' | 'recovery-codes' | 'disable'

export function FactorCodeField({value, change, recovery = false}: {
  value: string; change: (value: string) => void; recovery?: boolean;
}) {
  const {t} = useLanguage()
  return <label>{t(recovery ? 'Doğrulama veya kurtarma kodu' : 'Doğrulama kodu')}
    <input autoComplete="one-time-code" inputMode={recovery ? 'text' : 'numeric'} required autoCapitalize="none"
      pattern={recovery ? undefined : '[0-9]{6}'} maxLength={recovery ? 64 : 6}
      value={value} onChange={event => change(event.target.value)}/>
  </label>
}

export default function AccountSecurity({required = false, changed}: {required?: boolean; changed: () => void}) {
  const {t, locale, number} = useLanguage()
  const client = useQueryClient()
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [operation, setOperation] = useState<Operation | undefined>()
  const [enrollment, setEnrollment] = useState<Enrollment>()
  const [codes, setCodes] = useState<string[]>()
  const status = useQuery({queryKey: ['account-security'], queryFn: () => api<FactorStatus>('/auth/security')})
  const enabled = status.data?.enabled === true
  const sessions = useQuery({queryKey: ['account-sessions'], queryFn: () => api<BrowserSession[]>('/auth/security/sessions'), enabled: !required})
  const update = useMutation({
    gcTime: 0,
    mutationFn: async (action: Operation) => {
      if (action === 'enroll') return {enrollment: await api<Enrollment>('/auth/security/enroll', json({current_password: password}))}
      if (action === 'disable') {
        await api('/auth/security/disable', json({current_password: password, code}))
        return {}
      }
      return api<{recovery_codes: string[]}>('/auth/security/' + action,
        json(action === 'confirm' ? {code} : {current_password: password, code}))
    },
    onSuccess: result => {
      const pending = 'enrollment' in result ? result.enrollment : undefined
      const recovery = 'recovery_codes' in result ? result.recovery_codes : undefined
      setPassword('')
      setCode('')
      setEnrollment(pending)
      setCodes(recovery)
      setOperation(pending ? 'confirm' : undefined)
      void client.invalidateQueries({queryKey: ['account-security']})
      void client.invalidateQueries({queryKey: ['account-sessions']})
      if (!pending && !recovery) changed()
    },
  })
  const revoke = useMutation({
    mutationFn: (id: string) => api('/auth/security/sessions/' + id, {method: 'DELETE'}),
    onSuccess: () => void client.invalidateQueries({queryKey: ['account-sessions']}),
  })
  function select(action?: Operation) {
    update.reset()
    setPassword('')
    setCode('')
    setEnrollment(undefined)
    setOperation(action)
  }
  const step = operation ?? (required && !enabled ? 'enroll' : undefined)
  const date = new Intl.DateTimeFormat(locale, {dateStyle: 'medium', timeStyle: 'short'})
  return <div className="account-form">
    {status.error && <p role="alert" className="form-error">{t(status.error.message)}</p>}
    {status.isPending && !required && <Loading/>}
    {codes ? <>
      <h3>{t('Kurtarma kodları')}</h3>
      <p>{t('Kodları güvenli bir yerde saklayın. Her kod bir kez kullanılabilir ve bu liste yeniden gösterilmez.')}</p>
      <ul className="recovery-codes">{codes.map(item => <li key={item}><code>{item}</code></li>)}</ul>
      <Button variant="primary" onClick={() => {setCodes(undefined); update.reset(); changed()}}>{t('Kodları kaydettim')}</Button>
    </> : step ? <form className="account-form" onSubmit={event => {event.preventDefault(); if (!update.isPending) update.mutate(step)}}>
      {enrollment ? <>
        <p>{t('QR kodunu doğrulama uygulamanızla tarayın veya kurulum anahtarını elle girin.')}</p>
        <img className="mfa-qr" alt={t('Doğrulama kurulumu için QR kodu')} src={enrollment.qr} width={172} height={172}/>
        <label>{t('Kurulum anahtarı')}<input value={enrollment.secret} readOnly onFocus={event => event.target.select()}/></label>
      </> : <label>{t('Mevcut parola')}<input type="password" required maxLength={128}
        autoComplete="current-password" value={password} onChange={event => setPassword(event.target.value)}/></label>}
      {step !== 'enroll' && <FactorCodeField value={code} change={setCode}/>}
      {update.error && <p role="alert" className="form-error">{t(update.error.message)}</p>}
      <div className="dialog-actions">
        {(!required || step === 'confirm') && <Button type="button" disabled={update.isPending} onClick={() => select()}>
          {t(required ? 'Yeniden başlat' : 'Vazgeç')}</Button>}
        <Button variant="primary" disabled={update.isPending}>{t({enroll: 'Kurulum anahtarını oluştur', confirm: 'Doğrula ve aç',
          'recovery-codes': 'Yeni kodlar oluştur', disable: 'İki adımlı doğrulamayı kapat'}[step])}</Button>
      </div>
    </form> : status.data && <>
      <p>{t(enabled ? 'İki adımlı doğrulama açık.' : 'İki adımlı doğrulama kapalı.')}</p>
      {enabled && <p>{t('Kalan kurtarma kodu: {count}', {count: number(status.data.recovery_remaining)})}</p>}
      <div className="chips">
        {enabled ? <>
          <Button onClick={() => select('recovery-codes')}>{t('Kurtarma kodlarını yenile')}</Button>
          {!status.data.required && <Button variant="ghost" onClick={() => select('disable')}>{t('İki adımlı doğrulamayı kapat')}</Button>}
        </> : <Button variant="primary" onClick={() => select('enroll')}>{t('İki adımlı doğrulamayı aç')}</Button>}
      </div>
    </>}
    {!required && !step && !codes && <>
      <h3>{t('Açık oturumlar')}</h3>
      {(revoke.error || sessions.error) && <p role="alert" className="form-error">{t((revoke.error ?? sessions.error)!.message)}</p>}
      <ul className="account-sessions">{sessions.data?.map(session => <li key={session.id}>
        <div><strong>{t(session.is_current ? 'Bu oturum' : 'Tarayıcı oturumu')}</strong>
          <p>{session.user_agent || '—'}</p>
          <small>{t('Son geçerlilik zamanı')} · {date.format(session.expires_at * 1000)}</small></div>
        {!session.is_current && <Button disabled={revoke.isPending} onClick={() => revoke.mutate(session.id)}>{t('Oturumu sonlandır')}</Button>}
      </li>)}</ul>
    </>}
  </div>
}
