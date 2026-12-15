import {useState} from 'react'
import {useMutation} from '@tanstack/react-query'
import {FactorCodeField} from './AccountSecurity'
import {api, json} from './api'
import {useLanguage} from './i18n'
import {Button, Dialog, Loading, Placeholder} from './ui'

type SecurityMode = 'tls' | 'starttls'
type SmtpForm = {
  host: string; port: string; mode: SecurityMode; sender: string; sender_name: string; username: string;
}
export type MailState = Omit<SmtpForm, 'port' | 'mode'> & {
  configured: boolean; port: number | null; mode: SecurityMode | null; links_enabled: boolean;
  test_destination: string | null; has_password: boolean; source: 'panel' | 'environment' | null;
}

type Props = {
  state?: MailState; error?: string; retry: () => void; test: () => void; actorFactor: boolean;
  applied: (message: string) => void;
}

const endpoint = '/auth/users/mail'
const defaultPorts: Record<SecurityMode, string> = {tls: '465', starttls: '587'}
const normalizeHost = (host: string) => host.trim().replace(/\.$/, '').toLowerCase()

export default function SmtpSettings({state, error, retry, ...props}: Props) {
  const {t} = useLanguage()
  if (error) return <Placeholder error title={t('Veri alınamadı')} message={t(error)}><Button onClick={retry}>{t('Tekrar dene')}</Button></Placeholder>
  if (!state) return <Loading/>
  return <SavedSmtpSettings key={JSON.stringify(state)} state={state} {...props}/>
}

function SavedSmtpSettings({state, test, actorFactor, applied}: {
  state: MailState; test: () => void; actorFactor: boolean; applied: Props['applied'];
}) {
  const {t} = useLanguage()
  const [form, setForm] = useState<SmtpForm>({host: state.host, port: String(state.port ?? 465), mode: state.mode ?? 'tls',
    sender: state.sender, sender_name: state.sender_name, username: state.username})
  const [secret, setSecret] = useState('')
  const [confirm, setConfirm] = useState(false)
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const save = useMutation({
    gcTime: 0,
    mutationFn: () => api<void>(endpoint, json({...form, port: Number(form.port), smtp_password: form.username.trim() ? secret : '',
      current_password: password, ...(actorFactor && {code})}, 'PUT')),
    onSuccess: () => {
      setSecret('')
      close()
      applied('SMTP ayarları kaydedildi.')
    },
  })
  const sameRelay = normalizeHost(form.host) === normalizeHost(state.host) &&
    Number(form.port) === state.port && form.mode === state.mode && form.username.trim() === state.username
  const preservePassword = state.source === 'panel' && state.has_password && sameRelay
  const saved = sameRelay && form.sender.trim() === state.sender && form.sender_name.trim() === state.sender_name && !secret
  function close() {
    setPassword('')
    setCode('')
    setConfirm(false)
    save.reset()
  }
  return <section className="panel admin-auxiliary admin-mail">
    <h2>{t('SMTP durumu')}</h2>
    <p>{t(state.configured ? 'SMTP yapılandırıldı.' : 'SMTP sunucusunu ekleyin, ardından bir test e-postası gönderin.')}</p>
    <form className="account-form smtp-edit" onSubmit={event => {
      event.preventDefault()
      save.reset()
      setConfirm(true)
    }}>
      <div className="admin-profile-fields smtp-fields">
        <label>{t('SMTP sunucusu')}<input value={form.host} maxLength={253} placeholder="smtp.example.org" required
          autoComplete="off" autoCapitalize="none" spellCheck={false}
          onChange={event => setForm({...form, host: event.target.value})}/></label>
        <label>{t('SMTP portu')}<input type="number" min={1} max={65535} step={1} required value={form.port}
          onChange={event => setForm({...form, port: event.target.value})}/></label>
        <label>{t('Bağlantı güvenliği')}<select value={form.mode} onChange={event => {
          const mode = event.target.value === 'starttls' ? 'starttls' : 'tls'
          setForm({...form, mode, port: form.port === defaultPorts[form.mode] ? defaultPorts[mode] : form.port})
        }}><option value="tls">TLS</option><option value="starttls">STARTTLS</option></select></label>
        <label>{t('Gönderen e-posta adresi')}<input type="email" maxLength={254} required value={form.sender}
          onChange={event => setForm({...form, sender: event.target.value})}/></label>
        <label>{t('Gönderen adı')}<input maxLength={120} value={form.sender_name}
          onChange={event => setForm({...form, sender_name: event.target.value})}/></label>
        <label>{t('SMTP kullanıcı adı')}<input maxLength={254} autoComplete="off" value={form.username}
          onChange={event => setForm({...form, username: event.target.value})}/></label>
        <div>
          <label>{t('SMTP parolası')}<input type="password" autoComplete="new-password" maxLength={1024} value={secret}
            aria-describedby={preservePassword ? 'smtp-secret-hint' : undefined} disabled={!form.username.trim()}
            required={Boolean(form.username.trim()) && !preservePassword}
            onChange={event => setSecret(event.target.value)}/></label>
          {preservePassword && <small id="smtp-secret-hint" className="muted">{t('Boş bırakırsanız kayıtlı parola kullanılır.')}</small>}
        </div>
      </div>
      <div className="chips">
        <Button variant="primary">{t('SMTP ayarlarını kaydet')}</Button>
        <Button type="button" disabled={!state.configured || !saved} onClick={test}>{t('Test e-postası gönder')}</Button>
      </div>
    </form>
    <p className="muted">{t(state.links_enabled ? 'Hesap e-postaları açık.' : 'Davet ve parola bağlantıları için WIREQUARRY_PUBLIC_URL ayarını girin.')}</p>
    {confirm && <Dialog title={t('SMTP ayarlarını kaydet')} guide="smtp-confirmation" close={close} dismissible={!save.isPending}>
      <form className="account-form" onSubmit={event => {event.preventDefault(); if (!save.isPending) save.mutate()}}>
        <label>{t('Yönetici parolanız')}<input type="password" required autoComplete="current-password" maxLength={128}
          value={password} onChange={event => setPassword(event.target.value)}/></label>
        {actorFactor && <FactorCodeField value={code} change={setCode}/>}
        {save.error && <p role="alert" className="form-error">{t(save.error.message)}</p>}
        <div className="dialog-actions">
          <Button type="button" onClick={close} disabled={save.isPending}>{t('Vazgeç')}</Button>
          <Button variant="primary" disabled={save.isPending}>{t('Kaydet')}</Button>
        </div>
      </form>
    </Dialog>}
  </section>
}
