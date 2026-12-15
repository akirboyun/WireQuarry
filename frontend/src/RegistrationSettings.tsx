import {useState} from 'react'
import {useMutation, useQuery} from '@tanstack/react-query'
import {MailCheck, Pencil, ShieldCheck, UserPlus} from 'lucide-react'
import PasswordPolicySettings from './PasswordPolicySettings'
import {FactorCodeField} from './AccountSecurity'
import {api, json} from './api'
import {useLanguage} from './i18n'
import {Button, Dialog, Loading, Placeholder} from './ui'

export type RegistrationConfig = {
  enabled: boolean; require_email_verification: boolean; captcha_mode: 'off' | 'login' | 'registration' | 'both';
  captcha_provider: 'altcha' | 'turnstile'; site_key: string;
}
const endpoint = '/auth/users/registration'
const captchaScopes = {
  off: 'Kapalı',
  login: 'Yalnızca giriş',
  registration: 'Yalnızca hesap kaydı',
  both: 'Giriş ve kayıt',
} as const

export default function RegistrationSettings({factor}: {factor: boolean}) {
  const {t} = useLanguage()
  const [editing, setEditing] = useState(false)
  const [notice, setNotice] = useState(false)
  const config = useQuery({queryKey: ['registration-settings'], queryFn: ({signal}) => api<RegistrationConfig>(endpoint, {signal})})
  const current = config.data
  return <section className="panel admin-auxiliary registration-panel" aria-labelledby="registration-settings-title">
    <header className="registration-panel-heading">
      <h2 id="registration-settings-title">{t('Kayıt ve giriş koruması')}</h2>
      {current && <Button type="button" onClick={() => {setNotice(false); setEditing(true)}}>
        <Pencil size={15} aria-hidden="true"/>{t('Ayarları düzenle')}
      </Button>}
    </header>
    {config.error ? <Placeholder error title={t('Veri alınamadı')} message={t(config.error.message)}>
      <Button onClick={() => void config.refetch()}>{t('Tekrar dene')}</Button>
    </Placeholder> : !current ? <Loading/> : <>
      <dl className="registration-statuses">
        <div>
          <dt><span className="registration-icon" aria-hidden="true"><UserPlus size={17}/></span>{t('Herkese açık kayıt')}</dt>
          <dd data-active={current.enabled}>{t(current.enabled ? 'Açık' : 'Kapalı')}</dd>
        </div>
        <div>
          <dt><span className="registration-icon" aria-hidden="true"><MailCheck size={17}/></span>{t('Kayıtta e-posta doğrulaması')}</dt>
          <dd data-active={current.require_email_verification}>{t(current.require_email_verification ? 'Zorunlu' : 'Kapalı')}</dd>
        </div>
        <div>
          <dt><span className="registration-icon" aria-hidden="true"><ShieldCheck size={17}/></span>CAPTCHA</dt>
          <dd data-active={current.captcha_mode !== 'off'}>{t(captchaScopes[current.captcha_mode])}</dd>
        </div>
      </dl>
      {notice && <p role="status" className="registration-notice">{t('Kayıt ayarları kaydedildi.')}</p>}
      {editing && <RegistrationSettingsDialog initial={current} factor={factor} close={() => setEditing(false)}
        applied={async () => {
          await config.refetch()
          setEditing(false)
          setNotice(true)
        }}/>}
    </>}
    <PasswordPolicySettings factor={factor}/>
  </section>
}

function RegistrationSettingsDialog({initial, factor, close, applied}: {
  initial: RegistrationConfig; factor: boolean; close: () => void; applied: () => Promise<void>;
}) {
  const {t} = useLanguage()
  const [settings, setSettings] = useState(initial)
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const save = useMutation({
    gcTime: 0,
    mutationFn: () => api<void>(endpoint, json({
      enabled: settings.enabled, captcha_mode: settings.captcha_mode, captcha_provider: 'altcha',
      require_email_verification: settings.require_email_verification,
      current_password: password, ...(factor && {code}),
    }, 'PUT')),
    onSuccess: applied,
  })
  return <Dialog title={t('Kayıt ve giriş ayarları')} guide="registration-settings" close={close} dismissible={!save.isPending}
    className="registration-dialog">
    <form className="account-form registration-edit" onSubmit={event => {
      event.preventDefault()
      if (!save.isPending) save.mutate()
    }}>
      <fieldset>
        <legend>{t('Hesap kaydı')}</legend>
        <label className="check"><input type="checkbox" checked={settings.enabled}
          onChange={event => setSettings({...settings, enabled: event.target.checked})}/>{t('Herkese açık kayda izin ver')}</label>
        <small className="muted">{t('Kayıtlar kapatıldığında bekleyen bağlantılar iptal edilir. Mevcut kullanıcılar giriş yapabilir.')}</small>
        <label className="check"><input type="checkbox" checked={settings.require_email_verification}
          onChange={event => setSettings({...settings, require_email_verification: event.target.checked})}/>
          {t('Kayıtta e-posta doğrulamasını zorunlu tut')}</label>
        <small className="muted">{t('Kapalıyken hesap doğrudan açılır ve e-posta adresi doğrulanmamış olarak kaydedilir.')}</small>
      </fieldset>
      <fieldset>
        <legend>CAPTCHA</legend>
        <div className="registration-scopes">
          {Object.entries(captchaScopes).map(([mode, label]) => <label className="check" key={mode}>
            <input type="radio" name="captcha-scope" value={mode} checked={settings.captcha_mode === mode}
              onChange={() => setSettings({...settings, captcha_mode: mode as RegistrationConfig['captcha_mode']})}/>
            {t(label)}
          </label>)}
        </div>
      </fieldset>
      <fieldset>
        <legend>{t('Yönetici doğrulaması')}</legend>
        <div className="admin-profile-fields">
          <label>{t('Mevcut parola')}<input type="password" autoComplete="current-password" required maxLength={128}
            value={password} onChange={event => setPassword(event.target.value)}/></label>
          {factor && <FactorCodeField value={code} change={setCode}/>}
        </div>
      </fieldset>
      {save.error && <p className="form-error" role="alert">{t(save.error.message)}</p>}
      <div className="dialog-actions">
        <Button type="button" onClick={close} disabled={save.isPending}>{t('Vazgeç')}</Button>
        <Button variant="primary" disabled={save.isPending}>{t('Kaydet')}</Button>
      </div>
    </form>
  </Dialog>
}
