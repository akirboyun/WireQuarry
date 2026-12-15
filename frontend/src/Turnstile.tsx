import {useEffect, useRef, useState} from 'react'
import {useLanguage} from './i18n'

type WidgetOptions = {
  sitekey: string; action: string; callback: (token: string) => void;
  'expired-callback': () => void; 'error-callback': () => void;
}
type TurnstileApi = {render: (target: HTMLElement, options: WidgetOptions) => string; remove: (id: string) => void}
const browser = window as Window & {turnstile?: TurnstileApi}
let loader: Promise<TurnstileApi> | undefined

function loadTurnstile() {
  if (browser.turnstile) return Promise.resolve(browser.turnstile)
  loader ??= new Promise<TurnstileApi>((resolve, reject) => {
    const script = document.createElement('script')
    script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit'
    script.async = true
    script.onload = () => browser.turnstile ? resolve(browser.turnstile) : reject()
    script.onerror = () => reject()
    document.head.append(script)
  })
  return loader
}

export default function Turnstile({siteKey, action, onToken}: {
  siteKey: string; action: 'login' | 'registration'; onToken: (token: string) => void;
}) {
  const {t} = useLanguage()
  const container = useRef<HTMLDivElement>(null)
  const [failed, setFailed] = useState(false)
  useEffect(() => {
    let active = true
    let remove: (() => void) | undefined
    function failure() {
      if (active) {
        onToken('')
        setFailed(true)
      }
    }
    void loadTurnstile().then(widget => {
      if (!active || !container.current) return
      const id = widget.render(container.current, {sitekey: siteKey, action,
        callback: token => {if (active) {setFailed(false); onToken(token)}},
        'expired-callback': () => {if (active) onToken('')}, 'error-callback': failure,
      })
      remove = () => widget.remove(id)
    }).catch(failure)
    return () => {
      active = false
      remove?.()
    }
  }, [siteKey, action, onToken])
  return <div><div ref={container}/>{failed && <p className="form-error" role="alert">
    {t('Güvenlik doğrulaması geçici olarak kullanılamıyor.')}
  </p>}</div>
}
