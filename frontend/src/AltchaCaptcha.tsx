import {useEffect, useRef} from 'react'
import 'altcha/external'
import 'altcha/altcha.css'
import 'altcha/i18n/tr'
import Pbkdf2Worker from 'altcha/workers/pbkdf2?worker'
import {root} from './api'
import {useLanguage} from './i18n'

$altcha.algorithms.set('PBKDF2/SHA-256', () => new Pbkdf2Worker())

export default function AltchaCaptcha({action, onToken}: {
  action: 'login' | 'registration'; onToken: (token: string) => void;
}) {
  const {language} = useLanguage()
  const host = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const container = host.current
    if (!container) return
    const widget = document.createElement('altcha-widget')
    widget.setAttribute('challenge', `${root}/auth/captcha?action=${action}`)
    widget.setAttribute('language', language)
    widget.setAttribute('configuration', JSON.stringify({
      hideFooter: true, hideLogo: true, humanInteractionSignature: false, workers: 2,
    }))
    const updateToken = (event: Event) => {
      const {state, payload} = (event as CustomEvent<{state: string; payload?: string}>).detail
      onToken(state === 'verified' ? payload ?? '' : '')
    }
    onToken('')
    widget.addEventListener('statechange', updateToken)
    container.append(widget)
    return () => {
      widget.removeEventListener('statechange', updateToken)
      widget.remove()
    }
  }, [action, language, onToken])
  return <div ref={host} role="group" aria-label="CAPTCHA"/>
}
