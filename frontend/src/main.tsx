import React from 'react'
import {createRoot} from 'react-dom/client'
import '@fontsource/inter/latin-400.css'
import '@fontsource/inter/latin-500.css'
import '@fontsource/inter/latin-600.css'
import '@fontsource/inter/latin-700.css'
import '@fontsource/inter/latin-ext-400.css'
import '@fontsource/inter/latin-ext-600.css'
import '@fontsource/jetbrains-mono/latin-400.css'
import {QueryClient, QueryClientProvider} from '@tanstack/react-query'
import Accounts from './Accounts'
import App from './App'
import {LanguageProvider} from './i18n'
import './styles.css'

const authQueries = new QueryClient()
createRoot(document.getElementById('root')!).render(
  <React.StrictMode><QueryClientProvider client={authQueries}><LanguageProvider>
    <Accounts renderApp={(account, accountChanged) => <App account={account} accountChanged={accountChanged}/>}/>
  </LanguageProvider></QueryClientProvider></React.StrictMode>,
)
