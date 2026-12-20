import { createRoot } from 'react-dom/client'
import '@fontsource-variable/inter'
import '@fontsource-variable/space-grotesk'
import '@fontsource/ibm-plex-mono/400.css'
import './index.css'
import App from './app'

createRoot(document.getElementById('root')!).render(<App />)
