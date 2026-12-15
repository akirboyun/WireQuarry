import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwind from '@tailwindcss/vite'

export default defineConfig({
  plugins: [react(), tailwind()],
  server: {
    host: '127.0.0.1',
    proxy: {
      '/api': {
        target: process.env.WIREQUARRY_BACKEND ?? process.env.PACKETLENS_BACKEND ?? 'http://127.0.0.1:8765',
        ws: true,
        rewrite: path => path.replace(/^\/api/, ''),
      },
    },
  },
})
