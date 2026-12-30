import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import { fileURLToPath } from 'node:url'

const local = relative => fileURLToPath(new URL(relative, import.meta.url))

export default defineConfig({
  plugins: [
    react(),
    {
      name: 'offline-boundary',
      generateBundle() {
        for (const id of this.getModuleIds()) {
          if (id === local('../frontend/src/api.js') || id.endsWith('/auth/SessionProvider.jsx')) {
            this.error('The desktop entry must not bundle the web client')
          }
        }
      },
    },
  ],
  resolve: {
    dedupe: ['react', 'react-dom'],
    alias: [
      { find: '@shared', replacement: local('../frontend/src') },
      { find: /^\.\.\/api$/, replacement: local('./src/api.js') },
    ],
  },
  build: { target: 'safari16', sourcemap: false },
})
