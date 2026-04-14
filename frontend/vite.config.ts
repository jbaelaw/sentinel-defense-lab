/// <reference types="vitest/config" />

import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 5173,
  },
  preview: {
    host: '127.0.0.1',
    port: 4173,
  },
  test: {
    include: ['./src/**/*.test.tsx'],
    exclude: ['./e2e/**', './node_modules/**'],
    environment: 'jsdom',
    globals: true,
    setupFiles: './src/test-setup.ts',
  },
})
