import { defineConfig } from 'vite';
import vue from '@vitejs/plugin-vue';

// Dev-server proxy targets the sidecar backend's default port so the UI can
// also be developed in a plain browser (`npm run dev` + backend running).
const BACKEND = process.env.UEPHONE_BACKEND || 'http://127.0.0.1:8765';

export default defineConfig({
  plugins: [vue()],
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
    proxy: {
      '/api': { target: BACKEND, changeOrigin: true },
      '/ws': { target: BACKEND.replace(/^http/, 'ws'), ws: true },
    },
  },
  build: {
    target: 'es2021',
    chunkSizeWarningLimit: 1200,
  },
});
