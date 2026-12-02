import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// The SPA is served under a configurable admin path, so assets use relative URLs.
export default defineConfig({
  base: './',
  plugins: [vue()],
  build: {
    outDir: '../internal/webui/dist',
    emptyOutDir: true,
    sourcemap: false,
    chunkSizeWarningLimit: 600,
  },
  server: {
    // the brand files (fonts, tokens) live in internal/brand/files
    fs: { allow: ['..'] },
    proxy: { '/api': { target: 'https://127.0.0.1:8443', secure: false } },
  },
})
