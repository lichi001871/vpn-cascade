import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// base './' so the panel works under any secret prefix (CASCADE_BASE_PATH)
export default defineConfig({
  base: './',
  plugins: [vue()],
  server: {
    proxy: { '/api': 'http://127.0.0.1:8443' },
  },
})
