import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Development proxy forwards `/api` requests from React (port 5173)
// to FastAPI (port 8000), preventing browser CORS issues in local dev.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
    },
  },
});
