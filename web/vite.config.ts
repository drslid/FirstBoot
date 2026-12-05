import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';
import tailwindcss from '@tailwindcss/vite';

// The server in demo mode listens on 8480; `pnpm dev` proxies /api to it.
export default defineConfig({
  plugins: [tailwindcss(), svelte()],
  build: { target: 'es2022', cssCodeSplit: false, assetsInlineLimit: 0, sourcemap: false },
  server: { proxy: { '/api': { target: 'http://127.0.0.1:8480', changeOrigin: false } } },
});
