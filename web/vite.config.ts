import { resolve } from 'node:path';
import { defineConfig } from 'vitest/config';

// Static output only: `dist/` is what `[web] root` points at (also attached
// to releases as ferrixd-web-<version>.tar.gz).
export default defineConfig({
  base: '/',
  build: {
    outDir: 'dist',
    target: 'es2022',
    sourcemap: true,
    rollupOptions: {
      input: {
        main: resolve(import.meta.dirname, 'index.html'),
        admin: resolve(import.meta.dirname, 'admin.html'),
        // The decrypting viewer for end-to-end encrypted upload links.
        view: resolve(import.meta.dirname, 'view.html'),
      },
    },
  },
  server: {
    // `npm run dev` against a local ferrixd: proxy the IRC WebSocket and the
    // HTTP endpoints to its [web] listener.
    proxy: {
      '/irc': { target: 'https://localhost:8443', ws: true, secure: false },
      '/config.json': { target: 'https://localhost:8443', secure: false },
      '/upload': { target: 'https://localhost:8443', secure: false },
      '/files': { target: 'https://localhost:8443', secure: false },
      '/api': { target: 'http://127.0.0.1:8080' },
    },
  },
  test: {
    environment: 'happy-dom',
    include: ['test/**/*.test.ts'],
  },
});
