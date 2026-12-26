import { resolve } from 'node:path';
import react from '@vitejs/plugin-react';
import { loadEnv } from 'vite';
import { defineConfig } from 'vitest/config';

export default defineConfig(({ mode }) => {
  const rootDir = resolve(import.meta.dirname, '../..');
  const env = loadEnv(mode, rootDir, '');
  const webPort = Number(env.WEB_PORT ?? '5173');
  const apiProxyTarget = env.VITE_API_PROXY_TARGET ?? 'http://localhost:3001';

  return {
    envDir: rootDir,
    plugins: [react()],
    server: {
      port: webPort,
      strictPort: true,
      headers: {
        'Referrer-Policy': 'no-referrer',
      },
      proxy: {
        '/api': {
          target: apiProxyTarget,
          changeOrigin: true,
        },
      },
    },
    preview: {
      headers: {
        'Referrer-Policy': 'no-referrer',
      },
    },
    test: {
      environment: 'jsdom',
      setupFiles: ['./src/test/setup.ts'],
      include: ['src/**/*.test.{ts,tsx}'],
    },
  };
});
