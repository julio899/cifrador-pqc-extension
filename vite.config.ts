import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { resolve } from 'node:path';
import { build as esbuild } from 'esbuild';

/**
 * Compila el Content Script como un bundle IIFE autocontenido sin imports ESM externos,
 * requisito indispensable para Manifest V3 en páginas web arbitrarias.
 */
function contentScriptIifePlugin() {
  return {
    name: 'build-content-script-iife',
    async writeBundle() {
      await esbuild({
        entryPoints: [resolve(__dirname, 'src/content/index.ts')],
        bundle: true,
        format: 'iife',
        platform: 'browser',
        target: 'chrome120',
        minify: true,
        loader: { '.svg': 'text' },
        outfile: resolve(__dirname, 'dist/content.js'),
      });
    },
  };
}

export default defineConfig({
  plugins: [react(), tailwindcss(), contentScriptIifePlugin()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    target: 'chrome120',
    rollupOptions: {
      input: {
        popup: resolve(__dirname, 'popup.html'),
        options: resolve(__dirname, 'options.html'),
        background: resolve(__dirname, 'src/background/index.ts'),
      },
      output: {
        entryFileNames: (chunkInfo) => {
          if (chunkInfo.name === 'background') return 'background.js';
          return 'assets/[name]-[hash].js';
        },
        chunkFileNames: 'assets/[name]-[hash].js',
        assetFileNames: 'assets/[name]-[hash][extname]',
      },
    },
  },
});
