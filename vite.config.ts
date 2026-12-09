import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { resolve } from 'node:path';
import { build as esbuild } from 'esbuild';

const rootDir = import.meta.dirname;

/**
 * Compila el Content Script como un bundle IIFE autocontenido sin imports ESM externos,
 * requisito indispensable para Manifest V3 en páginas web arbitrarias.
 */
function contentScriptIifePlugin() {
  return {
    name: 'build-content-script-iife',
    async writeBundle() {
      await esbuild({
        entryPoints: [resolve(rootDir, 'src/content/index.ts')],
        bundle: true,
        format: 'iife',
        platform: 'browser',
        target: 'chrome120',
        minify: true,
        sourcemap: false,
        loader: { '.svg': 'text' },
        outfile: resolve(rootDir, 'dist/content.js'),
      });
    },
  };
}

export default defineConfig({
  plugins: [react(), tailwindcss(), contentScriptIifePlugin()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    target: 'chrome120',
    rollupOptions: {
      input: {
        popup: resolve(rootDir, 'popup.html'),
        options: resolve(rootDir, 'options.html'),
        background: resolve(rootDir, 'src/background/index.ts'),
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
