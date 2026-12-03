import { build } from 'esbuild';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, '..');
const outDir = path.join(rootDir, 'dist-desktop');

fs.mkdirSync(outDir, { recursive: true });

await build({
  entryPoints: [path.join(rootDir, 'server.ts')],
  bundle: true,
  platform: 'node',
  target: 'node20',
  format: 'cjs',
  outfile: path.join(outDir, 'server.cjs'),
  sourcemap: false,
  minify: false,
  external: [
    // Native SQLite addon is unpacked & ABI-matched for Electron by electron-builder
    'better-sqlite3',
    // Dev-only Vite middleware is never invoked when isProd=true
    'vite',
    '@vitejs/plugin-react',
    '@tailwindcss/vite',
    'esbuild',
    'electron',
  ],
  logLevel: 'info',
});

console.log('✓ Bundled standalone desktop server -> dist-desktop/server.cjs');
