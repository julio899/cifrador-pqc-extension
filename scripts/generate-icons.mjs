import { spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, '..');
const svgPath = resolve(rootDir, 'public/medusa_24X24.svg');
const outDir = resolve(rootDir, 'public/icons');
const sizes = [16, 32, 48, 128];

const rawSvg = readFileSync(svgPath, 'utf8');

const clipDefs = `<defs id="defs810"><clipPath id="aegis-rounded" clipPathUnits="userSpaceOnUse"><rect x="0" y="0" width="24" height="24" rx="4.8" ry="4.8" /></clipPath></defs>`;

let clippedSvg = rawSvg.replace(/<defs\s+id="defs810"\s*\/>/, clipDefs);
clippedSvg = clippedSvg
  .replace(/(<g\s+id="g810")/, '<g clip-path="url(#aegis-rounded)">$1')
  .replace(/<\/svg>\s*$/, '</g></svg>\n');

if (!clippedSvg.includes('clip-path="url(#aegis-rounded)"')) {
  throw new Error('No se pudo inyectar el clipPath redondeado en medusa_24X24.svg');
}

mkdirSync(outDir, { recursive: true });

for (const size of sizes) {
  const outFile = resolve(outDir, `icon-${size}.png`);
  const res = spawnSync('rsvg-convert', ['-w', String(size), '-h', String(size)], {
    input: Buffer.from(clippedSvg, 'utf8'),
    maxBuffer: 10 * 1024 * 1024,
  });
  if (res.error || res.status !== 0) {
    const stderr = res.stderr ? res.stderr.toString('utf8') : '';
    throw new Error(`Error generando icon-${size}.png: ${res.error?.message ?? stderr}`);
  }
  writeFileSync(outFile, res.stdout);
  console.log(`Generado ${outFile} (${res.stdout.length} bytes)`);
}
