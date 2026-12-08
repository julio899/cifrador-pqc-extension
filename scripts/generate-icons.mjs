import { spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, '..');
const svgPath = resolve(rootDir, 'public/Aegis.svg');
const outDir = resolve(rootDir, 'public/icons');
const sizes = [16, 32, 48, 128];

const rawSvg = readFileSync(svgPath, 'utf8');

const vbMatch = rawSvg.match(/viewBox="0\s+0\s+(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)"/i);
const wMatch = rawSvg.match(/\bwidth="(\d+(?:\.\d+)?)"/i);
const hMatch = rawSvg.match(/\bheight="(\d+(?:\.\d+)?)"/i);
const width = vbMatch ? Number(vbMatch[1]) : wMatch ? Number(wMatch[1]) : 2048;
const height = vbMatch ? Number(vbMatch[2]) : hMatch ? Number(hMatch[1]) : 2048;
const rx = +(Math.min(width, height) * 0.2).toFixed(2);

const clipDefs = `<defs><clipPath id="aegis-rounded" clipPathUnits="userSpaceOnUse"><rect x="0" y="0" width="${width}" height="${height}" rx="${rx}" ry="${rx}" /></clipPath></defs><g clip-path="url(#aegis-rounded)">`;

let clippedSvg = rawSvg
  .replace(/<sodipodi:namedview[\s\S]*?\/>/i, '')
  .replace(/<defs(?:\s+[^>]*)?\s*\/>|<defs(?:\s+[^>]*)?>[\s\S]*?<\/defs>/i, clipDefs)
  .replace(/<\/svg>\s*$/, '</g></svg>\n');

if (!clippedSvg.includes('clip-path="url(#aegis-rounded)"') || !clippedSvg.includes('</g></svg>')) {
  throw new Error('No se pudo inyectar el clipPath redondeado en Aegis.svg');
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
