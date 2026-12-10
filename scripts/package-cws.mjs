import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, '..');
const distDir = resolve(rootDir, 'dist');
const manifestPath = resolve(distDir, 'manifest.json');

function collectFiles(dir, prefix = '') {
  const entries = readdirSync(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectFiles(full, rel));
    } else {
      files.push(rel);
    }
  }
  return files;
}

if (!existsSync(manifestPath)) {
  throw new Error('No se encontró dist/manifest.json. Ejecuta primero "pnpm build".');
}

const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));

if (manifest.manifest_version !== 3) {
  throw new Error(`manifest_version debe ser 3 (actual: ${manifest.manifest_version}).`);
}
if (typeof manifest.name !== 'string' || manifest.name.length === 0 || manifest.name.length > 45) {
  throw new Error(`manifest.name debe tener entre 1 y 45 caracteres (actual: ${manifest.name?.length ?? 0}).`);
}
if (manifest.short_name && manifest.short_name.length > 12) {
  throw new Error(`manifest.short_name debe tener <= 12 caracteres (actual: ${manifest.short_name.length}).`);
}
if (typeof manifest.description !== 'string' || manifest.description.length === 0 || manifest.description.length > 132) {
  throw new Error(
    `manifest.description debe tener entre 1 y 132 caracteres para Chrome Web Store (actual: ${manifest.description?.length ?? 0}).`,
  );
}
if ('key' in manifest) {
  console.warn('Advertencia: manifest.json contiene el campo "key"; verifica si corresponde a una extensión ya existente en CWS.');
}

const distFiles = collectFiles(distDir);
const forbiddenInDist = distFiles.filter(
  (f) => /\.(pem|crx|map)$/i.test(f) || /(?:^|\/).*\.test\.[cm]?[jt]sx?$/i.test(f),
);
if (forbiddenInDist.length > 0) {
  throw new Error(`Se detectaron archivos prohibidos dentro de dist/: ${forbiddenInDist.join(', ')}`);
}
for (const htmlFile of distFiles.filter((f) => /\.html?$/i.test(f))) {
  const html = readFileSync(resolve(distDir, htmlFile), 'utf8');
  if (/<script\b(?![^>]*\bsrc\s*=)/i.test(html)) {
    throw new Error(`Se detectó un <script> inline prohibido por CSP MV3 en dist/${htmlFile}`);
  }
}

const outZipName = `aegis-pqc-${manifest.version}-cws.zip`;
const outZipPath = resolve(rootDir, outZipName);

if (existsSync(outZipPath)) {
  rmSync(outZipPath);
}

const zipRes = spawnSync(
  'zip',
  [
    '-r',
    '-9',
    outZipPath,
    '.',
    '-x',
    'logo.jpeg',
    'logo_v1.jpeg',
    'icons/*.jpeg',
    'icons/*.jpg',
    '*.pem',
    '*.crx',
    '*.map',
    '*.test.*',
    '*/.*/*',
    '.*',
    '*/.*',
  ],
  { cwd: distDir, encoding: 'utf8' },
);

if (zipRes.error || zipRes.status !== 0) {
  throw new Error(`Error al crear ${outZipName}: ${zipRes.error?.message ?? zipRes.stderr}`);
}

const unzipListRes = spawnSync('unzip', ['-Z1', outZipPath], { encoding: 'utf8' });
if (unzipListRes.error || unzipListRes.status !== 0) {
  throw new Error(
    `Error al listar entradas de ${outZipName}: ${unzipListRes.error?.message ?? unzipListRes.stderr}`,
  );
}

const archiveEntries = unzipListRes.stdout
  .split('\n')
  .map((line) => line.trim())
  .filter(Boolean);

if (!archiveEntries.includes('manifest.json')) {
  throw new Error(`Validación fallida: manifest.json no está en la raíz de ${outZipName}.`);
}

const isForbiddenArchiveEntry = (entry) =>
  /\.(pem|crx|jpe?g|map)$/i.test(entry) ||
  /(?:^|\/)\.[^/]+/.test(entry) ||
  /(?:^|\/).*\.test\.[cm]?[jt]sx?$/i.test(entry) ||
  /^tests\//i.test(entry);

const forbiddenInZip = archiveEntries.filter(isForbiddenArchiveEntry);
if (forbiddenInZip.length > 0) {
  throw new Error(`Validación fallida: archivos no deseados dentro del ZIP:\n${forbiddenInZip.join('\n')}`);
}

const unzipRes = spawnSync('unzip', ['-l', outZipPath], { encoding: 'utf8' });
if (unzipRes.error || unzipRes.status !== 0) {
  throw new Error(`Error al inspeccionar ${outZipName}: ${unzipRes.error?.message ?? unzipRes.stderr}`);
}

const zipSizeBytes = statSync(outZipPath).size;
const zipSizeKiB = (zipSizeBytes / 1024).toFixed(1);

console.log('Validación Chrome Web Store OK:');
console.log(`- name (${manifest.name.length}/45): ${manifest.name}`);
console.log(`- short_name (${manifest.short_name?.length ?? 0}/12): ${manifest.short_name ?? 'N/A'}`);
console.log(`- description (${manifest.description.length}/132): ${manifest.description}`);
console.log(`- Archivo generado: ${outZipName} (${zipSizeKiB} KiB)`);
console.log('\nContenido del paquete:');
console.log(unzipRes.stdout.trim());
