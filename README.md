<div align="center">
  <img
    src="./public/logo.jpeg"
    alt="Aegis PQC — Bóveda Poscuántica CNSA 2.0"
    width="220"
    height="220"
    style="border-radius: 24px;"
  />

  <h1>Aegis PQC — Bóveda Poscuántica CNSA 2.0</h1>

  <p>
    <strong>Bóveda Zero-Knowledge de contraseñas, notas cifradas y firma digital poscuántica (NSA CNSA 2.0 · Nivel 5)</strong>
  </p>

  <p>
    <code>ML-KEM-1024 (FIPS 203)</code> ·
    <code>ML-DSA-87 (FIPS 204)</code> ·
    <code>AES-256-GCM</code> ·
    <code>Argon2id + PBKDF2-SHA-512</code> ·
    <code>Chrome MV3</code>
  </p>
</div>

<br />

Extensión para Chrome (**Manifest V3**) de gestión y autocompletado de contraseñas, **notas cifradas** y **firma digital de mensajes** bajo arquitectura **Zero-Knowledge** con criptografía poscuántica alineada con el estándar **NSA CNSA 2.0 (Nivel 5)**. Todo el cifrado, derivación de llaves y firma digital se ejecuta 100% en local dentro del navegador (`connect-src 'none'`), sin servidores externos.

---

## Arquitectura Criptográfica (NSA CNSA 2.0)

| Función | Algoritmo / Estándar | Uso en Aegis PQC |
| --- | --- | --- |
| **Encapsulamiento de llaves (KEM)** | `ML-KEM-1024` (FIPS 203) + `HKDF-SHA-384` | Cada credencial se cifra con una llave efímera encapsulada mediante la llave pública `ML-KEM-1024` de la bóveda (`@noble/post-quantum`). |
| **Firma digital poscuántica** | `ML-DSA-87` (FIPS 204) sobre `SHA-512` | Firma toda la bóveda (`header` + `entries` + `monotonicCounter`) en JSON canónico y firma los respaldos `.pqc-vault`. |
| **Cifrado autenticado (AEAD)** | `AES-256-GCM` (FIPS 197, IV 96 bits, Tag 128 bits) | Envuelve llaves privadas (`ML-KEM-1024` / `ML-DSA-87`), payloads de credenciales (AAD ligado a `origin + id`) y respaldos. |
| **Derivación de Clave Maestra (KDF)** | Cascada `Argon2id` (`64 MiB`, `t=3`, `p=1`) + `PBKDF2-HMAC-SHA-512` (`600,000` iter.) → `HKDF-SHA-512` | Deriva la llave de envoltura usando un Salt CSPRNG único de `256 bits` (`32 bytes`). La Clave Maestra jamás se guarda en disco. |
| **Integridad y Huella** | `SHA-384` / `SHA-512` (FIPS 180-4) | Cálculo de huella pública (`fingerprintSha384`) y resúmenes canónicos de firma. |

---

## Funcionalidades Principales

### 1. Bóveda Zero-Knowledge y Bloqueo Seguro
- **Creación e inicialización (`OnboardingView`)**: exige Clave Maestra de al menos `10` caracteres, calcula entropía en bits y genera el par de llaves poscuánticas `ML-KEM-1024` + `ML-DSA-87`.
- **Almacenamiento canónico e invariante**: `canonicalJsonStringify` ordena lexicográficamente las llaves JSON antes de firmar con `ML-DSA-87`, evitando rupturas de integridad tras la serialización interna de `chrome.storage.local` en Chromium (con migración automática transparente para firmas previas).
- **Sesión aislada en memoria**: las llaves descifradas residen únicamente en `chrome.storage.session` bajo `TRUSTED_CONTEXTS`.
- **Bloqueo automático y manual**:
  - Temporizador configurable (`1`, `5`, `15`, `30` min o `Manual`, `5 min` por defecto) vía `chrome.alarms`.
  - Bloqueo instantáneo al bloquear el sistema operativo (`chrome.idle` en estado `'locked'`).
  - Bloqueo manual desde la barra superior (`VAULT_LOCK`).
- **Protección contra fuerza bruta**: a partir de `3` intentos fallidos se activa un bloqueo temporal exponencial (`5s`, `10s`, `20s`, ... hasta `300s`) reflejado en tiempo real en `UnlockView`.

### 2. Respaldo Cifrado y Restauración (`.pqc-vault`)
- **Exportación (`BACKUP_EXPORT`)**: genera un sobre `.pqc-vault` (`AEGIS-PQC-CNSA2-BACKUP` v1) cifrado con `HKDF-SHA-512` + `AES-256-GCM` y firmado con `ML-DSA-87`, descargable en el equipo del usuario con nombre `aegis-pqc-backup-YYYY-MM-DD.pqc-vault`.
- **Restauración (`BACKUP_IMPORT`)**: disponible tanto en la pantalla inicial (**Onboarding**), como en **Configuración** y directamente desde **Bóveda Bloqueada** (`UnlockView`).
  - Si se inicia desde `popup.html`, redirige automáticamente a `options.html?view=restore` para evitar que Chrome cierre la ventana emergente al abrir el selector nativo de archivos.
  - Verifica límites seguros del KDF, firma `ML-DSA-87` del envoltorio, coincidencia de llave pública `mlDsaPk` y firma interna de la bóveda antes de restaurar.

### 3. Generador de Contraseñas Seguras CSPRNG y Copiado Rápido
- **Pestaña dedicada `Generador` (`PasswordGeneratorView`)**:
  - Generación uniforme sin sesgo de módulo (*rejection sampling* sobre `crypto.getRandomValues` + barajado Fisher-Yates).
  - Control deslizante (`12–64` caracteres) y atajos rápidos (`16`, `24`, `32`, `48`).
  - Selectores de **Mayúsculas**, **Minúsculas**, **Números**, **Símbolos** y exclusión de caracteres ambiguos (`0/O`, `1/l/I`), junto con barra de fortaleza y entropía en bits.
  - Botones **Regenerar** y **Copiar** justo al lado de la contraseña generada, con limpieza automática del portapapeles (`15s`, `30s`, `60s` o desactivado).
  - Acción rápida **Guardar en nuevo portal cifrado** que precarga la clave generada en `CredentialModal`.
- **Copiado al lado en el modal (`CredentialModal`)**: botón de copiado junto al campo de contraseña (al lado de mostrar/ocultar).

### 4. Notes Cifradas y Firma Digital de Mensajes (`ML-DSA-87`)
- **Pestaña `Notes` (`NotesView`) junto a `Generador`**:
  - Permite redactar notas/mensajes con **Título**, **Etiqueta** (`General`, `Semilla`, `API Key`, `Mensaje`, `Personal`), fijado (`★`) y **Contenido**.
  - Firma cada mensaje con **`ML-DSA-87` (FIPS 204)** sobre `SHA-512` y lo cifra con **`ML-KEM-1024` + `HKDF-SHA-384` + `AES-256-GCM`** (AAD ligado a `id + title`), guardando firma y resumen `SHA-384` exclusivamente dentro del bloque cifrado.
  - Lista los títulos guardados en un **desplegable en la esquina superior derecha** con buscador y filtros por etiqueta/fijado, manteniendo el contenido **ofuscado** por defecto hasta pulsar el **Ojo** (con cuenta regresiva de auto-ocultado).
  - Incluye copiado con auto-limpieza, copia de bloque firmado blindado (`-----BEGIN AEGIS PQC SIGNED MESSAGE-----`), descarga en `.txt` o `.pqc-note.json`, edición, borrado en 2 pasos y verificador `ML-DSA-87` integrado.

### 5. Autocompletado Anti-Phishing en Sitios Web
- **Verificación estricta de origen (`origin-guard.ts`)**: valida `sender.tab.url`, `sender.origin` y `sender.frameId`; bloquea *iframes* de origen cruzado, orígenes excluidos y sitios HTTP no cifrados en Modo Auto cuando `strictHttpsAutoFill` está activo (permitiendo `localhost` / `127.0.0.1` / `[::1]` en desarrollo).
- **Aislamiento visual (`overlay.ts`)**: inyecta badges, selector de cuentas y avisos dentro de un `ShadowRoot` con `mode: 'closed'` evitando acceso de scripts de la página.
- **Detección anti-honeypot (`detector.ts`)**: ignora campos ocultos, deshabilitados, de solo lectura o con dimensiones mínimas insuficientes antes de rellenar credenciales.

---

## Flujo General

```mermaid
flowchart LR
  UI["UI Extension (popup.html / options.html)"] <-->|"chrome.runtime.sendMessage (RPC)"| SW["Service Worker (background.js)"]
  SW <--> CRYPTO["Motor CNSA 2.0 (ML-KEM-1024 / ML-DSA-87 / AES-256-GCM)"]
  SW <--> LOCAL["chrome.storage.local (Bóveda + Ajustes + Lockout)"]
  SW <--> SESSION["chrome.storage.session (TRUSTED_CONTEXTS)"]
  CS["Content Script (content.js / Shadow DOM)"] <-->|"CONTENT_QUERY_PORTAL / FILL / OFFER_SAVE"| SW
```

---

## Requisitos e Instalación

- **Node.js** `>= 20` (compatible con WebCrypto, `crypto.subtle` y ES2023)
- **pnpm**
- **Google Chrome / Chromium** (`>= 120`, Manifest V3)

### 1. Instalar dependencias y compilar

```bash
pnpm install
pnpm build
```

La compilación genera la extensión lista en el directorio `dist/` (`manifest.json`, `popup.html`, `options.html`, `background.js`, `content.js`, `icons/`, `assets/`).

### 2. Cargar en Chrome

1. Abre `chrome://extensions/` en Chrome o Chromium.
2. Activa **Modo de desarrollador** (esquina superior derecha).
3. Pulsa **Cargar descomprimida** (*Load unpacked*) y selecciona la carpeta `dist/`.
4. Fija el icono de **Aegis PQC** en la barra de extensiones.

---

## Scripts de Desarrollo y Pruebas

| Comando | Descripción |
| --- | --- |
| `pnpm dev` | Compila en modo observación (`vite build --watch`). |
| `pnpm typecheck` | Ejecuta verificación estricta de TypeScript (`tsc --noEmit`). |
| `pnpm test` | Ejecuta toda la suite de pruebas con Vitest (`vitest run`). |
| `pnpm icons` | Regenera `public/icons/icon-{16,32,48,128}.png` desde `public/Aegis.svg`. |
| `pnpm build` | Verifica tipos y genera el paquete de producción en `dist/`. |

### Cobertura de Pruebas (`tests/`)

La suite consta de **7 archivos de prueba (59 pruebas)**:

- `tests/crypto.test.ts` (14 pruebas): salts de 256 bits, cifrado/descifrado `ML-KEM-1024 + AES-256-GCM`, detección de manipulación con `ML-DSA-87`, protección AAD por origen, rotación de Clave Maestra, respaldos `.pqc-vault` en versiones `1` y `2` (KDF + `mlDsaPk` autenticados en `buildBackupAadV2`), invariancia de JSON canónico anti-`__proto__` tras reordenamiento en `chrome.storage.local` y compatibilidad con firmas heredadas.
- `tests/signed-notes.test.ts` (5 pruebas): sellado y apertura de notas (`ML-KEM-1024 + AES-256-GCM + ML-DSA-87`), protección AAD por título, verificación externa de bloques blindados `AEGIS PQC SIGNED MESSAGE` y `.pqc-note.json`, rechazo ante manipulación de 1 carácter y descarga diferida en `note-io.ts`.
- `tests/vault-workflow.test.ts` (12 pruebas): flujo E2E simulando `chrome.storage.local` con ordenamiento alfabético de llaves (creación de Clave Maestra, bloqueo explícito y por expiración de sesión, rechazo de operaciones bloqueadas, desbloqueo con Clave Maestra, *backoff* exponencial tras 3 fallos, rotación de clave, exportación y restauración sobre bóveda vacía y bloqueada, ciclo con KDF real de producción `64 MiB Argon2id + 600k PBKDF2-SHA-512` y ciclo completo de notas cifradas/firmadas).
- `tests/password-generator.test.ts` (6 pruebas): longitudes mínimas/máximas y `NaN`, garantías de categorías, modo `avoidAmbiguous`, unicidad estadística y `copySecretWithAutoClear`.
- `tests/backup-io.test.ts` (8 pruebas): descarga DOM diferida de `.pqc-vault`, límite de 16 MiB (`MAX_BACKUP_FILE_BYTES`), reviver anti-prototype pollution, validación estricta de formato de respaldo (`version: 1 | 2`) y propagación de `lockedUntil` en `RpcError`.
- `tests/security.test.ts` (9 pruebas): validación de origen HTTPS, guardia de origen estricta (`frameId === 0`, `sender.origin`/`sender.url`), bloqueo de *iframes* cross-origin, HTTP inseguro, `localhost` y orígenes excluidos.
- `tests/i18n.test.ts` (5 pruebas): paridad de claves y plantillas entre `es.json`/`en.json`, lookups seguros con `Object.prototype.hasOwnProperty.call` y ausencia de colisiones por interpolación.

---

## Estructura del Proyecto

```text
.
├── public/
│   ├── icons/                  # Iconos de la extensión (16, 32, 48, 128 px)
│   ├── logo.jpeg               # Logotipo oficial de Aegis PQC
│   ├── Aegis.svg               # Icono vectorial SVG oficial de la aplicación
│   └── manifest.json           # Manifiesto Chrome MV3 (CSP connect-src 'none')
├── src/
│   ├── background/
│   │   ├── index.ts            # Service Worker, listeners de alarmas, idle y mensajes
│   │   ├── origin-guard.ts     # Política anti-phishing y verificación de origen
│   │   ├── rpc-handler.ts      # Manejador RPC desacoplado de la bóveda
│   │   └── session-manager.ts  # Almacenamiento local/sesión, lockout y alarmas
│   ├── content/
│   │   ├── detector.ts         # Detección segura de campos de usuario/contraseña
│   │   ├── filler.ts           # Relleno compatible con React/Vue/DOM nativo
│   │   ├── index.ts            # Orquestador del content script
│   │   └── overlay.ts          # Interfaz aislada en Shadow DOM cerrado
│   ├── crypto/
│   │   ├── aead.ts             # AES-256-GCM con AAD obligatorio
│   │   ├── constants.ts        # Parámetros normativos NSA CNSA 2.0
│   │   ├── encoding.ts         # Codificación, zeroize, canonicalJsonStringify y orígenes
│   │   ├── kdf.ts              # Cascada Argon2id + PBKDF2-SHA-512 + HKDF-SHA-512
│   │   ├── password-generator.ts # Generador CSPRNG y estimación de entropía
│   │   ├── pqc.ts              # Wrappers ML-KEM-1024 y ML-DSA-87
│   │   ├── signed-notes.ts     # Notas cifradas ML-KEM-1024 y firma/verificación ML-DSA-87
│   │   └── vault-envelope.ts   # Ciclo de vida de bóveda y respaldos .pqc-vault
│   ├── shared/
│   │   ├── protocol.ts         # Contrato tipado RPC entre UI/Content y Service Worker
│   │   └── types.ts            # Modelos de datos y configuración por defecto
│   └── ui/
│       ├── backup-io.ts        # Descarga y parseo seguro de archivos .pqc-vault
│       ├── note-io.ts          # Descarga segura de comprobantes firmados (.txt / .pqc-note.json)
│       ├── rpc-client.ts       # Cliente RPC, RpcError y copiado con auto-limpieza
│       ├── App.tsx             # Shell principal (Portales, Generador, Notes, Ajustes)
│       ├── main.tsx            # Punto de entrada React
│       ├── styles/index.css    # Variables de tema (Titanio Oscuro / Porcelana Claro)
│       └── components/
│           ├── CredentialModal.tsx
│           ├── NotesView.tsx
│           ├── OnboardingView.tsx
│           ├── PasswordGeneratorView.tsx
│           ├── RestoreBackupSection.tsx
│           ├── SettingsView.tsx
│           ├── UnlockView.tsx
│           └── VaultListView.tsx
├── tests/                      # Suite de pruebas unitarias e integrales (Vitest)
├── popup.html                  # Vista emergente de la extensión (400x580)
├── options.html                # Vista completa y flujo de restauración
├── package.json
├── pnpm-workspace.yaml
├── tsconfig.json
├── vite.config.ts              # Build Vite + bundle IIFE para content.js
└── vitest.config.ts
```

---

## Seguridad Operativa

- Nunca compartas ni subas archivos `.pqc-vault` junto con tu Clave Maestra ni llaves privadas de empaquetado (`*.pem`).
- Al usar la arquitectura **Zero-Knowledge** sin servidores, la pérdida de la Clave Maestra sin un respaldo `.pqc-vault` impide descifrar la bóveda. Exporta respaldos periódicos desde **Configuración → Respaldo Cifrado (`.pqc-vault`)** y guárdalos en un medio seguro.

---

## Licencia

**Aegis PQC** — Copyright (C) 2026 Julio Vinachi

Aegis PQC es software libre: puedes redistribuirlo y/o modificarlo bajo los términos de la **GNU General Public License** publicada por la Free Software Foundation, versión 3 de la Licencia.

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, version 3 of the License.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with this program. If not, see <https://www.gnu.org/licenses/>.

El texto completo de la licencia está en [`LICENSE`](./LICENSE).

---

<div align="center">

Si quieres contribuir y apoyar el desarrollo, puedes hacerlo si así lo deseas (web3 EVM):

`0x63a77737e969a630ba1b48170eb6539ad5f3a444`

</div>
