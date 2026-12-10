# Política de Privacidad — Aegis PQC / Privacy Policy — Aegis PQC

**Última actualización / Last updated:** 2026-12-08  
**Extensión / Extension:** Aegis PQC — Bóveda Poscuántica CNSA 2.0  
**Contacto / Support:** [https://github.com/julio899/cifrador-pqc-extension/issues](https://github.com/julio899/cifrador-pqc-extension/issues)

---

## Español

### 1. Arquitectura 100% Local y Zero-Knowledge
Aegis PQC es una extensión para navegador diseñada bajo un modelo estricto **Zero-Knowledge** y **100% local**. La extensión **no opera servidores remotos**, **no requiere cuentas en la nube**, **no utiliza telemetría ni analíticas** y bloquea toda comunicación saliente desde las páginas de la extensión mediante su Política de Seguridad de Contenidos (`Content-Security-Policy: script-src 'self'; object-src 'none'; connect-src 'none'; base-uri 'none'; form-action 'none';`).

### 2. Datos tratados en tu dispositivo
Para cumplir su propósito único como gestor de contraseñas y bóveda cifrada, Aegis PQC procesa exclusivamente en el dispositivo del usuario:
- **Credenciales de sitios web y notas cifradas**: nombres de usuario, contraseñas, orígenes (`https://...`), etiquetas y notas ingresadas voluntariamente por el usuario. Todos estos datos se cifran localmente con `ML-KEM-1024` (FIPS 203), `HKDF-SHA-384` y `AES-256-GCM`, y se firman con `ML-DSA-87` (FIPS 204) antes de guardarse en `chrome.storage.local`.
- **Clave Maestra y llaves de sesión**: la Clave Maestra **nunca** se almacena en disco ni se transmite. Se utiliza únicamente en memoria para derivar llaves mediante `Argon2id` + `PBKDF2-HMAC-SHA-512` + `HKDF-SHA-512`. Las llaves de sesión descifradas permanecen únicamente en `chrome.storage.session` (restringido a `TRUSTED_CONTEXTS`) y se destruyen al bloquear la bóveda, cerrar el navegador, expirar el temporizador o bloquear el sistema operativo.
- **Respaldos locales (`.pqc-vault` / `.pqc-note.json` / `.txt`)**: se generan únicamente cuando el usuario solicita exportar un archivo hacia su propio equipo.

### 3. Uso de permisos del navegador
- `storage`: guarda la bóveda cifrada y preferencias en local (`chrome.storage.local`) y llaves temporales en memoria (`chrome.storage.session`).
- `alarms` e `idle`: ejecutan el bloqueo automático por inactividad o bloqueo del sistema operativo y la limpieza automática del portapapeles.
- `activeTab`: lee el origen de la pestaña activa únicamente cuando el usuario abre el popup de la extensión.
- `clipboardWrite`: copia secretos a solicitud del usuario y limpia el portapapeles automáticamente tras el tiempo configurado.
- `https://*/*` y `http://*/*` (`content_scripts`): detecta formularios de acceso en páginas web visitadas para mostrar el selector aislado en Shadow DOM y rellenar credenciales en local. No recopila historial ni contenido de navegación.

### 4. Transferencia, venta y retención de datos
- **Cero transmisión o venta**: Aegis PQC no transmite, comparte, vende ni alquila datos del usuario a terceros, anunciantes ni corredores de datos.
- **Control total del usuario**: puedes editar, exportar o eliminar entradas individuales o toda la bóveda en cualquier momento, o desinstalar la extensión para eliminar todos los datos locales de `chrome.storage`.

### 5. Cumplimiento de Uso Limitado (Chrome Web Store User Data Policy)
The use of information received from Google APIs and Chrome Extension APIs will adhere to the Chrome Web Store User Data Policy, including the Limited Use requirements.

---

## English

### 1. 100% Local Zero-Knowledge Architecture
Aegis PQC is a browser extension built on a strict **Zero-Knowledge** and **100% local** architecture. The extension **does not operate remote servers**, **does not require cloud accounts**, **collects zero telemetry or analytics**, and prevents outbound network requests from extension pages via its Content Security Policy (`script-src 'self'; object-src 'none'; connect-src 'none'; base-uri 'none'; form-action 'none';`).

### 2. Data Handled Locally on Your Device
To fulfill its single purpose as a password and encrypted notes vault, Aegis PQC handles the following data strictly on the user's device:
- **Website credentials and encrypted notes**: usernames, passwords, website origins, labels, and notes voluntarily saved by the user. All entries are encrypted locally using `ML-KEM-1024` (FIPS 203), `HKDF-SHA-384`, and `AES-256-GCM`, and signed with `ML-DSA-87` (FIPS 204) before being stored in `chrome.storage.local`.
- **Master Password and session keys**: your Master Password is **never** written to disk or transmitted. It is used solely in memory for key derivation (`Argon2id` + `PBKDF2-HMAC-SHA-512` + `HKDF-SHA-512`). Decrypted session keys reside strictly in `chrome.storage.session` (restricted to `TRUSTED_CONTEXTS`) and are wiped when locking the vault, locking the OS, closing the browser, or upon auto-lock expiration.
- **Local backups (`.pqc-vault` / `.pqc-note.json` / `.txt`)**: generated on-demand directly to the user's local filesystem only when explicitly exported by the user.

### 3. Browser Permissions
- `storage`: stores the encrypted vault and preferences locally (`chrome.storage.local`) and ephemeral unlocked keys in memory (`chrome.storage.session`).
- `alarms` & `idle`: trigger configurable auto-lock, OS-lock vault wiping, and automatic clipboard clearing.
- `activeTab`: reads the active tab origin solely upon explicit user interaction with the extension popup.
- `clipboardWrite`: copies user-selected secrets and clears the clipboard automatically after the configured timeout.
- `https://*/*` and `http://*/*` (`content_scripts`): detects login inputs on visited pages to render an isolated closed Shadow DOM selector and autofill credentials locally. No browsing history or page content is collected or transmitted.

### 4. Data Sharing, Sale, and Deletion
- **Zero sharing or sale**: Aegis PQC never transmits, sells, transfers, or discloses user data to third parties, advertisers, or data brokers.
- **User control & deletion**: users may modify, export, or delete any entry at any time, or uninstall the extension to permanently erase all local vault data.

### 5. Chrome Web Store Limited Use Disclosure
The use of information received from Google APIs and Chrome Extension APIs will adhere to the Chrome Web Store User Data Policy, including the Limited Use requirements.
