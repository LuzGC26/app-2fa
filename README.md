# App 2FA: autenticación de dos factores con TOTP

Aplicación web con **registro, inicio de sesión con contraseña y segundo factor TOTP de 6 dígitos**, compatible con Google Authenticator y Microsoft Authenticator. Proyecto escolar de Ingeniería de Software, desarrollado en cuatro etapas.

**Tecnologías:** HTML, CSS y JavaScript (sin frameworks) en el navegador; Node.js y Express en el servidor; SQLite como base de datos.

## Qué hace

1. El usuario se **registra** (la contraseña se guarda con hash, nunca en texto plano).
2. **Inicia sesión** con usuario y contraseña (primer factor). El servidor crea una sesión **pendiente de verificación**: todavía no puede ver el panel.
3. Si es su primera vez, **vincula su app autenticadora** escaneando un código QR y confirma con un primer código.
4. Escribe el **código de 6 dígitos** (segundo factor). Si es válido, vigente y no usado, la sesión pasa a **autenticada** y se abre el **panel principal**.
5. Al **cerrar sesión**, la sesión se destruye en el servidor.

## Instalación

Requisitos: **Node.js 22 o superior** (probado con la v24.12.0) y una app autenticadora en el teléfono.

```
git clone https://github.com/LuzGC26/app-2fa.git
cd app-2fa
npm install
copy .env.example .env
```

(En Linux o macOS usa `cp .env.example .env`.)

Abre `.env` y reemplaza los valores de ejemplo:

| Variable | Qué es | Cómo generarla |
|---|---|---|
| `SESSION_SECRET` | Secreto que firma la cookie de sesión (mínimo 32 caracteres) | `node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"` |
| `TOTP_CLAVE_CIFRADO` | Clave que cifra los secretos TOTP en la base (exactamente 64 caracteres hexadecimales) | `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"` |
| `PORT` | Puerto del servidor (por defecto 3000) | |
| `DB_PATH` | Ruta del archivo de la base de datos (por defecto `data/app.db`) | |

Si falta alguna de las dos claves, o es inválida, el servidor **se niega a arrancar**. No subas nunca tu `.env` a GitHub (ya está en `.gitignore`). Si pierdes o cambias `TOTP_CLAVE_CIFRADO`, los secretos ya guardados dejan de poder leerse y los usuarios tendrían que vincular su app otra vez.

**Nota sobre `npm install`:** el archivo `.npmrc` activa `ignore-scripts=true`. Las librerías nativas (`bcrypt` y `better-sqlite3`) ya traen su binario precompilado, así que no hace falta Visual Studio ni compilar nada, y ninguna librería ejecuta código durante la instalación.

## Ejecución

```
npm start
```

Abre `http://localhost:3000`. Para detener el servidor, presiona **Ctrl + C**.

Para probarlo: ve a `/registro`, crea una cuenta, inicia sesión, escanea el QR con tu app autenticadora y escribe el código de 6 dígitos.

## Pruebas

```
npm test
```

Ejecuta los 10 archivos de `tests/` y guarda un informe. Las pruebas que crean cuentas usan bases de datos temporales que borran al terminar, así que no modifican tus usuarios de `data/app.db`. Resultado esperado: `Todas las pruebas pasaron (10 archivos).`

| Archivo | Qué comprueba |
|---|---|
| `00-verificar-bd.js` | Creación de las tablas |
| `01-verificar-almacen-sesiones.js` | Sesiones persistentes en SQLite |
| `02-verificar-guardias.js` | Guardias de ruta según el estado de la sesión |
| `03-verificar-usuarios.js` | Validaciones, hash de contraseñas, intentos y bloqueo |
| `04-verificar-rutas.js` | Registro, login y logout por HTTP |
| `05-verificar-pantallas.js` | Pantallas, cabeceras de seguridad y ausencia de JavaScript en línea |
| `06-verificar-totp-servicio.js` | Códigos TOTP, tolerancia y cifrado del secreto |
| `07-verificar-dosfactores.js` | Activar el 2FA, intentos, bloqueo y reutilización |
| `08-verificar-api-2fa.js` | API del segundo factor por HTTP |
| `09-verificar-flujo-completo.js` | Recorrido completo y casos que no deben pasar |

Las pruebas manuales de seguridad de la Etapa 4 están en [docs/etapa-4/reporte-pruebas.md](docs/etapa-4/reporte-pruebas.md).

## Arquitectura

```
Navegador (HTML, CSS, JS)  ──HTTP──►  Express (src/)  ──►  SQLite (data/app.db)
   páginas en public/                  seguridad, sesiones,      tablas: usuarios, sesiones
                                       rutas y servicios
```

| Capa | Carpeta | Responsabilidad |
|---|---|---|
| Pantallas | `public/` | HTML, CSS y `js/app.js`. No guardan nada de autenticación en el navegador |
| Configuración | `src/app.js`, `src/server.js` | Cabeceras, sesiones, límites y arranque del servidor |
| Rutas | `src/routes/` | `auth.routes.js` (registro, login, logout), `dosfactores.routes.js` (API del 2FA) y `paginas.routes.js` (las pantallas) |
| Guardias | `src/middleware/` | `auth.js` y `dosfactores.js`: deciden qué ruta puede ver cada estado de sesión |
| Servicios | `src/services/` | Lógica: usuarios y contraseñas, sesiones, TOTP, validación y 2FA por usuario |
| Datos | `src/db/` | Conexión a SQLite y almacén de sesiones |
| Pruebas | `tests/` | Pruebas automáticas |

**Tablas:** `usuarios` (usuario, hash de la contraseña, contadores de intentos, bloqueo, secreto TOTP cifrado, estado del 2FA, último intervalo usado) y `sesiones` (identificador, datos de la sesión y vencimiento).

**Rutas principales**

| Ruta | Quién entra |
|---|---|
| `/login`, `/registro` | Solo quien no tiene sesión |
| `/verificar`, `/vincular` | Solo quien pasó la contraseña y falta el código (`/vincular` además requiere no haber activado el 2FA) |
| `/panel` | Solo sesión **autenticada** |
| `POST /api/registro`, `/api/login`, `/api/logout` | Primer factor |
| `GET /api/2fa/estado`, `POST /api/2fa/configurar`, `/confirmar`, `/verificar` | Segundo factor (requieren sesión pendiente) |
| `GET /api/panel/datos` | Solo sesión autenticada |

### Estados de sesión

| Estado | Qué significa | Qué puede abrir |
|---|---|---|
| Sin sesión | No ha iniciado sesión | Login y registro |
| `PENDIENTE_2FA` | Contraseña correcta, falta el código | Verificación (o vincular la app) |
| `AUTENTICADA` | Pasó ambos factores | Panel principal |

## Cómo funciona el 2FA

- **TOTP (RFC 6238):** la app autenticadora y el servidor comparten un secreto. Cada 30 segundos ambos calculan un código de 6 dígitos a partir del secreto y de la hora, así que no hace falta enviarse nada por la red. Se usan las librerías `otplib` y `qrcode`; no se programó ningún algoritmo criptográfico propio.
- **Vinculación:** el servidor genera el secreto, lo guarda **cifrado** y muestra el QR **una sola vez**. El 2FA solo se activa cuando el usuario escribe un primer código válido, para comprobar que su app quedó bien vinculada.
- **Validación:** el servidor acepta el intervalo anterior, el actual y el siguiente (±30 s, para absorber diferencias de reloj). Un código más viejo se rechaza.
- **Sin reutilización:** se guarda el último intervalo aceptado; un código igual o anterior se rechaza aunque siga vigente.
- **Paso a autenticada:** al validar el código, el servidor **regenera el identificador de sesión**, de modo que la cookie del paso 1 deja de servir.

## Medidas de seguridad

| Medida | Cómo se aplica |
|---|---|
| Contraseñas | Hash **bcrypt** (costo 12); nunca en texto plano |
| Validación de entradas | En el servidor, aunque la pantalla también valide |
| Mensajes genéricos | "Usuario o contraseña incorrectos" y "Código incorrecto o expirado": no revelan qué falló |
| Bloqueo de cuentas | 5 intentos fallidos (de contraseña o de código) bloquean la cuenta 15 minutos. Los intentos se cuentan **antes** de verificar, para resistir peticiones en paralelo |
| Límite por IP | Registro 10 por hora, login 30 por 15 min, rutas del 2FA 60 por 15 min y 300 en toda la API |
| Sesiones en el servidor | Guardadas en SQLite, no en memoria; sobreviven a un reinicio |
| Cookie de sesión | `HttpOnly`, `SameSite=Lax`, `secure` en producción, 30 minutos de inactividad |
| Nada en el navegador | No se guarda ningún token en `localStorage` ni `sessionStorage` |
| Rutas protegidas | Cada ruta privada revisa el estado de la sesión **en el servidor**; los archivos `.html` no se sirven directamente |
| Secreto TOTP | Cifrado con AES-256-GCM, ligado a la cuenta del usuario; nunca se vuelve a enviar al navegador después de la vinculación |
| Cabeceras | Helmet con política de contenido (CSP), sin JavaScript en línea y sin `X-Powered-By` |
| Peticiones que cambian datos | Solo se aceptan como JSON (415 en otro caso) |
| Base de datos | Consultas parametrizadas (sin concatenar texto) |
| Respuestas | `Cache-Control: no-store`; los errores no revelan detalles internos |
| Instalación | `ignore-scripts=true` en `.npmrc` |

## Limitaciones conocidas

- **Primer vínculo por confianza en el primer uso:** si una cuenta nunca activó el 2FA, quien inicie sesión primero con la contraseña vincula su app.
- **Sin códigos de recuperación:** si el usuario pierde su teléfono, no puede recuperar la cuenta.
- **Bloqueo aprovechable:** quien conozca un usuario puede bloquear su cuenta a propósito con intentos fallidos.
- **El cifrado depende de `.env`:** quien obtenga la base **y** la clave `TOTP_CLAVE_CIFRADO` puede descifrar los secretos.
- **Sin HTTPS:** el prototipo corre en `localhost`. En producción debe ir detrás de HTTPS.

## Entregables por etapa

| Etapa | Entregable | Dónde | Etiqueta |
|---|---|---|---|
| 1. Análisis y diseño | Diagrama de flujo | [PNG](docs/etapa-1/01-diagrama/diagrama-flujo-2fa.png), [PDF](docs/etapa-1/01-diagrama/diagrama-flujo-2fa.pdf), [editable](docs/etapa-1/01-diagrama/diagrama-flujo-2fa.drawio) | `etapa-1` |
| | Wireframes de 5 pantallas | [PDF](docs/etapa-1/02-wireframes/wireframes-2fa.pdf), [editable](docs/etapa-1/02-wireframes/wireframes-2fa.drawio) | |
| | Documentación del sistema 2FA | [PDF](docs/etapa-1/03-documentacion/documentacion-etapa-1.pdf) | |
| 2. Primer factor | Registro, login, sesión pendiente y rutas protegidas | [Pruebas](docs/etapa-2/pruebas-primer-factor.md), [informe](docs/etapa-2/resultado-pruebas.txt) | `etapa-2-corregida` (instala con `npm install` en Windows) |
| 3. Segundo factor | TOTP, QR, anti-reutilización y bloqueo | [Notas](docs/etapa-3/notas-etapa-3.md), [informe](docs/etapa-3/resultado-pruebas.txt) | `etapa-3` |
| 4. Pruebas y documentación | Reporte de pruebas, evidencias y guion de la demostración | [Reporte](docs/etapa-4/reporte-pruebas.md), [evidencias](docs/etapa-4/evidencias), [guion](docs/etapa-4/guion-demostracion.md) | `etapa-4` (versión final) |

## Estructura del repositorio

```
app-2fa/
├── .env.example
├── .gitignore
├── .npmrc
├── README.md
├── package.json
├── package-lock.json
├── docs/
│   ├── etapa-1/   (01-diagrama, 02-wireframes, 03-documentacion)
│   ├── etapa-2/   (pruebas-primer-factor.md, resultado-pruebas.txt)
│   ├── etapa-3/   (notas-etapa-3.md, resultado-pruebas.txt)
│   └── etapa-4/   (reporte-pruebas.md, guion-demostracion.md, resultado-pruebas.txt, evidencias/)
├── public/        (login, registro, vincular, verificar, panel, css/, js/)
├── src/           (app.js, server.js, db/, middleware/, routes/, services/)
└── tests/         (00 a 09, ejecutar-todo.js, comprobar-librerias-totp.js)
```
