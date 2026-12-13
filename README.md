# Acceso Seguro 2FA

Aplicación web con **autenticación de dos factores (2FA)** mediante código TOTP de 6 dígitos (compatible con Google Authenticator). Proyecto escolar de Ingeniería de Software.

**Tecnología:** HTML, CSS, JavaScript, Node.js, Express y SQLite.

## Estado del proyecto

| Etapa | Descripción | Estado |
|---|---|---|
| 1 | Análisis y Diseño | Entregada |
| 2 | Primer factor (usuario y contraseña, sesión pendiente) | Entregada |
| 3 | Segundo factor (código TOTP) | Pendiente |
| 4 | Pruebas de seguridad y documentación | Pendiente |

## Cómo ejecutar el proyecto

Requiere **Node.js 24** o superior.

1. Instala las dependencias:

   ```
   npm install
   ```

2. Crea tu archivo de configuración a partir de la plantilla:

   ```
   copy .env.example .env
   ```

3. Genera un secreto y pégalo en `.env` como valor de `SESSION_SECRET`:

   ```
   node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
   ```

4. Arranca el servidor y abre <http://localhost:3000>:

   ```
   npm start
   ```

5. Ejecuta todas las pruebas (guarda el resultado en `docs/etapa-2/resultado-pruebas.txt`):

   ```
   npm test
   ```

## Qué funciona hasta la Etapa 2

- Registro con validación de datos (usuario de 3 a 20 caracteres; contraseña de 8 a 72 caracteres con letras y números).
- Inicio de sesión con usuario y contraseña. Las contraseñas se guardan con hash **bcrypt** (costo 12), nunca en texto plano.
- Bloqueo de la cuenta por 15 minutos tras 5 intentos fallidos.
- Sesiones **del lado del servidor, guardadas en SQLite**, con cookie `HttpOnly` y `SameSite=Lax`. No se guarda nada de autenticación en `localStorage`.
- Estado de sesión **PENDIENTE_2FA** tras validar la contraseña: no da acceso al panel.
- Rutas privadas protegidas **en el servidor**: cambiar la URL a mano no permite entrar.

El panel principal todavía no se puede abrir con un usuario real, porque el segundo factor se implementa en la Etapa 3.

## Estados de sesión

- **Sin sesión:** solo puede abrir Login y Registro.
- **PENDIENTE_2FA:** contraseña correcta, falta el código; solo puede abrir Verificación.
- **AUTENTICADA:** pasó ambos factores; puede abrir el Panel Principal.

## Estructura del proyecto

```
app-2fa/
├── docs/            Entregables de cada etapa
├── public/          Pantallas (HTML), estilos (CSS) y código del navegador (JS)
├── src/
│   ├── db/          Base de datos SQLite y almacén de sesiones
│   ├── middleware/  Guardias de ruta
│   ├── routes/      API (registro, login, logout) y pantallas
│   └── services/    Validación, usuarios y sesiones
├── tests/           Pruebas automáticas
├── .env.example     Plantilla de configuración (sin secretos)
└── README.md
```

## Entregables

### Etapa 1: análisis y diseño

| Entregable | Archivos |
|---|---|
| Diagrama de flujo del inicio de sesión en dos pasos | [PDF](docs/etapa-1/01-diagrama/diagrama-flujo-2fa.pdf) · [PNG](docs/etapa-1/01-diagrama/diagrama-flujo-2fa.png) · [editable (.drawio)](docs/etapa-1/01-diagrama/diagrama-flujo-2fa.drawio) |
| Wireframes de 5 pantallas (Login, Registro, Vincular QR, Verificación 2FA y Panel Principal) | [PDF](docs/etapa-1/02-wireframes/wireframes-2fa.pdf) · [editable (.drawio)](docs/etapa-1/02-wireframes/wireframes-2fa.drawio) |
| Documentación del sistema 2FA, las sesiones y los controles de seguridad | [PDF](docs/etapa-1/03-documentacion/documentacion-etapa-1.pdf) |

### Etapa 2: primer factor

Para ejecutar la Etapa 2 usa la etiqueta `etapa-2-corregida` (incluye el archivo `.npmrc` que permite instalar con `npm install` en Windows sin compilar).

| Entregable | Archivos |
|---|---|
| Requisitos y la prueba que demuestra cada uno | [pruebas-primer-factor.md](docs/etapa-2/pruebas-primer-factor.md) |
| Resultado de la ejecución de las pruebas | [resultado-pruebas.txt](docs/etapa-2/resultado-pruebas.txt) |



## Instalación

Requisitos: **Node.js 22 o superior** (probado con la v24).

```
git clone [https://github.com/LuzGC26/app-2fa.git](https://github.com/LuzGC26/app-2fa.git)
cd app-2fa
npm install
copy .env.example .env
```

Después edita `.env` y reemplaza `SESSION_SECRET` por un texto aleatorio de al menos 32 caracteres.

**Nota sobre `npm install`:** el archivo `.npmrc` del proyecto activa `ignore-scripts=true`. Las librerías nativas (`bcrypt` y `better-sqlite3`) ya traen su binario precompilado, así que no se necesita Visual Studio ni compilar nada.

## Etapa 3: segundo factor (TOTP)

Para ejecutar la Etapa 3 usa la etiqueta `etapa-3`.

Además de `SESSION_SECRET`, el archivo `.env` necesita `TOTP_CLAVE_CIFRADO` (64 caracteres hexadecimales). Genera una con:

```
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

Pega el resultado en `.env` y arranca con `npm start`. Si falta o es inválida, el servidor se niega a arrancar.

Para probarlo: abre `http://localhost:3000/registro`, crea una cuenta, inicia sesión, escanea el QR con Google Authenticator o Microsoft Authenticator y escribe el código de 6 dígitos.

| Entregable | Archivo |
|---|---|
| Notas de la etapa (flujo, controles y limitaciones) | [notas-etapa-3.md](docs/etapa-3/notas-etapa-3.md) |
| Informe de pruebas (10 archivos) | [resultado-pruebas.txt](docs/etapa-3/resultado-pruebas.txt) |