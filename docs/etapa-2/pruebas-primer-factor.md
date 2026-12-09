# Etapa 2: construcción del primer factor (identidad)

Este documento relaciona cada requisito de la etapa con la prueba que lo demuestra.

## Cómo ejecutar las pruebas

```
npm install
npm test
```

`npm test` ejecuta los 6 archivos de la carpeta `tests/` y guarda el resultado en
[`resultado-pruebas.txt`](resultado-pruebas.txt). Requiere un archivo `.env` creado a partir de `.env.example`.

## Requisitos y evidencia

| Requisito | Cómo se cumple | Prueba que lo demuestra |
|---|---|---|
| Registro con usuario y contraseña | `POST /api/registro` y pantalla `/registro` | `04` (2, 3, 4) · `05` (1) |
| Inicio de sesión con usuario y contraseña | `POST /api/login` y pantalla `/login` | `04` (6, 7) · `05` (1) |
| Contraseñas con hash, nunca en texto plano | bcrypt con costo 12 y sal aleatoria por contraseña | `03` (3, 4) · `04` (2) |
| Validación de entradas | Reglas en el servidor (`validacion.js`); el navegador solo ayuda | `03` (1, 2) · `04` (4, 5, 16) |
| Sesiones seguras del lado del servidor | `express-session` guardada en SQLite; cookie `sid` con `HttpOnly` y `SameSite=Lax` | `01` (1 a 6) · `04` (7, 8) |
| Sesión intermedia `PENDIENTE_2FA` sin acceso completo | Se crea al validar la contraseña, con identificador nuevo | `02` (14) · `04` (7, 9) · `05` (3) |
| Rutas privadas protegidas desde el backend | Guardias `requerirAutenticada`, `requerirPendiente`, `requerirInvitado` | `02` (1 a 13) · `04` (9, 10) · `05` (3, 4, 5) |
| Cambiar la URL a mano no permite entrar | Las páginas `.html` no se publican; solo se envían tras revisar la sesión | `04` (9, 10, 12) · `05` (2, 3) |
| Cookies falsas o manipuladas no sirven | Cookie firmada con `SESSION_SECRET` | `04` (11) |
| Límite de intentos y bloqueo temporal | 5 fallos bloquean 15 minutos; se cuenta antes de comparar | `03` (8, 9, 10, 11) · `04` (15) |
| Mensajes que no revelan si el usuario existe | Mismo mensaje y misma comparación con un hash falso | `03` (7) · `04` (6) |
| Cierre de sesión real | Se destruye la sesión en el servidor y se borra la cookie | `02` (17) · `04` (14) · `05` (5) |
| Sin autenticación en `localStorage` | La sesión vive solo en el servidor | `05` (7) |
| Sin JavaScript escrito dentro del HTML | La política CSP de Helmet lo bloquearía | `05` (6, 8) |
| Preparación para el segundo factor | `autenticarSesion` (solo desde `PENDIENTE_2FA`) y columnas `totp_*` en la base | `02` (15, 16) · `00` |

## Pruebas manuales en el navegador

1. Registro con datos inválidos: el servidor responde con un mensaje y no crea la cuenta.
2. Registro correcto: lleva al login con un aviso verde.
3. Login con contraseña incorrecta: mensaje genérico y el campo de contraseña queda vacío.
4. Login correcto: lleva a `/verificar`.
5. Escribir `/panel` a mano estando en sesión pendiente: devuelve a `/verificar`.
6. Escribir `/panel.html`: "Pagina no encontrada".
7. Cerrar sesión y pulsar "Atrás": no aparece la pantalla de verificación.
8. Herramientas del navegador: la cookie `sid` tiene `HttpOnly` y `SameSite: Lax`, y el almacenamiento local está vacío.
9. Base de datos: el hash de la contraseña empieza con `$2b$12$` y mide 60 caracteres.

## Alcance y límites de esta etapa

- El panel todavía **no se puede abrir con un usuario real**, porque el segundo factor se implementa en la Etapa 3. Las pruebas automáticas comprueban el panel simulando una sesión autenticada (cambiando el estado de la sesión en una base de datos temporal).
- La pantalla `/verificar` es provisional: tiene el diseño final, pero todavía no valida el código.
- El límite por dirección IP se desactiva solo durante las pruebas automáticas, para que no se bloqueen entre sí. Se probará a mano en la Etapa 4.