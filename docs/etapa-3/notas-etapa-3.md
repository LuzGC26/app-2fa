# Etapa 3 – Segundo factor (TOTP)

## Qué se construyó

- Segundo factor con **TOTP de 6 dígitos** (RFC 6238), compatible con Google Authenticator y Microsoft Authenticator.
- Librerías mantenidas: `otplib` (códigos) y `qrcode` (imagen del QR). No se programó ningún algoritmo criptográfico propio.
- Pantalla **/vincular** (QR y clave manual) y pantalla **/verificar** (código de 6 dígitos).
- Rutas `/api/2fa/estado`, `/configurar`, `/confirmar` y `/verificar`.

## Flujo

1. El usuario se registra (no se abre sesión).
2. Inicia sesión con contraseña: el servidor crea una sesión `PENDIENTE_2FA`. El panel sigue cerrado.
3. Si aún no vinculó su app, `/verificar` lo manda a `/vincular`. El servidor genera el secreto, lo guarda **cifrado** y muestra el QR una sola vez.
4. El usuario escribe el primer código. Solo si es válido se activa el 2FA.
5. En cada inicio de sesión posterior, tras la contraseña se pide el código.
6. Con un código válido, la sesión pasa a `AUTENTICADA` y **se regenera el identificador de sesión**.
7. Cerrar sesión destruye la sesión en el servidor.

## Controles de seguridad del segundo factor

| Control | Cómo se aplica |
|---|---|
| Secreto protegido | Cifrado con AES-256-GCM; la clave `TOTP_CLAVE_CIFRADO` vive en `.env` y no se sube a GitHub. El cifrado está ligado al usuario (si se copia el secreto a otra cuenta, no se descifra). |
| Secreto no expuesto | Solo se entrega en `/configurar`, mientras el 2FA no está activo. Después, el servidor responde 409. |
| Expiración | Cada código cambia cada 30 segundos. |
| Tolerancia limitada | Solo se aceptan el intervalo anterior, el actual y el siguiente (±30 s). |
| Sin reutilización | Se guarda el último intervalo aceptado; un código igual o anterior se rechaza. |
| Límite de intentos | 5 códigos incorrectos cierran la sesión pendiente y bloquean la cuenta 15 minutos. Los intentos se cuentan **antes** de verificar. |
| Activación confirmada | El 2FA se activa solo cuando el usuario demuestra que su app quedó bien vinculada. |
| Sesión segura | Cookie HttpOnly y SameSite=Lax; sesiones guardadas en SQLite; id regenerado al autenticar. |
| Mensaje genérico | "Código incorrecto o expirado": no dice si el código estaba mal, vencido o ya usado. |

## Decisiones de diseño

- `/verificar` es la "puerta única" de toda sesión pendiente. Desde ahí el navegador consulta al servidor y, si no hay 2FA, va a `/vincular`. La seguridad real está en la API, no en la redirección.
- La pantalla del QR sale en el **primer inicio de sesión**, no justo después del registro como en el wireframe, porque el registro no abre sesión y el secreto solo se entrega con una sesión pendiente.
- Se agregó "Cancelar e iniciar con otra cuenta" para que una sesión pendiente no quede atrapada.

## Pruebas

`npm test` ejecuta 10 archivos. Los nuevos de esta etapa:

- `06`: servicio TOTP (cifrado, códigos, expiración).
- `07`: lógica por usuario (activar, intentos, bloqueo, reutilización).
- `08`: API del 2FA por HTTP.
- `09`: recorrido completo y casos que no deben pasar.

Evidencia: `docs/etapa-3/resultado-pruebas.txt`. Además se probó a mano en el navegador con Google Authenticator.

## Limitaciones conocidas

- **Primer vínculo (confianza en el primer uso):** si una cuenta nunca activó el 2FA, quien inicie sesión primero con la contraseña vincula su app. Quien robe la contraseña antes de que el dueño active el 2FA podría quedarse con el segundo factor. En un sistema real se activaría en el momento del registro o con verificación por correo.
- **Sin códigos de recuperación:** si el usuario pierde su teléfono, no hay forma de recuperar la cuenta.
- **Bloqueo aprovechable:** quien conozca un usuario y su contraseña puede bloquear la cuenta con códigos erróneos; el bloqueo protege contra adivinar, pero también permite molestar.
- **El cifrado depende de `.env`:** si alguien obtiene la base de datos **y** la clave `TOTP_CLAVE_CIFRADO`, puede descifrar los secretos. Si se pierde la clave, hay que volver a vincular.
- **Sin HTTPS:** el prototipo corre en localhost. En producción la cookie debe llevar `secure` y el servidor ir detrás de HTTPS.
- **Aclaración sobre la Etapa 1:** la documentación de la Etapa 1 decía que el secreto se guardaría sin cifrar. Esa limitación **ya no aplica**: en esta etapa se cifra.