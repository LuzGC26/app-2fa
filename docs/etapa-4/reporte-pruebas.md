# Reporte de pruebas: sistema 2FA (Etapa 4)

| Dato | Valor |
|---|---|
| Proyecto | App web con autenticación de dos factores (TOTP) |
| Autora | [Luz Areli Gonzalez Castillo, Areli Yasvet Villa-Santoyo] |
| Materia / Profesor | [Seguridad de la Informacion y Analisis Forense, Ladislao Acosta Cortes ] |
| Fecha de ejecución | 13 de diciembre de 2026 |
| Repositorio | https://github.com/LuzGC26/app-2fa |

## 1. Objetivo y alcance

Comprobar que el sistema funciona como se diseñó y que **no se puede evadir el segundo factor**: código incorrecto, código expirado, reutilización de un código, intentos excesivos y acceso directo a la URL del panel.

Las pruebas son **funcionales y de seguridad básica**, ejecutadas a mano en un entorno local con cuentas de prueba. No son una auditoría de seguridad profesional (ver sección 7).

## 2. Entorno

| Elemento | Detalle |
|---|---|
| Sistema | Windows, ejecución local |
| Servidor | Node.js v24.12.0, npm 11.6.2, Express, SQLite, en `http://localhost:3000` |
| Segundo factor | Google Authenticator en un teléfono (TOTP de 6 dígitos, 30 s) |
| Cuentas de prueba | `alumna4` (pruebas 1 a 8 y 10 a 15) y `alumna6` (prueba 9, para no bloquear la cuenta principal) |

## 3. Resultados

**Resumen: 15 pruebas ejecutadas, 15 aprobadas, 0 fallidas.**

| N.º | Caso de prueba | Procedimiento | Resultado esperado | Resultado obtenido | Estado | Evidencia |
|---|---|---|---|---|---|---|
| 1 | Registro correcto | En `/registro`, crear `alumna4` con una contraseña válida | Redirige a `/login` con aviso de cuenta creada; no abre sesión; contraseña guardada con hash | Redirigió a `/login?registrado=1` con el aviso. `/panel` a mano devolvió a `/login`. En la base: hash `$2b$12$` de 60 caracteres, `totp_activo` 0 y sin secreto | Aprobada | [P01a](evidencias/P01a-registro-correcto.png), [P01b](evidencias/P01b-hash-en-base-de-datos.png) |
| 2 | Registro con datos inválidos | Probar usuario corto, con espacio, contraseña corta y sin números, usuario repetido (con mayúscula), confirmación distinta; y la confirmación distinta directo por `curl` | Cada caso se rechaza con su mensaje y no se crea ninguna cuenta; el servidor valida aunque se salte la pantalla | Los 6 mensajes fueron los esperados. `curl` devolvió `400` con "Las contraseñas no coinciden". La base conservó solo `usuario1`, `usuario2` y `alumna4` | Aprobada | [P02a](evidencias/P02a-usuario-corto.png), [P02b](evidencias/P02b-password-sin-numeros.png), [P02c](evidencias/P02c-usuario-repetido.png), [P02d](evidencias/P02d-rechazo-por-curl-y-base.png) |
| 3 | Login correcto | Iniciar sesión con usuario y contraseña correctos | Sesión `PENDIENTE_2FA`; no llega al panel; cookie `HttpOnly` y `SameSite=Lax`; nada en el almacenamiento local | Terminó en `/vincular`. Cookie `sid` con `HttpOnly` y `SameSite: Lax`; almacenamiento local vacío. En la base, `"estado":"PENDIENTE_2FA"` | Aprobada | [P03a](evidencias/P03a-login-correcto-pendiente.png), [P03b](evidencias/P03b-cookie-httponly.png), [P03c](evidencias/P03c-sesion-pendiente-en-base.png) |
| 4 | Login con contraseña incorrecta | Dos intentos con contraseña errónea y uno con un usuario inexistente | Mismo mensaje genérico en ambos casos; el intento fallido se cuenta | "Usuario o contraseña incorrectos" en ambos casos. En la base: `intentos_fallidos` 2 y sin bloqueo | Aprobada | [P04a](evidencias/P04a-password-incorrecta.png), [P04b](evidencias/P04b-intentos-fallidos-en-base.png) |
| 5 | Código TOTP correcto | Vincular la app con el QR y confirmar el primer código; cerrar sesión; volver a entrar con un código nuevo | El 2FA se activa solo con un primer código válido; el segundo inicio de sesión pide el código sin QR y abre el panel; el secreto se guarda cifrado | Llegó a `/panel` con estado `AUTENTICADA`. El segundo inicio pidió el código sin QR y también entró. En la base: `totp_activo` 1, secreto con prefijo `v1:` (cifrado), último intervalo guardado, `intentos_fallidos` 0 | Aprobada | [P05a](evidencias/P05a-panel-tras-vincular.png), [P05b](evidencias/P05b-panel-tras-verificar.png), [P05c](evidencias/P05c-totp-activo-y-cifrado.png) |
| 6 | Código TOTP incorrecto | Escribir `000000` en `/verificar`, y después `/panel` a mano | Mensaje con intentos restantes; el intento se cuenta; el panel sigue cerrado; un código bueno reinicia el contador | "Código incorrecto o expirado. Te quedan 4 intentos". `/panel` devolvió a `/verificar`. `intentos_codigo` pasó de 1 a 0 al entrar con el código correcto | Aprobada | [P06a](evidencias/P06a-codigo-incorrecto.png), [P06b](evidencias/P06b-intento-contado-en-base.png) |
| 7 | Código TOTP expirado | Anotar el código de la app, esperar 90 s (3 cambios) y enviarlo | Se rechaza (solo se aceptan el intervalo anterior, el actual y el siguiente) | Rechazado con "Código incorrecto o expirado. Te quedan 4 intentos" tras ver cambiar el código 3 veces | Aprobada | [P07a](evidencias/P07a-codigo-expirado.png) |
| 8 | Reutilización de un código aceptado | Entrar con un código, cerrar sesión, volver a entrar y enviar **el mismo** código dentro de sus 30 s | La segunda vez se rechaza aunque el código siga vigente | La primera vez entró; la segunda vez se rechazó con el mismo mensaje de error | Aprobada | [P08a](evidencias/P08a-codigo-reutilizado.png) |
| 9 | Múltiples intentos incorrectos | Con `alumna6`, enviar 5 códigos erróneos y luego intentar entrar con la contraseña correcta | El 5.º intento bloquea la cuenta 15 minutos; el bloqueo vale aunque la contraseña sea correcta | Los mensajes bajaron de 4 a 1 intentos; al 5.º, "Demasiados intentos. Tu cuenta quedó bloqueada 15 minutos" y regreso a `/login`. Con la contraseña correcta: "Cuenta bloqueada temporalmente". En la base: `intentos_codigo` 5 y bloqueo de unos 15 minutos | Aprobada | [P09a](evidencias/P09a-cuatro-intentos-fallidos.png), [P09b](evidencias/P09b-cuenta-bloqueada.png), [P09c](evidencias/P09c-bloqueo-en-base.png) |
| 10 | Acceso a `/panel` sin sesión | En ventana de incógnito y con `curl`, abrir `/panel`, `/api/panel/datos` y `/panel.html` | `/panel` redirige a `/login`; la API responde 401; el archivo HTML no se sirve directo | `/panel` redirigió a `/login`; la API devolvió `401` con `{"error":"Debes iniciar sesion"}`; `/panel.html` devolvió `404` | Aprobada | [P10a](evidencias/P10a-panel-sin-sesion.png), [P10b](evidencias/P10b-panel-sin-sesion-curl.png) |
| 11 | Acceso al panel con solo la contraseña | Iniciar sesión sin enviar el código y abrir `/panel` y `/api/panel/datos` (navegador y `curl`) | `/panel` redirige a `/verificar`; la API responde 403 sin datos del usuario | `/panel` devolvió a `/verificar`; la API devolvió un error sin usuario ni estado. Con `curl`: login `200`, API `403`, `/panel` `302` hacia `/verificar` | Aprobada | [P11a](evidencias/P11a-panel-con-solo-contrasena.png), [P11b](evidencias/P11b-api-con-solo-contrasena.png), [P11c](evidencias/P11c-solo-contrasena-curl.png) |
| 12 | Acceso después de cerrar sesión | Cerrar sesión, pulsar "Atrás" y abrir `/panel` a mano; contar sesiones autenticadas en la base | La sesión se destruye en el servidor y el panel no vuelve a mostrarse | Sesiones autenticadas de la cuenta: 1 antes y 0 después. "Atrás" y `/panel` terminaron en `/login` | Aprobada | [P12a](evidencias/P12a-atras-tras-cerrar-sesion.png), [P12b](evidencias/P12b-sesion-borrada-en-base.png) |
| 13 | Expiración de la sesión | Iniciar sesión, consultar el vencimiento, adelantarlo en la base y recargar el panel (**simulado**) | La sesión dura 30 min de inactividad; vencida, el panel deja de abrirse | El vencimiento mostrado fue 21:22:34 con hora actual de unos 20:52 (30 min). Tras adelantarlo (`changes` 1), `F5` y `/panel` a mano llevaron a `/login`. No se hizo la espera real de 31 min | Aprobada | [P13a](evidencias/P13a-vencimiento-30-min.png), [P13b](evidencias/P13b-sesion-expirada.png) |
| 14 | No se exponen contraseñas ni secretos | Revisar las respuestas del servidor, la base, el repositorio y la terminal del servidor | Ninguna respuesta con hash, contraseña ni secreto; hash bcrypt y secreto cifrado en la base; nada sensible en Git | Respuestas `estado`, `verificar` y `datos` con solo los campos esperados. Todos los hashes `$2b$`, secretos `v1:` o vacíos, contraseña en claro: 0. `git ls-files` y `git grep` sin resultados. La terminal del servidor mostró solo el arranque | Aprobada | [P14a](evidencias/P14a-respuesta-estado.png), [P14b](evidencias/P14b-respuesta-datos.png), [P14c](evidencias/P14c-base-y-repositorio.png) |
| 15 | Rutas privadas protegidas por el servidor | Con `curl`, llamar 8 rutas sin sesión y 5 con sesión pendiente | Páginas privadas redirigen; APIs responden 401 o 403; `configurar` responde 409 si el 2FA ya está activo | Las 13 respuestas coincidieron: sin sesión, `302` a `/login` (3 páginas), `401` (4 APIs) y `404` (`/panel.html`); con sesión pendiente, `/panel` `302` a `/verificar`, API `403`, `/verificar` `200`, `/vincular` `302` a `/verificar`, `configurar` `409` | Aprobada | [P15a](evidencias/P15a-rutas-sin-sesion.png), [P15b](evidencias/P15b-rutas-con-sesion-pendiente.png) |

## 4. Cómo se cubren los casos que pidió el profesor

| Intento de evasión | Pruebas | Control que lo detiene |
|---|---|---|
| Código incorrecto | 6 | El servidor valida el código con TOTP y cuenta el intento |
| Código expirado | 7 | Solo se acepta el intervalo anterior, el actual y el siguiente (±30 s) |
| Reutilización de un código | 8 | Se guarda el último intervalo aceptado y no se acepta uno igual o anterior |
| Intentos excesivos | 9 | 5 fallos bloquean la cuenta 15 minutos |
| Saltarse el paso 2 por la URL | 10, 11, 15 | El servidor revisa el estado de la sesión en cada ruta privada |

## 5. Pruebas automáticas

Además de las pruebas manuales, el proyecto trae 10 archivos de pruebas automáticas (`npm test`), que cubren la base de datos, el almacén de sesiones, los guardias de ruta, los usuarios, las rutas web, las pantallas, el servicio TOTP, el 2FA por usuario, la API del 2FA y el recorrido completo. El informe de la última ejecución está en [resultado-pruebas.txt](resultado-pruebas.txt).

## 6. Hallazgos y correcciones durante el proyecto

| Hallazgo | Cómo se encontró | Corrección |
|---|---|---|
| `npm install` fallaba en un equipo limpio (intentaba compilar una librería con node-gyp y pedía Visual Studio) | Prueba de clonado desde GitHub en la Etapa 2 | Se agregó `.npmrc` con `ignore-scripts=true`, porque las librerías nativas ya traen su binario. Quedó en el commit `19b685a` y en la etiqueta `etapa-2-corregida`; se repitió el clonado con éxito |

En las 15 pruebas manuales de esta etapa **no se detectaron fallos**, por lo que no fue necesario modificar el código.

## 7. Limitaciones del alcance

- **La prueba 13 fue simulada**: se adelantó el vencimiento en la base de datos en lugar de esperar 30 minutos reales.
- No se probaron manualmente los límites de peticiones por IP ni la carga del servidor.
- El prototipo corre en `localhost` **sin HTTPS**; en producción la cookie debe marcarse como `secure` y el servidor debe ir detrás de HTTPS.
- Limitaciones de diseño ya documentadas (ver README): sin códigos de recuperación, primer vínculo por confianza en el primer uso y bloqueo que puede aprovecharse para molestar a un usuario.
- Son pruebas académicas de seguridad básica, no una auditoría profesional.

## 8. Conclusión

El sistema exige **dos filtros** para abrir el panel: la contraseña y un código TOTP vigente y no usado. Ninguna de las vías de evasión probadas (código incorrecto, expirado, reutilizado, intentos excesivos y acceso directo por URL) permitió llegar al panel, y ni la base de datos ni las respuestas del servidor exponen contraseñas o secretos TOTP legibles.
