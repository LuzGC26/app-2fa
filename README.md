# Acceso Seguro 2FA

Aplicación web con **autenticación de dos factores (2FA)** mediante código TOTP de 6 dígitos (compatible con Google Authenticator). Proyecto escolar de Ingeniería de Software.

**Tecnología:** HTML, CSS, JavaScript, Node.js, Express y SQLite.

## Estado del proyecto

| Etapa | Descripción | Estado |
|---|---|---|
| 1 | Análisis y Diseño | Entregada |
| 2 | Primer factor (usuario y contraseña, sesión pendiente) | Pendiente |
| 3 | Segundo factor (código TOTP) | Pendiente |
| 4 | Pruebas de seguridad y documentación | Pendiente |

## Etapa 1: análisis y diseño

| Entregable | Archivos |
|---|---|
| Diagrama de flujo del inicio de sesión en dos pasos | [PDF](docs/etapa-1/01-diagrama/diagrama-flujo-2fa.pdf) · [PNG](docs/etapa-1/01-diagrama/diagrama-flujo-2fa.png) · [editable (.drawio)](docs/etapa-1/01-diagrama/diagrama-flujo-2fa.drawio) |
| Wireframes de 5 pantallas (Login, Registro, Vincular QR, Verificación 2FA y Panel Principal) | [PDF](docs/etapa-1/02-wireframes/wireframes-2fa.pdf) · [editable (.drawio)](docs/etapa-1/02-wireframes/wireframes-2fa.drawio) |
| Documentación del sistema 2FA, las sesiones y los controles de seguridad | [PDF](docs/etapa-1/03-documentacion/documentacion-etapa-1.pdf) |

## Estados de sesión

- **Sin sesión:** solo puede abrir Login y Registro.
- **PENDIENTE_2FA:** contraseña correcta, falta el código; solo puede abrir Verificación.
- **AUTENTICADA:** pasó ambos factores; puede abrir el Panel Principal.