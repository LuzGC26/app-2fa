// src/services/dosfactores.service.js
// Logica del segundo factor por usuario (Etapa 3, paso 3.3):
//   - empezar la configuracion (crear y guardar el secreto, cifrado),
//   - confirmar el primer codigo (esto es lo que ACTIVA el 2FA),
//   - verificar el codigo en cada inicio de sesion,
//   - limitar intentos y bloquear la cuenta, e impedir reutilizar un codigo.
// Igual que usuarios.service.js: no sabe nada de peticiones web ni de sesiones,
// solo habla con la base de datos y con totp.service.js.

const db = require('../db/database');
const totp = require('./totp.service');
const { MAX_INTENTOS, BLOQUEO_MS } = require('./usuarios.service');

const RESULTADOS_2FA = Object.freeze({
  OK: 'OK',
  INCORRECTO: 'INCORRECTO', // codigo incorrecto, expirado o ya usado
  BLOQUEADA: 'BLOQUEADA', // la cuenta ya estaba bloqueada
  DEMASIADOS_INTENTOS: 'DEMASIADOS_INTENTOS', // este fallo acaba de bloquear la cuenta
  NO_CONFIGURADO: 'NO_CONFIGURADO', // usuario inexistente o sin secreto TOTP
  YA_ACTIVO: 'YA_ACTIVO', // el 2FA ya estaba activado
});

const sentencias = {
  porId: db.prepare(
    `SELECT id, usuario, bloqueado_hasta, intentos_codigo,
            totp_secret, totp_activo, totp_ultimo_paso
       FROM usuarios WHERE id = ?`,
  ),
  // "AND totp_activo = 0": jamas se puede reemplazar el secreto de un 2FA ya activo.
  guardarSecreto: db.prepare('UPDATE usuarios SET totp_secret = ?, totp_ultimo_paso = 0 WHERE id = ? AND totp_activo = 0'),
  sumarIntento: db.prepare('UPDATE usuarios SET intentos_codigo = intentos_codigo + 1 WHERE id = ?'),
  leerIntentos: db.prepare('SELECT intentos_codigo FROM usuarios WHERE id = ?'),
  bloquear: db.prepare('UPDATE usuarios SET intentos_codigo = 0, bloqueado_hasta = ? WHERE id = ?'),
  limpiarBloqueo: db.prepare(
    'UPDATE usuarios SET intentos_fallidos = 0, intentos_codigo = 0, bloqueado_hasta = NULL WHERE id = ?',
  ),
  // "AND totp_ultimo_paso < ?": segunda barrera contra reutilizar un codigo.
  aceptar: db.prepare(
    'UPDATE usuarios SET totp_activo = 1, totp_ultimo_paso = ?, intentos_codigo = 0 WHERE id = ? AND totp_ultimo_paso < ?',
  ),
};

function contextoDe(usuarioId) {
  return `usuario:${usuarioId}`;
}

// Estado del 2FA de un usuario (sin revelar nunca el secreto).
function leerEstado(usuarioId) {
  const u = sentencias.porId.get(usuarioId);
  if (!u) {
    return { existe: false, configurado: false, activo: false };
  }
  return { existe: true, configurado: Boolean(u.totp_secret), activo: u.totp_activo === 1 };
}

// Empieza (o reinicia) la configuracion: crea un secreto nuevo, lo guarda CIFRADO y
// devuelve el QR y la clave manual. Es la UNICA vez que el secreto sale del servidor.
// Si el usuario recarga la pagina antes de confirmar, se crea otro secreto y el
// anterior deja de servir (todavia no estaba activo).
async function iniciarConfiguracion(usuarioId, ahora = Date.now()) {
  const u = sentencias.porId.get(usuarioId);
  if (!u) {
    return { resultado: RESULTADOS_2FA.NO_CONFIGURADO };
  }
  if (u.bloqueado_hasta && u.bloqueado_hasta > ahora) {
    return { resultado: RESULTADOS_2FA.BLOQUEADA };
  }
  if (u.totp_activo === 1) {
    return { resultado: RESULTADOS_2FA.YA_ACTIVO };
  }

  const secreto = totp.generarSecreto();
  const info = sentencias.guardarSecreto.run(totp.cifrarSecreto(secreto, contextoDe(u.id)), u.id);
  if (info.changes !== 1) {
    return { resultado: RESULTADOS_2FA.YA_ACTIVO };
  }

  const uri = totp.construirUri(u.usuario, secreto);
  return {
    resultado: RESULTADOS_2FA.OK,
    qr: await totp.generarQr(uri),
    claveManual: totp.formatearClaveManual(secreto),
  };
}

// Nucleo comun. "activar" = true: confirma el primer codigo y activa el 2FA.
// "activar" = false: verifica el codigo de un inicio de sesion normal.
// Todo es sincrono (sin "await"), asi que dos peticiones simultaneas nunca se mezclan.
function comprobarCodigo(usuarioId, codigo, ahora, activar) {
  const u = sentencias.porId.get(usuarioId);
  if (!u || !u.totp_secret) {
    return { resultado: RESULTADOS_2FA.NO_CONFIGURADO };
  }

  // Cuenta bloqueada: ni siquiera se mira el codigo.
  if (u.bloqueado_hasta && u.bloqueado_hasta > ahora) {
    return { resultado: RESULTADOS_2FA.BLOQUEADA };
  }
  // El bloqueo ya vencio: se limpia y se empieza de cero.
  if (u.bloqueado_hasta) {
    sentencias.limpiarBloqueo.run(u.id);
  }

  // Cada modo solo funciona en su estado: confirmar exige 2FA sin activar; verificar, activo.
  if (activar && u.totp_activo === 1) {
    return { resultado: RESULTADOS_2FA.YA_ACTIVO };
  }
  if (!activar && u.totp_activo !== 1) {
    return { resultado: RESULTADOS_2FA.NO_CONFIGURADO };
  }

  // Se cuenta el intento ANTES de verificar, igual que con la contrasena.
  sentencias.sumarIntento.run(u.id);
  const intentos = sentencias.leerIntentos.get(u.id).intentos_codigo;

  const verificacion = totp.verificarCodigo({
    secretoCifrado: u.totp_secret,
    contexto: contextoDe(u.id),
    codigo,
    ultimoPaso: u.totp_ultimo_paso,
    ahora: Math.floor(ahora / 1000),
  });

  if (verificacion.valido) {
    const info = sentencias.aceptar.run(verificacion.paso, u.id, verificacion.paso);
    if (info.changes === 1) {
      return { resultado: RESULTADOS_2FA.OK };
    }
  }

  if (intentos >= MAX_INTENTOS) {
    sentencias.bloquear.run(ahora + BLOQUEO_MS, u.id);
    return { resultado: RESULTADOS_2FA.DEMASIADOS_INTENTOS };
  }
  return { resultado: RESULTADOS_2FA.INCORRECTO, intentosRestantes: MAX_INTENTOS - intentos };
}

// Primer codigo despues de escanear el QR: si es correcto, el 2FA queda ACTIVADO.
function confirmarConfiguracion(usuarioId, codigo, ahora = Date.now()) {
  return comprobarCodigo(usuarioId, codigo, ahora, true);
}

// Codigo de cada inicio de sesion (el usuario ya tiene el 2FA activo).
function verificarLogin(usuarioId, codigo, ahora = Date.now()) {
  return comprobarCodigo(usuarioId, codigo, ahora, false);
}

module.exports = {
  RESULTADOS_2FA,
  leerEstado,
  iniciarConfiguracion,
  confirmarConfiguracion,
  verificarLogin,
};