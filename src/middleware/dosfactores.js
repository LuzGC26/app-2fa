// src/middleware/dosfactores.js
// Guardias del segundo factor. Se usan DESPUES de requerirPendiente (que ya comprobo que la
// sesion esta en estado PENDIENTE_2FA) y consultan en la base de datos si el usuario de esa
// sesion ya tiene el 2FA activado. El navegador nunca decide esto.

const dos = require('../services/dosfactores.service');
const sesion = require('../services/sesion.service');

function esPeticionApi(req) {
  return req.originalUrl.startsWith('/api');
}

// Si es una llamada a la API responde con JSON; si es una pagina, redirige.
function denegar(req, res, { codigo, mensaje, destino }) {
  if (esPeticionApi(req)) {
    return res.status(codigo).json({ error: mensaje, siguiente: destino });
  }
  return res.redirect(destino);
}

// La sesion apunta a un usuario que ya no existe: se cierra y se manda al login.
async function sesionInvalida(req, res) {
  await sesion.cerrarSesion(req, res);
  return denegar(req, res, { codigo: 401, mensaje: 'Debes iniciar sesion', destino: '/login' });
}

// Solo pasa quien TODAVIA no activo su 2FA (pantalla y rutas para vincular la app).
async function requerirSinActivar(req, res, next) {
  try {
    const estado = dos.leerEstado(req.session.usuarioId);
    if (!estado.existe) {
      return await sesionInvalida(req, res);
    }
    if (estado.activo) {
      return denegar(req, res, {
        codigo: 409,
        mensaje: 'La verificación en dos pasos ya está activada',
        destino: '/verificar',
      });
    }
    return next();
  } catch (error) {
    return next(error);
  }
}

// Solo pasa quien YA activo su 2FA (verificacion del codigo en cada inicio de sesion).
async function requerirActivado(req, res, next) {
  try {
    const estado = dos.leerEstado(req.session.usuarioId);
    if (!estado.existe) {
      return await sesionInvalida(req, res);
    }
    if (!estado.activo) {
      return denegar(req, res, {
        codigo: 409,
        mensaje: 'Primero debes vincular tu aplicación autenticadora',
        destino: '/vincular',
      });
    }
    return next();
  } catch (error) {
    return next(error);
  }
}

module.exports = { requerirSinActivar, requerirActivado };