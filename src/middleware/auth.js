// src/middleware/auth.js
// Guardias de ruta: deciden quien puede entrar a cada pagina segun el estado de su sesion.
// El estado se lee SIEMPRE de la sesion del servidor, nunca de algo que mande el navegador.

const { ESTADOS } = require('../services/sesion.service');

// Devuelve el estado de la sesion, o null si no hay sesion o el estado no se reconoce.
function estadoDe(req) {
  const estado = req.session && req.session.estado;
  return Object.values(ESTADOS).includes(estado) ? estado : null;
}

function esPeticionApi(req) {
  return req.originalUrl.startsWith('/api');
}

// Si es una llamada a la API responde con JSON; si es una pagina, redirige.
function denegar(req, res, { codigo, mensaje, destino }) {
  if (esPeticionApi(req)) {
    return res.status(codigo).json({ error: mensaje });
  }
  return res.redirect(destino);
}

// Evita que el navegador guarde copias de las paginas protegidas
// (asi el boton "Atras" no muestra el panel despues de cerrar sesion).
function sinCache(res) {
  res.set('Cache-Control', 'no-store');
}

// Solo pasa quien completo AMBOS factores. Se usa en /panel.
function requerirAutenticada(req, res, next) {
  sinCache(res);
  const estado = estadoDe(req);

  if (estado === ESTADOS.AUTENTICADA) {
    return next();
  }
  if (estado === ESTADOS.PENDIENTE_2FA) {
    return denegar(req, res, {
      codigo: 403,
      mensaje: 'Falta completar la verificacion en dos pasos',
      destino: '/verificar',
    });
  }
  return denegar(req, res, { codigo: 401, mensaje: 'Debes iniciar sesion', destino: '/login' });
}

// Solo pasa quien esta esperando el segundo factor. Se usa en /verificar.
function requerirPendiente(req, res, next) {
  sinCache(res);
  const estado = estadoDe(req);

  if (estado === ESTADOS.PENDIENTE_2FA) {
    return next();
  }
  if (estado === ESTADOS.AUTENTICADA) {
    return denegar(req, res, {
      codigo: 403,
      mensaje: 'Ya completaste la verificacion',
      destino: '/panel',
    });
  }
  return denegar(req, res, { codigo: 401, mensaje: 'Debes iniciar sesion', destino: '/login' });
}

// Solo pasa quien NO tiene sesion. Se usa en /login y /registro.
function requerirInvitado(req, res, next) {
  sinCache(res);
  const estado = estadoDe(req);

  if (estado === null) {
    return next();
  }
  if (estado === ESTADOS.AUTENTICADA) {
    return denegar(req, res, { codigo: 403, mensaje: 'Ya iniciaste sesion', destino: '/panel' });
  }
  return denegar(req, res, {
    codigo: 403,
    mensaje: 'Falta completar la verificacion en dos pasos',
    destino: '/verificar',
  });
}

module.exports = { requerirAutenticada, requerirPendiente, requerirInvitado };