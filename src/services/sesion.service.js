// src/services/sesion.service.js
// Estados de sesion y operaciones que los cambian.
// Todo el estado vive en la sesion DEL SERVIDOR (tabla "sesiones"); el navegador
// solo guarda la cookie con el identificador.

const ESTADOS = Object.freeze({
  PENDIENTE_2FA: 'PENDIENTE_2FA', // paso la contrasena, falta el codigo
  AUTENTICADA: 'AUTENTICADA', // paso ambos factores
});

// Convierte las funciones con "callback" de express-session en promesas (para usar await).
function regenerar(req) {
  return new Promise((resolve, reject) => {
    req.session.regenerate((error) => (error ? reject(error) : resolve()));
  });
}

function guardar(req) {
  return new Promise((resolve, reject) => {
    req.session.save((error) => (error ? reject(error) : resolve()));
  });
}

function destruir(req) {
  return new Promise((resolve, reject) => {
    req.session.destroy((error) => (error ? reject(error) : resolve()));
  });
}

// Se llama cuando usuario y contrasena son correctos.
// Crea una sesion NUEVA (identificador nuevo) en estado PENDIENTE_2FA.
async function iniciarSesionPendiente(req, usuario) {
  await regenerar(req);
  req.session.estado = ESTADOS.PENDIENTE_2FA;
  req.session.usuarioId = usuario.id;
  req.session.usuario = usuario.usuario;
  await guardar(req);
}

// La usara la Etapa 3, cuando el codigo de 6 digitos sea correcto.
// Solo se puede llegar a AUTENTICADA viniendo de PENDIENTE_2FA.
async function autenticarSesion(req) {
  if (!req.session || req.session.estado !== ESTADOS.PENDIENTE_2FA) {
    throw new Error('Solo una sesion PENDIENTE_2FA puede pasar a AUTENTICADA');
  }
  const { usuarioId, usuario } = req.session;
  await regenerar(req);
  req.session.estado = ESTADOS.AUTENTICADA;
  req.session.usuarioId = usuarioId;
  req.session.usuario = usuario;
  await guardar(req);
}

// Cierra la sesion: la borra en el servidor y le pide al navegador que borre la cookie.
async function cerrarSesion(req, res) {
  if (req.session) {
    await destruir(req);
  }
  res.clearCookie('sid', {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
  });
}

module.exports = { ESTADOS, iniciarSesionPendiente, autenticarSesion, cerrarSesion };