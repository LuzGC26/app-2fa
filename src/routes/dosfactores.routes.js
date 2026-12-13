// src/routes/dosfactores.routes.js
// API del segundo factor (TOTP). Se monta en app.js bajo /api/2fa, asi que las rutas son:
//   GET  /api/2fa/estado      -> ¿ya tengo el 2FA activado?
//   POST /api/2fa/configurar  -> crea el secreto y devuelve el QR (solo si aun no esta activo)
//   POST /api/2fa/confirmar   -> primer codigo: activa el 2FA y abre la sesion
//   POST /api/2fa/verificar   -> codigo de cada inicio de sesion
// Todas exigen una sesion PENDIENTE_2FA. Solo "confirmar" y "verificar" pueden convertirla
// en AUTENTICADA, y solo despues de que el servidor valide el codigo.

const express = require('express');
const { rateLimit } = require('express-rate-limit');

const { requerirPendiente } = require('../middleware/auth');
const { requerirSinActivar, requerirActivado } = require('../middleware/dosfactores');
const dos = require('../services/dosfactores.service');
const sesion = require('../services/sesion.service');

const { RESULTADOS_2FA: R } = dos;
const router = express.Router();

// Los limites por IP se desactivan SOLO al correr las pruebas automaticas.
const enPruebas = process.env.NODE_ENV === 'test';

// Complementa el limite por cuenta (5 intentos): este frena a quien prueba desde una sola IP.
const limitarCodigo = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 60,
  standardHeaders: true,
  legacyHeaders: false,
  skip: () => enPruebas,
  message: { error: 'Demasiados intentos desde esta conexión. Intenta más tarde.' },
});

// Devuelve el codigo escrito por el usuario, o null si no es un texto razonable.
function leerCodigo(req) {
  const { codigo } = req.body || {};
  return typeof codigo === 'string' && codigo.length <= 32 ? codigo : null;
}

// Respuesta para todo resultado que NO sea OK.
async function responderFallo(req, res, resultado) {
  switch (resultado.resultado) {
    case R.INCORRECTO:
      return res.status(401).json({
        error: 'Código incorrecto o expirado',
        intentosRestantes: resultado.intentosRestantes,
      });

    case R.DEMASIADOS_INTENTOS:
      // Se cierra la sesion pendiente: hay que volver a empezar cuando termine el bloqueo.
      await sesion.cerrarSesion(req, res);
      return res.status(429).json({
        error: 'Demasiados intentos. Tu cuenta quedó bloqueada 15 minutos',
        siguiente: '/login',
      });

    case R.BLOQUEADA:
      await sesion.cerrarSesion(req, res);
      return res.status(429).json({
        error: 'Cuenta bloqueada temporalmente. Intenta más tarde',
        siguiente: '/login',
      });

    case R.YA_ACTIVO:
      return res.status(409).json({
        error: 'La verificación en dos pasos ya está activada',
        siguiente: '/verificar',
      });

    case R.NO_CONFIGURADO:
      return res.status(409).json({
        error: 'Primero debes vincular tu aplicación autenticadora',
        siguiente: '/vincular',
      });

    default:
      return res.status(500).json({ error: 'Error interno del servidor' });
  }
}

// GET /api/2fa/estado
router.get('/estado', requerirPendiente, (req, res) => {
  const estado = dos.leerEstado(req.session.usuarioId);
  res.json({ activo: estado.activo, usuario: req.session.usuario });
});

// POST /api/2fa/configurar
// Es la UNICA ruta que entrega el secreto (dentro del QR y como clave manual). Si el 2FA ya
// esta activo, el guardia la rechaza y el secreto no vuelve a salir del servidor.
router.post('/configurar', limitarCodigo, requerirPendiente, requerirSinActivar, async (req, res, next) => {
  try {
    const resultado = await dos.iniciarConfiguracion(req.session.usuarioId);
    if (resultado.resultado !== R.OK) {
      return await responderFallo(req, res, resultado);
    }
    return res.json({ ok: true, qr: resultado.qr, claveManual: resultado.claveManual });
  } catch (error) {
    return next(error);
  }
});

// POST /api/2fa/confirmar   cuerpo: { codigo }
// Primer codigo despues de escanear el QR. Si es correcto: se activa el 2FA y la sesion pasa
// de PENDIENTE_2FA a AUTENTICADA (con identificador nuevo).
router.post('/confirmar', limitarCodigo, requerirPendiente, requerirSinActivar, async (req, res, next) => {
  try {
    const codigo = leerCodigo(req);
    if (codigo === null) {
      return res.status(400).json({ error: 'Escribe el código de 6 dígitos' });
    }
    const resultado = dos.confirmarConfiguracion(req.session.usuarioId, codigo);
    if (resultado.resultado !== R.OK) {
      return await responderFallo(req, res, resultado);
    }
    await sesion.autenticarSesion(req);
    return res.json({ ok: true, siguiente: '/panel' });
  } catch (error) {
    return next(error);
  }
});

// POST /api/2fa/verificar   cuerpo: { codigo }
// Segundo paso de cada inicio de sesion.
router.post('/verificar', limitarCodigo, requerirPendiente, requerirActivado, async (req, res, next) => {
  try {
    const codigo = leerCodigo(req);
    if (codigo === null) {
      return res.status(400).json({ error: 'Escribe el código de 6 dígitos' });
    }
    const resultado = dos.verificarLogin(req.session.usuarioId, codigo);
    if (resultado.resultado !== R.OK) {
      return await responderFallo(req, res, resultado);
    }
    await sesion.autenticarSesion(req);
    return res.json({ ok: true, siguiente: '/panel' });
  } catch (error) {
    return next(error);
  }
});

module.exports = router;