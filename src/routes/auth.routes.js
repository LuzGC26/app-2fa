// src/routes/auth.routes.js
// API de autenticacion (primer factor): registro, inicio de sesion y cierre de sesion.
// Se monta en app.js bajo el prefijo /api, asi que las rutas finales son
// /api/registro, /api/login y /api/logout.

const express = require('express');
const { rateLimit } = require('express-rate-limit');

const { requerirInvitado } = require('../middleware/auth');
const { validarUsuario, validarPassword } = require('../services/validacion');
const usuarios = require('../services/usuarios.service');
const sesion = require('../services/sesion.service');

const { RESULTADOS } = usuarios;
const router = express.Router();

// Los limites por IP se desactivan SOLO al correr las pruebas automaticas.
const enPruebas = process.env.NODE_ENV === 'test';

// Complementan el bloqueo por cuenta: este frena a quien prueba MUCHAS cuentas desde una IP.
const limitarLogin = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: true,
  legacyHeaders: false,
  skip: () => enPruebas,
  message: { error: 'Demasiados intentos desde esta conexión. Intenta más tarde.' },
});

const limitarRegistro = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false,
  skip: () => enPruebas,
  message: { error: 'Demasiados registros desde esta conexión. Intenta más tarde.' },
});

// POST /api/registro   cuerpo: { usuario, password, confirmar }
router.post('/registro', limitarRegistro, requerirInvitado, async (req, res, next) => {
  try {
    const { usuario, password, confirmar } = req.body || {};

    const errorUsuario = validarUsuario(usuario);
    if (errorUsuario) {
      return res.status(400).json({ error: errorUsuario });
    }

    const errorPassword = validarPassword(password, usuario);
    if (errorPassword) {
      return res.status(400).json({ error: errorPassword });
    }

    // La confirmacion tambien se revisa en el servidor (no basta con revisarla en la pantalla).
    if (confirmar !== password) {
      return res.status(400).json({ error: 'Las contraseñas no coinciden' });
    }

    const resultado = await usuarios.crearUsuario(usuario, password);
    if (!resultado.creado) {
      return res.status(409).json({ error: 'Ese nombre de usuario ya está en uso' });
    }

    // Registrarse NO abre sesion. En la Etapa 3 el registro llevara a la pantalla del QR.
    return res.status(201).json({ ok: true, siguiente: '/login' });
  } catch (error) {
    return next(error);
  }
});

// POST /api/login   cuerpo: { usuario, password }
router.post('/login', limitarLogin, requerirInvitado, async (req, res, next) => {
  try {
    const { usuario, password } = req.body || {};

    if (typeof usuario !== 'string' || typeof password !== 'string' || !usuario || !password) {
      return res.status(400).json({ error: 'Escribe tu usuario y contraseña' });
    }

    // Ningun usuario real tiene datos tan largos: respuesta generica sin tocar la base.
    if (usuario.length > 64 || password.length > 128) {
      return res.status(401).json({ error: 'Usuario o contraseña incorrectos' });
    }

    const { resultado, usuario: cuenta } = await usuarios.verificarCredenciales(usuario, password);

    switch (resultado) {
      case RESULTADOS.OK:
        // Contrasena correcta: sesion PENDIENTE_2FA (todavia SIN acceso al panel).
        await sesion.iniciarSesionPendiente(req, cuenta);
        return res.json({ ok: true, siguiente: '/verificar' });

      case RESULTADOS.INCORRECTAS:
        return res.status(401).json({ error: 'Usuario o contraseña incorrectos' });

      case RESULTADOS.DEMASIADOS_INTENTOS:
        return res.status(429).json({ error: 'Demasiados intentos. Intenta más tarde' });

      case RESULTADOS.BLOQUEADA:
        return res.status(429).json({ error: 'Cuenta bloqueada temporalmente. Intenta más tarde' });

      default:
        return res.status(500).json({ error: 'Error interno del servidor' });
    }
  } catch (error) {
    return next(error);
  }
});

// POST /api/logout   (se puede usar con cualquier estado de sesion, incluso sin sesion)
router.post('/logout', async (req, res, next) => {
  try {
    await sesion.cerrarSesion(req, res);
    return res.json({ ok: true, siguiente: '/login' });
  } catch (error) {
    return next(error);
  }
});

module.exports = router;