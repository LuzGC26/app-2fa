// src/app.js
// Configura la aplicacion Express: seguridad, sesiones, limites, rutas y manejo de errores.
// Este archivo NO arranca el servidor (eso lo hace server.js).

const path = require('node:path');
const express = require('express');
const helmet = require('helmet');
const session = require('express-session');
const { rateLimit } = require('express-rate-limit');

const db = require('./db/database');
const AlmacenSesiones = require('./db/almacen-sesiones');
const authRoutes = require('./routes/auth.routes');
const paginasRoutes = require('./routes/paginas.routes');
const dosFactoresRoutes = require('./routes/dosfactores.routes');

const esProduccion = process.env.NODE_ENV === 'production';

// Sin un secreto largo las cookies de sesion no estarian bien protegidas: no arrancamos.
if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  throw new Error('Falta SESSION_SECRET en el archivo .env o es demasiado corto (minimo 32 caracteres).');
}

const app = express();

// No avisar al exterior que usamos Express.
app.disable('x-powered-by');

// 1. Cabeceras de seguridad HTTP (Helmet).
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        // En desarrollo (http://localhost) esta directiva puede romper la pagina en algunos navegadores.
        'upgrade-insecure-requests': esProduccion ? [] : null,
      },
    },
  })
);

// 2. Las peticiones que cambian datos deben ser JSON (defensa basica contra CSRF).
app.use((req, res, next) => {
  const metodosQueCambian = ['POST', 'PUT', 'PATCH', 'DELETE'];
  if (metodosQueCambian.includes(req.method) && !req.is('application/json')) {
    return res.status(415).json({ error: 'Se requiere Content-Type: application/json' });
  }
  next();
});

// 3. Lee el cuerpo JSON de las peticiones (maximo 10 KB).
app.use(express.json({ limit: '10kb' }));

// 4. Sesiones del lado del servidor, guardadas en SQLite.
app.use(
  session({
    name: 'sid',
    secret: process.env.SESSION_SECRET,
    store: new AlmacenSesiones(db),
    resave: false,
    saveUninitialized: false,
    rolling: true,
    cookie: {
      httpOnly: true, // los scripts de la pagina no pueden leer la cookie
      sameSite: 'lax', // la cookie no viaja en peticiones iniciadas desde otros sitios
      secure: esProduccion, // en produccion, solo por HTTPS
      maxAge: 30 * 60 * 1000, // 30 minutos de inactividad
    },
  })
);

// 5. Ninguna respuesta de la API se guarda en el navegador.
app.use('/api', (req, res, next) => {
  res.set('Cache-Control', 'no-store');
  next();
});

// 6. Limite general de peticiones a la API: 300 cada 15 minutos por direccion IP.
app.use(
  '/api',
  rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 300,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Demasiadas peticiones. Intenta mas tarde.' },
  })
);

// 7. Archivos estaticos: SOLO css y js. Las paginas HTML NO se publican aqui
//    porque deben pasar por rutas que revisan el estado de la sesion.
const carpetaPublica = path.join(__dirname, '..', 'public');
app.use('/css', express.static(path.join(carpetaPublica, 'css')));
app.use('/js', express.static(path.join(carpetaPublica, 'js')));

// 8. Rutas.
app.get('/api/salud', (req, res) => {
  res.json({ ok: true });
});
app.use('/api', authRoutes); // /api/registro, /api/login, /api/logout
app.use('/api/2fa', dosFactoresRoutes); // /api/2fa/estado, /configurar, /confirmar, /verificar
app.use(paginasRoutes); // /, /login, /registro, /verificar, /panel, /api/panel/datos

// 9. Ninguna ruta coincidio: 404.
app.use((req, res) => {
  if (req.path.startsWith('/api')) {
    return res.status(404).json({ error: 'No encontrado' });
  }
  res.status(404).send('Pagina no encontrada');
});

// 10. Manejo de errores: nunca se envian detalles internos al navegador.
// Express reconoce este middleware por tener 4 parametros (aunque "next" no se use).
app.use((error, req, res, next) => {
  if (error.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'JSON invalido' });
  }
  if (error.type === 'entity.too.large') {
    return res.status(413).json({ error: 'Peticion demasiado grande' });
  }
  if (error.status === 404 || error.code === 'ENOENT') {
    return res.status(404).send('Pagina no encontrada');
  }
  console.error('Error no controlado:', error);
  res.status(500).json({ error: 'Error interno del servidor' });
});

module.exports = app;