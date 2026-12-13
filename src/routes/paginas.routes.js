// src/routes/paginas.routes.js
// Las pantallas del sistema. CADA pagina pasa por un guardia que revisa el estado de la
// sesion en el servidor ANTES de enviar el archivo HTML.
// Los archivos .html NO estan publicados como archivos sueltos: solo se alcanzan por estas rutas.

const path = require('node:path');
const express = require('express');

const { requerirAutenticada, requerirPendiente, requerirInvitado } = require('../middleware/auth');
const { requerirSinActivar } = require('../middleware/dosfactores');

const router = express.Router();
const carpetaPublica = path.join(__dirname, '..', '..', 'public');

// Envia un archivo HTML. cacheControl:false evita que sendFile pise el "no-store" del guardia.
function enviarPagina(archivo) {
  return (req, res) => {
    res.sendFile(path.join(carpetaPublica, archivo), { cacheControl: false });
  };
}

// La raiz manda al login; si ya hay sesion, el guardia de /login lo redirige a donde corresponda.
router.get('/', (req, res) => {
  res.redirect('/login');
});

router.get('/login', requerirInvitado, enviarPagina('login.html'));
router.get('/registro', requerirInvitado, enviarPagina('registro.html'));
router.get('/verificar', requerirPendiente, enviarPagina('verificar.html'));
router.get('/vincular', requerirPendiente, requerirSinActivar, enviarPagina('vincular.html'));
router.get('/panel', requerirAutenticada, enviarPagina('panel.html'));

// Datos que muestra el panel. Solo con sesion AUTENTICADA.
router.get('/api/panel/datos', requerirAutenticada, (req, res) => {
  res.json({ usuario: req.session.usuario, estado: req.session.estado });
});

module.exports = router;