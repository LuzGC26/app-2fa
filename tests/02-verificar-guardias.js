// tests/02-verificar-guardias.js
// Prueba los guardias de ruta y el servicio de sesion con peticiones simuladas.
// No necesita servidor ni base de datos.

const assert = require('node:assert/strict');
const { requerirAutenticada, requerirPendiente, requerirInvitado } = require('../src/middleware/auth');
const { ESTADOS, iniciarSesionPendiente, autenticarSesion, cerrarSesion } = require('../src/services/sesion.service');

const pruebas = [];
function prueba(nombre, fn) {
  pruebas.push({ nombre, fn });
}

// Ejecuta un guardia con una peticion y respuesta simuladas.
function ejecutar(guardia, { estado, url }) {
  const req = { session: estado === undefined ? {} : { estado }, originalUrl: url };
  const res = {
    codigo: null,
    cuerpo: null,
    destino: null,
    cabeceras: {},
    set(nombre, valor) {
      this.cabeceras[nombre] = valor;
      return this;
    },
    status(codigo) {
      this.codigo = codigo;
      return this;
    },
    json(cuerpo) {
      this.cuerpo = cuerpo;
      return this;
    },
    redirect(destino) {
      this.codigo = 302;
      this.destino = destino;
      return this;
    },
  };
  let siguio = false;
  guardia(req, res, () => {
    siguio = true;
  });
  return { siguio, res };
}

// Crea una peticion simulada que imita lo esencial de express-session.
function crearReqFalso(datos = {}) {
  const req = { session: null };
  const crearSesion = (inicial) => ({
    ...inicial,
    regenerate(cb) {
      req.session = crearSesion({}); // sesion nueva = identificador nuevo
      cb();
    },
    save(cb) {
      cb();
    },
    destroy(cb) {
      req.session = null;
      cb();
    },
  });
  req.session = crearSesion(datos);
  return req;
}

// ---------- requerirAutenticada (se usa en /panel) ----------

prueba('requerirAutenticada deja pasar una sesion AUTENTICADA', () => {
  const { siguio } = ejecutar(requerirAutenticada, { estado: ESTADOS.AUTENTICADA, url: '/panel' });
  assert.equal(siguio, true);
});

prueba('requerirAutenticada: PENDIENTE_2FA pidiendo /panel -> redirige a /verificar', () => {
  const { siguio, res } = ejecutar(requerirAutenticada, { estado: ESTADOS.PENDIENTE_2FA, url: '/panel' });
  assert.equal(siguio, false);
  assert.equal(res.codigo, 302);
  assert.equal(res.destino, '/verificar');
});

prueba('requerirAutenticada: PENDIENTE_2FA en la API -> 403 en JSON', () => {
  const { siguio, res } = ejecutar(requerirAutenticada, { estado: ESTADOS.PENDIENTE_2FA, url: '/api/datos' });
  assert.equal(siguio, false);
  assert.equal(res.codigo, 403);
  assert.ok(res.cuerpo.error);
});

prueba('requerirAutenticada: sin sesion pidiendo /panel -> redirige a /login', () => {
  const { siguio, res } = ejecutar(requerirAutenticada, { estado: undefined, url: '/panel' });
  assert.equal(siguio, false);
  assert.equal(res.destino, '/login');
});

prueba('requerirAutenticada: sin sesion en la API -> 401 en JSON', () => {
  const { siguio, res } = ejecutar(requerirAutenticada, { estado: undefined, url: '/api/datos' });
  assert.equal(siguio, false);
  assert.equal(res.codigo, 401);
});

prueba('requerirAutenticada: un estado inventado se trata como sin sesion', () => {
  const { siguio, res } = ejecutar(requerirAutenticada, { estado: 'ADMIN', url: '/panel' });
  assert.equal(siguio, false);
  assert.equal(res.destino, '/login');
});

prueba('los guardias envian Cache-Control: no-store', () => {
  const { res } = ejecutar(requerirAutenticada, { estado: ESTADOS.AUTENTICADA, url: '/panel' });
  assert.equal(res.cabeceras['Cache-Control'], 'no-store');
});

// ---------- requerirPendiente (se usa en /verificar) ----------

prueba('requerirPendiente deja pasar una sesion PENDIENTE_2FA', () => {
  const { siguio } = ejecutar(requerirPendiente, { estado: ESTADOS.PENDIENTE_2FA, url: '/verificar' });
  assert.equal(siguio, true);
});

prueba('requerirPendiente: AUTENTICADA pidiendo /verificar -> redirige a /panel', () => {
  const { siguio, res } = ejecutar(requerirPendiente, { estado: ESTADOS.AUTENTICADA, url: '/verificar' });
  assert.equal(siguio, false);
  assert.equal(res.destino, '/panel');
});

prueba('requerirPendiente: sin sesion pidiendo /verificar -> redirige a /login', () => {
  const { siguio, res } = ejecutar(requerirPendiente, { estado: undefined, url: '/verificar' });
  assert.equal(siguio, false);
  assert.equal(res.destino, '/login');
});

// ---------- requerirInvitado (se usa en /login y /registro) ----------

prueba('requerirInvitado deja pasar a quien no tiene sesion', () => {
  const { siguio } = ejecutar(requerirInvitado, { estado: undefined, url: '/login' });
  assert.equal(siguio, true);
});

prueba('requerirInvitado: AUTENTICADA pidiendo /login -> redirige a /panel', () => {
  const { siguio, res } = ejecutar(requerirInvitado, { estado: ESTADOS.AUTENTICADA, url: '/login' });
  assert.equal(siguio, false);
  assert.equal(res.destino, '/panel');
});

prueba('requerirInvitado: PENDIENTE_2FA pidiendo /login -> redirige a /verificar', () => {
  const { siguio, res } = ejecutar(requerirInvitado, { estado: ESTADOS.PENDIENTE_2FA, url: '/login' });
  assert.equal(siguio, false);
  assert.equal(res.destino, '/verificar');
});

// ---------- servicio de sesion ----------

prueba('iniciarSesionPendiente crea una sesion NUEVA en estado PENDIENTE_2FA', async () => {
  const req = crearReqFalso({ basura: 'dato de la sesion anterior' });
  const sesionAnterior = req.session;
  await iniciarSesionPendiente(req, { id: 7, usuario: 'ana' });
  assert.notEqual(req.session, sesionAnterior); // se regenero (identificador nuevo)
  assert.equal(req.session.basura, undefined); // no hereda datos de la sesion anterior
  assert.equal(req.session.estado, ESTADOS.PENDIENTE_2FA);
  assert.equal(req.session.usuarioId, 7);
  assert.equal(req.session.usuario, 'ana');
});

prueba('autenticarSesion pasa de PENDIENTE_2FA a AUTENTICADA y regenera el identificador', async () => {
  const req = crearReqFalso();
  await iniciarSesionPendiente(req, { id: 7, usuario: 'ana' });
  const sesionPendiente = req.session;
  await autenticarSesion(req);
  assert.notEqual(req.session, sesionPendiente);
  assert.equal(req.session.estado, ESTADOS.AUTENTICADA);
  assert.equal(req.session.usuarioId, 7);
  assert.equal(req.session.usuario, 'ana');
});

prueba('autenticarSesion NO funciona si la sesion no esta PENDIENTE_2FA', async () => {
  const sinSesion = crearReqFalso();
  await assert.rejects(() => autenticarSesion(sinSesion));

  const yaAutenticada = crearReqFalso({ estado: ESTADOS.AUTENTICADA });
  await assert.rejects(() => autenticarSesion(yaAutenticada));
});

prueba('cerrarSesion destruye la sesion y pide borrar la cookie "sid"', async () => {
  const req = crearReqFalso({ estado: ESTADOS.AUTENTICADA, usuarioId: 7 });
  const res = {
    cookieBorrada: null,
    clearCookie(nombre) {
      this.cookieBorrada = nombre;
    },
  };
  await cerrarSesion(req, res);
  assert.equal(req.session, null);
  assert.equal(res.cookieBorrada, 'sid');
});

// ---------- ejecutor ----------

(async () => {
  let n = 0;
  for (const { nombre, fn } of pruebas) {
    try {
      await fn();
      n += 1;
      console.log(`OK ${n}: ${nombre}`);
    } catch (error) {
      console.error(`FALLO en "${nombre}": ${error.message}`);
      process.exitCode = 1;
      return;
    }
  }
  console.log(`\nTodas las pruebas pasaron (${n}).`);
})();