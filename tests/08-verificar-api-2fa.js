// tests/08-verificar-api-2fa.js
// Prueba de punta a punta del segundo factor por HTTP: vincular la app, confirmar el primer
// codigo, verificar en cada inicio de sesion, reutilizacion, expiracion, bloqueo y proteccion
// del panel. Arranca el servidor de verdad con una base de datos TEMPORAL (no toca data/app.db).

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const { generateSync } = require('otplib');

// Esto debe ir ANTES de importar la aplicacion.
process.env.NODE_ENV = 'test'; // desactiva solo los limites por IP
const rutaTemporal = `data/prueba-api2fa-${process.pid}.db`;
process.env.DB_PATH = rutaTemporal;
process.env.TOTP_CLAVE_CIFRADO = crypto.randomBytes(32).toString('hex'); // solo para esta prueba

const db = require('../src/db/database');
const app = require('../src/app');
const usuarios = require('../src/services/usuarios.service');

const PASSWORD = 'Secreta123';
let base = ''; // se llena al arrancar el servidor

// Cliente HTTP minimo que recuerda su cookie "sid", como lo haria un navegador.
class Cliente {
  constructor() {
    this.cookie = null;
  }

  async pedir(metodo, ruta, { cuerpo, cookie } = {}) {
    const cabeceras = {};
    const cookieAEnviar = cookie !== undefined ? cookie : this.cookie;
    if (cookieAEnviar) cabeceras.Cookie = cookieAEnviar;

    let body;
    if (cuerpo !== undefined) {
      body = JSON.stringify(cuerpo);
      cabeceras['Content-Type'] = 'application/json';
    }

    // redirect: 'manual' = no seguir las redirecciones, para poder verlas.
    const res = await fetch(base + ruta, { method: metodo, headers: cabeceras, body, redirect: 'manual' });

    const setCookie = res.headers.getSetCookie();
    for (const linea of setCookie) {
      if (linea.startsWith('sid=')) {
        const par = linea.split(';')[0];
        this.cookie = par === 'sid=' ? null : par; // "sid=" vacio = el servidor borro la cookie
      }
    }

    const texto = await res.text();
    let cuerpoRespuesta = texto;
    try {
      cuerpoRespuesta = JSON.parse(texto);
    } catch {
      // no era JSON: se deja como texto
    }

    return { status: res.status, body: cuerpoRespuesta, destino: res.headers.get('location'), setCookie };
  }
}

// ---------- ayudas ----------

const filaDe = (nombre) => db.prepare('SELECT * FROM usuarios WHERE usuario = ?').get(nombre);
const secretoDe = (claveManual) => claveManual.replaceAll(' ', '');
const codigoEn = (secreto, desfaseSegundos = 0) =>
  generateSync({ secret: secreto, epoch: Math.floor(Date.now() / 1000) + desfaseSegundos });

// Un codigo que sabemos incorrecto (distinto de los de los pasos cercanos).
function codigoMalo(secreto) {
  const cercanos = [-60, -30, 0, 30, 60].map((d) => codigoEn(secreto, d));
  for (let n = 0; n < 1000000; n += 1) {
    const candidato = String(n).padStart(6, '0');
    if (!cercanos.includes(candidato)) return candidato;
  }
  throw new Error('no se encontro un codigo malo');
}

async function iniciarSesionPendiente(nombre) {
  const c = new Cliente();
  const r = await c.pedir('POST', '/api/login', { cuerpo: { usuario: nombre, password: PASSWORD } });
  assert.equal(r.status, 200, `login de ${nombre}`);
  return c;
}

// Vincula la app y confirma el primer codigo. Devuelve el secreto (para generar codigos).
async function activarDosFactores(cliente) {
  const config = await cliente.pedir('POST', '/api/2fa/configurar', { cuerpo: {} });
  assert.equal(config.status, 200);
  const secreto = secretoDe(config.body.claveManual);
  const r = await cliente.pedir('POST', '/api/2fa/confirmar', { cuerpo: { codigo: codigoEn(secreto) } });
  assert.equal(r.status, 200);
  return secreto;
}

const pruebas = [];
function prueba(nombre, fn) {
  pruebas.push({ nombre, fn });
}

let secretoAna = null;
let secretoCarla = null;
let ultimoCodigoAna = null;

// ---------------------------------------------------------------

prueba('sin sesion: ninguna ruta del 2FA responde (401)', async () => {
  const c = new Cliente();
  assert.equal((await c.pedir('GET', '/api/2fa/estado')).status, 401);
  for (const ruta of ['configurar', 'confirmar', 'verificar']) {
    const r = await c.pedir('POST', `/api/2fa/${ruta}`, { cuerpo: { codigo: '123456' } });
    assert.equal(r.status, 401, ruta);
    assert.equal(r.setCookie.length, 0);
  }
});

prueba('con solo la contrasena: sesion pendiente, el panel sigue bloqueado y no se puede "verificar" sin vincular', async () => {
  const c = await iniciarSesionPendiente('ana');

  const estado = await c.pedir('GET', '/api/2fa/estado');
  assert.deepEqual(estado.body, { activo: false, usuario: 'ana' });

  assert.equal((await c.pedir('GET', '/api/panel/datos')).status, 403);
  const panel = await c.pedir('GET', '/panel');
  assert.equal(panel.status, 302);
  assert.equal(panel.destino, '/verificar');

  const verificar = await c.pedir('POST', '/api/2fa/verificar', { cuerpo: { codigo: '123456' } });
  assert.equal(verificar.status, 409);
  assert.equal(verificar.body.siguiente, '/vincular');

  const confirmar = await c.pedir('POST', '/api/2fa/confirmar', { cuerpo: { codigo: '123456' } });
  assert.equal(confirmar.status, 409); // todavia no hay secreto que confirmar
  assert.equal(filaDe('ana').totp_activo, 0);
});

prueba('configurar entrega QR y clave manual, y el secreto queda CIFRADO y sin activar', async () => {
  const c = await iniciarSesionPendiente('ana');
  const r = await c.pedir('POST', '/api/2fa/configurar', { cuerpo: {} });
  assert.equal(r.status, 200);
  assert.deepEqual(Object.keys(r.body).sort(), ['claveManual', 'ok', 'qr']);
  assert.ok(r.body.qr.startsWith('data:image/png;base64,'));
  assert.match(r.body.claveManual, /^([A-Z2-7]{4} ){7}[A-Z2-7]{4}$/);

  const fila = filaDe('ana');
  assert.ok(fila.totp_secret.startsWith('v1:'));
  assert.equal(fila.totp_secret.includes(secretoDe(r.body.claveManual)), false);
  assert.equal(fila.totp_activo, 0);
  assert.equal(JSON.stringify(r.body).includes('v1:'), false); // tampoco se manda el texto cifrado

  // Aun con el QR en pantalla, el panel sigue cerrado.
  assert.equal((await c.pedir('GET', '/api/panel/datos')).status, 403);
});

prueba('confirmar con un codigo incorrecto: 401, cuenta el intento y NO activa ni abre el panel', async () => {
  const c = await iniciarSesionPendiente('ana');
  const config = await c.pedir('POST', '/api/2fa/configurar', { cuerpo: {} });
  secretoAna = secretoDe(config.body.claveManual);

  const r = await c.pedir('POST', '/api/2fa/confirmar', { cuerpo: { codigo: codigoMalo(secretoAna) } });
  assert.equal(r.status, 401);
  assert.equal(r.body.error, 'Código incorrecto o expirado');
  assert.equal(r.body.intentosRestantes, 4);
  assert.equal(filaDe('ana').totp_activo, 0);
  assert.equal((await c.pedir('GET', '/api/panel/datos')).status, 403);
});

prueba('entradas que no son un codigo en texto -> 400 y no cuentan como intento', async () => {
  const c = await iniciarSesionPendiente('ana');
  await c.pedir('POST', '/api/2fa/configurar', { cuerpo: {} });
  const antes = filaDe('ana').intentos_codigo;
  const casos = [{}, { codigo: 123456 }, { codigo: null }, { codigo: ['123456'] }, { codigo: 'x'.repeat(40) }];
  for (const cuerpo of casos) {
    const r = await c.pedir('POST', '/api/2fa/confirmar', { cuerpo });
    assert.equal(r.status, 400, JSON.stringify(cuerpo));
  }
  assert.equal(filaDe('ana').intentos_codigo, antes);
});

prueba('confirmar con el primer codigo correcto: activa el 2FA, cambia el identificador de sesion y abre el panel', async () => {
  const c = await iniciarSesionPendiente('ana');
  const config = await c.pedir('POST', '/api/2fa/configurar', { cuerpo: {} });
  secretoAna = secretoDe(config.body.claveManual);
  const cookieVieja = c.cookie;

  const r = await c.pedir('POST', '/api/2fa/confirmar', { cuerpo: { codigo: codigoEn(secretoAna) } });
  assert.equal(r.status, 200);
  assert.equal(r.body.siguiente, '/panel');
  assert.ok(r.setCookie.some((l) => l.startsWith('sid=')), 'debe enviar una cookie nueva');
  assert.notEqual(c.cookie, cookieVieja);
  assert.equal(filaDe('ana').totp_activo, 1);

  // La cookie vieja (la de la sesion PENDIENTE) ya no sirve; la nueva si.
  assert.equal((await new Cliente().pedir('GET', '/api/panel/datos', { cookie: cookieVieja })).status, 401);
  const datos = await c.pedir('GET', '/api/panel/datos');
  assert.equal(datos.status, 200);
  assert.deepEqual(datos.body, { usuario: 'ana', estado: 'AUTENTICADA' });
  assert.equal((await c.pedir('GET', '/panel')).status, 200);
});

prueba('con el 2FA activo no se puede volver a configurar: el secreto no vuelve a salir', async () => {
  const c = await iniciarSesionPendiente('ana');
  const antes = filaDe('ana').totp_secret;

  const estado = await c.pedir('GET', '/api/2fa/estado');
  assert.deepEqual(estado.body, { activo: true, usuario: 'ana' });

  for (const ruta of ['configurar', 'confirmar']) {
    const r = await c.pedir('POST', `/api/2fa/${ruta}`, { cuerpo: { codigo: '123456' } });
    assert.equal(r.status, 409, ruta);
    assert.equal(r.body.siguiente, '/verificar');
    assert.equal(r.body.qr, undefined);
    assert.equal(r.body.claveManual, undefined);
  }
  assert.equal(filaDe('ana').totp_secret, antes);
  assert.equal((await c.pedir('GET', '/api/panel/datos')).status, 403);
});

prueba('verificar con un codigo correcto abre el panel, y el mismo codigo no sirve dos veces', async () => {
  const c = await iniciarSesionPendiente('ana');
  // El codigo del intervalo siguiente (+30 s) es valido y posterior al que se uso al confirmar.
  ultimoCodigoAna = codigoEn(secretoAna, 30);
  const cookieVieja = c.cookie;

  const r = await c.pedir('POST', '/api/2fa/verificar', { cuerpo: { codigo: ultimoCodigoAna } });
  assert.equal(r.status, 200);
  assert.equal(r.body.siguiente, '/panel');
  assert.notEqual(c.cookie, cookieVieja);
  assert.equal((await c.pedir('GET', '/api/panel/datos')).status, 200);

  // Otra sesion pendiente intenta con el MISMO codigo: rechazado (reutilizacion).
  const otra = await iniciarSesionPendiente('ana');
  const reuso = await otra.pedir('POST', '/api/2fa/verificar', { cuerpo: { codigo: ultimoCodigoAna } });
  assert.equal(reuso.status, 401);
  assert.equal((await otra.pedir('GET', '/api/panel/datos')).status, 403);
});

prueba('codigos expirados o de un futuro lejano se rechazan, y el panel sigue cerrado', async () => {
  // Solo 3 fallos aqui: con el de la prueba anterior suman 4, y el 5o bloquearia la cuenta.
  const c = await iniciarSesionPendiente('ana');
  for (const desfase of [-90, 60, 120]) {
    const r = await c.pedir('POST', '/api/2fa/verificar', { cuerpo: { codigo: codigoEn(secretoAna, desfase) } });
    assert.equal(r.status, 401, `desfase ${desfase}`);
  }
  assert.equal((await c.pedir('GET', '/api/panel/datos')).status, 403);
  assert.equal((await c.pedir('GET', '/panel')).destino, '/verificar');
});

prueba('5 codigos incorrectos cierran la sesion y bloquean la cuenta 15 minutos', async () => {
  // Otra cuenta, para no mezclar con los intentos de "ana".
  const creada = await usuarios.crearUsuario('beto', PASSWORD);
  assert.equal(creada.creado, true);

  const inicial = await iniciarSesionPendiente('beto');
  const secreto = await activarDosFactores(inicial);
  await inicial.pedir('POST', '/api/logout', { cuerpo: {} });

  // Dos sesiones pendientes del mismo usuario: A fallara, B esperara.
  const a = await iniciarSesionPendiente('beto');
  const b = await iniciarSesionPendiente('beto');
  const malo = codigoMalo(secreto);

  for (let i = 1; i <= 4; i += 1) {
    const r = await a.pedir('POST', '/api/2fa/verificar', { cuerpo: { codigo: malo } });
    assert.equal(r.status, 401, `intento ${i}`);
    assert.equal(r.body.intentosRestantes, 5 - i);
  }
  const quinto = await a.pedir('POST', '/api/2fa/verificar', { cuerpo: { codigo: malo } });
  assert.equal(quinto.status, 429);
  assert.equal(quinto.body.siguiente, '/login');
  assert.equal(a.cookie, null); // la sesion pendiente se cerro
  assert.equal((await a.pedir('GET', '/api/panel/datos')).status, 401);
  assert.ok(filaDe('beto').bloqueado_hasta > Date.now());

  // La otra sesion pendiente (B) ya no sirve: ni con el codigo CORRECTO.
  const conBuenCodigo = await b.pedir('POST', '/api/2fa/verificar', { cuerpo: { codigo: codigoEn(secreto, 30) } });
  assert.equal(conBuenCodigo.status, 429);
  assert.equal(b.cookie, null);

  // Y desde cero tampoco entra, ni con la contrasena correcta.
  const login = await new Cliente().pedir('POST', '/api/login', { cuerpo: { usuario: 'beto', password: PASSWORD } });
  assert.equal(login.status, 429);
  assert.equal(login.body.error, 'Cuenta bloqueada temporalmente. Intenta más tarde');
  assert.equal(login.setCookie.length, 0);
});

prueba('una sesion AUTENTICADA no puede usar las rutas de verificacion', async () => {
  const c = new Cliente();
  const creada = await usuarios.crearUsuario('carla', PASSWORD);
  assert.equal(creada.creado, true);
  const login = await c.pedir('POST', '/api/login', { cuerpo: { usuario: 'carla', password: PASSWORD } });
  assert.equal(login.status, 200);
  secretoCarla = await activarDosFactores(c); // queda AUTENTICADA
  assert.equal((await c.pedir('GET', '/api/panel/datos')).status, 200);

  assert.equal((await c.pedir('GET', '/api/2fa/estado')).status, 403);
  for (const ruta of ['configurar', 'confirmar', 'verificar']) {
    const r = await c.pedir('POST', `/api/2fa/${ruta}`, { cuerpo: { codigo: '123456' } });
    assert.equal(r.status, 403, ruta);
  }
});

prueba('cerrar sesion despues del segundo factor vuelve a cerrar el panel', async () => {
  const c = new Cliente();
  await c.pedir('POST', '/api/login', { cuerpo: { usuario: 'carla', password: PASSWORD } });
  const r = await c.pedir('POST', '/api/2fa/verificar', { cuerpo: { codigo: codigoEn(secretoCarla, 30) } });
  assert.equal(r.status, 200);
  const cookie = c.cookie;
  assert.equal((await c.pedir('GET', '/api/panel/datos')).status, 200);

  assert.equal((await c.pedir('POST', '/api/logout', { cuerpo: {} })).status, 200);
  assert.equal((await new Cliente().pedir('GET', '/api/panel/datos', { cookie })).status, 401);
  assert.equal((await new Cliente().pedir('GET', '/panel', { cookie })).destino, '/login');
});

// ---------------------------------------------------------------

(async () => {
  const servidor = await new Promise((resolver) => {
    const s = app.listen(0, '127.0.0.1', () => resolver(s));
  });
  base = `http://127.0.0.1:${servidor.address().port}`;

  let n = 0;
  try {
    // Cuenta de prueba (se crea directamente en la base temporal).
    const cuenta = await usuarios.crearUsuario('ana', PASSWORD);
    assert.equal(cuenta.creado, true);

    for (const { nombre, fn } of pruebas) {
      try {
        await fn();
        n += 1;
        console.log(`OK ${n}: ${nombre}`);
      } catch (error) {
        console.error(`FALLO en "${nombre}": ${error.message}`);
        process.exitCode = 1;
        break;
      }
    }
    if (n === pruebas.length) {
      console.log(`\nTodas las pruebas pasaron (${n}).`);
    }
  } finally {
    servidor.closeAllConnections();
    await new Promise((resolver) => servidor.close(resolver));
    db.close();
    for (const sufijo of ['', '-wal', '-shm']) {
      fs.rmSync(path.resolve(__dirname, '..', rutaTemporal + sufijo), { force: true });
    }
  }
})();