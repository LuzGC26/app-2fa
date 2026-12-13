// tests/09-verificar-flujo-completo.js
// Recorrido de punta a punta, como lo haria una persona real: registro, login con contrasena,
// vincular la app, activar el 2FA, cerrar sesion, volver a entrar con los DOS factores y
// salir. Tambien comprueba lo que NO debe pasar (saltarse el segundo paso, usar el codigo de
// otra persona, reusar una cookie vieja, ver el secreto de nuevo).
// Arranca el servidor de verdad con una base de datos TEMPORAL (no toca data/app.db).

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const { generateSync } = require('otplib');

// Esto debe ir ANTES de importar la aplicacion.
process.env.NODE_ENV = 'test'; // desactiva solo los limites por IP
const rutaTemporal = `data/prueba-flujo-${process.pid}.db`;
process.env.DB_PATH = rutaTemporal;
process.env.TOTP_CLAVE_CIFRADO = crypto.randomBytes(32).toString('hex'); // solo para esta prueba

const db = require('../src/db/database');
const app = require('../src/app');

const PASSWORD = 'Secreta123';
let servidor = null;
let base = '';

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

    for (const linea of res.headers.getSetCookie()) {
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
    return { status: res.status, body: cuerpoRespuesta, texto, destino: res.headers.get('location') };
  }
}

const codigoEn = (secreto, desfaseSegundos = 0) =>
  generateSync({ secret: secreto, epoch: Math.floor(Date.now() / 1000) + desfaseSegundos });

const filaDe = (nombre) => db.prepare('SELECT * FROM usuarios WHERE usuario = ?').get(nombre);

// Los codigos de los intervalos cercanos ya se usaron en las pruebas anteriores. En la vida real
// bastaria esperar al siguiente intervalo de 30 segundos; aqui lo simulamos borrando el
// "ultimo intervalo usado" de la base temporal, para no tener que esperar de verdad.
function simularQuePasoElTiempo(nombre) {
  db.prepare('UPDATE usuarios SET totp_ultimo_paso = 0 WHERE usuario = ?').run(nombre);
}

function levantarServidor() {
  return new Promise((resolver) => {
    const s = app.listen(0, '127.0.0.1', () => resolver(s));
  });
}

async function cerrarServidor() {
  servidor.closeAllConnections();
  await new Promise((resolver) => servidor.close(resolver));
}

async function registrar(nombre) {
  const c = new Cliente();
  const r = await c.pedir('POST', '/api/registro', {
    cuerpo: { usuario: nombre, password: PASSWORD, confirmar: PASSWORD },
  });
  assert.equal(r.status, 201, `registro de ${nombre}`);
  return r;
}

const pruebas = [];
function prueba(nombre, fn) {
  pruebas.push({ nombre, fn });
}

// Estado compartido entre pruebas (el recorrido es una sola historia, en orden).
const respuestasVistas = []; // todo el texto que el servidor le envia a "luis", para buscar fugas
let secretoLuis = null;
let cookiePendienteLuis = null;
let ultimoCodigoLuis = null;

// ---------------------------------------------------------------

prueba('1. registro: crea la cuenta pero NO abre sesion', async () => {
  const r = await registrar('luis');
  assert.equal(r.body.siguiente, '/login');
  const fila = filaDe('luis');
  assert.equal(fila.totp_activo, 0);
  assert.equal(fila.totp_secret, null);
  const c = new Cliente();
  const panel = await c.pedir('GET', '/panel');
  assert.equal(panel.destino, '/login');
});

prueba('2. login con la contrasena: solo da una sesion PENDIENTE_2FA, el panel sigue cerrado', async () => {
  const c = new Cliente();
  const r = await c.pedir('POST', '/api/login', { cuerpo: { usuario: 'luis', password: PASSWORD } });
  assert.equal(r.status, 200);
  assert.equal(r.body.siguiente, '/verificar');
  cookiePendienteLuis = c.cookie;
  assert.ok(cookiePendienteLuis);

  assert.equal((await c.pedir('GET', '/api/panel/datos')).status, 403);
  assert.equal((await c.pedir('GET', '/panel')).destino, '/verificar');
  assert.equal((await c.pedir('GET', '/verificar')).status, 200);
  assert.equal((await c.pedir('GET', '/vincular')).status, 200); // aun sin 2FA: puede vincular
});

prueba('3. vincular: se entrega el secreto UNA vez y el 2FA se activa solo con un primer codigo valido', async () => {
  const c = new Cliente();
  await c.pedir('POST', '/api/login', { cuerpo: { usuario: 'luis', password: PASSWORD } });

  const config = await c.pedir('POST', '/api/2fa/configurar', { cuerpo: {} });
  assert.equal(config.status, 200);
  respuestasVistas.push(config.texto);
  secretoLuis = config.body.claveManual.replaceAll(' ', '');
  assert.equal(filaDe('luis').totp_activo, 0); // con el QR en pantalla todavia no esta activo

  const antesDelCodigo = c.cookie;
  const r = await c.pedir('POST', '/api/2fa/confirmar', { cuerpo: { codigo: codigoEn(secretoLuis) } });
  assert.equal(r.status, 200);
  assert.equal(r.body.siguiente, '/panel');
  respuestasVistas.push(r.texto);
  ultimoCodigoLuis = codigoEn(secretoLuis);

  assert.equal(filaDe('luis').totp_activo, 1);
  assert.notEqual(c.cookie, antesDelCodigo, 'el identificador de sesion debe cambiar');
  assert.equal((await c.pedir('GET', '/api/panel/datos')).status, 200);
  assert.equal((await new Cliente().pedir('GET', '/api/panel/datos', { cookie: antesDelCodigo })).status, 401);
});

prueba('4. la cookie del paso 1 (sesion pendiente) no sirve despues de entrar con los dos factores', async () => {
  const vieja = new Cliente();
  const panel = await vieja.pedir('GET', '/api/panel/datos', { cookie: cookiePendienteLuis });
  assert.notEqual(panel.status, 200);
});

prueba('5. segundo inicio de sesion: ahora SI pide el codigo, ya no el QR', async () => {
  const c = new Cliente();
  await c.pedir('POST', '/api/login', { cuerpo: { usuario: 'luis', password: PASSWORD } });
  assert.deepEqual((await c.pedir('GET', '/api/2fa/estado')).body, { activo: true, usuario: 'luis' });

  const vincular = await c.pedir('GET', '/vincular');
  assert.equal(vincular.status, 302);
  assert.equal(vincular.destino, '/verificar');
  const config = await c.pedir('POST', '/api/2fa/configurar', { cuerpo: {} });
  assert.equal(config.status, 409); // el secreto no vuelve a salir
  respuestasVistas.push(config.texto);
  assert.equal((await c.pedir('GET', '/api/panel/datos')).status, 403);
});

prueba('6. un codigo ya usado en la vinculacion no abre el panel en el segundo login', async () => {
  const c = new Cliente();
  await c.pedir('POST', '/api/login', { cuerpo: { usuario: 'luis', password: PASSWORD } });
  const r = await c.pedir('POST', '/api/2fa/verificar', { cuerpo: { codigo: ultimoCodigoLuis } });
  assert.equal(r.status, 401);
  respuestasVistas.push(r.texto);
  assert.equal((await c.pedir('GET', '/api/panel/datos')).status, 403);
});

prueba('7. con un codigo nuevo y valido se abre el panel y el estado pasa a AUTENTICADA', async () => {
  const c = new Cliente();
  await c.pedir('POST', '/api/login', { cuerpo: { usuario: 'luis', password: PASSWORD } });
  const antes = c.cookie;
  const codigo = codigoEn(secretoLuis, 30); // el siguiente intervalo (queda dentro de la tolerancia)
  const r = await c.pedir('POST', '/api/2fa/verificar', { cuerpo: { codigo } });
  assert.equal(r.status, 200);
  respuestasVistas.push(r.texto);
  assert.notEqual(c.cookie, antes);

  const datos = await c.pedir('GET', '/api/panel/datos');
  assert.equal(datos.status, 200);
  assert.deepEqual(datos.body, { usuario: 'luis', estado: 'AUTENTICADA' });
  respuestasVistas.push(datos.texto);
  assert.equal((await c.pedir('GET', '/panel')).status, 200);

  // Ya autenticado: las pantallas de entrada lo mandan al panel.
  assert.equal((await c.pedir('GET', '/login')).destino, '/panel');
  assert.equal((await c.pedir('GET', '/verificar')).destino, '/panel');
  assert.equal((await c.pedir('GET', '/vincular')).destino, '/panel');
});

prueba('8. el codigo de OTRA persona no sirve para mi cuenta', async () => {
  await registrar('marta');
  const cm = new Cliente();
  await cm.pedir('POST', '/api/login', { cuerpo: { usuario: 'marta', password: PASSWORD } });
  const config = await cm.pedir('POST', '/api/2fa/configurar', { cuerpo: {} });
  const secretoMarta = config.body.claveManual.replaceAll(' ', '');
  await cm.pedir('POST', '/api/2fa/confirmar', { cuerpo: { codigo: codigoEn(secretoMarta) } });

  // Luis (con su contrasena) intenta con un codigo valido de Marta.
  const c = new Cliente();
  await c.pedir('POST', '/api/login', { cuerpo: { usuario: 'luis', password: PASSWORD } });
  const r = await c.pedir('POST', '/api/2fa/verificar', { cuerpo: { codigo: codigoEn(secretoMarta, 30) } });
  assert.equal(r.status, 401);
  assert.equal((await c.pedir('GET', '/api/panel/datos')).status, 403);
});

prueba('9. el secreto TOTP nunca vuelve a aparecer en las respuestas del servidor', async () => {
  assert.ok(respuestasVistas.length >= 5);
  for (const texto of respuestasVistas) {
    // Se ignora la primera respuesta (la de /configurar), que es el unico momento permitido.
    if (texto.includes('"qr"')) continue;
    assert.equal(texto.includes(secretoLuis), false);
    assert.equal(texto.includes('v1:'), false);
  }
});

prueba('10. la sesion pendiente sobrevive a un reinicio del servidor (sesiones en SQLite) y sigue siendo pendiente', async () => {
  const c = new Cliente();
  await c.pedir('POST', '/api/login', { cuerpo: { usuario: 'luis', password: PASSWORD } });
  const cookie = c.cookie;

  await cerrarServidor();
  servidor = await levantarServidor();
  base = `http://127.0.0.1:${servidor.address().port}`;

  const despues = new Cliente();
  const estado = await despues.pedir('GET', '/api/2fa/estado', { cookie });
  assert.equal(estado.status, 200);
  assert.equal(estado.body.activo, true);
  assert.equal((await despues.pedir('GET', '/api/panel/datos', { cookie })).status, 403); // sigue pendiente

  // Y un codigo bueno despues del reinicio completa el login.
  simularQuePasoElTiempo('luis');
  despues.cookie = cookie;
  const r = await despues.pedir('POST', '/api/2fa/verificar', { cuerpo: { codigo: codigoEn(secretoLuis) } });
  assert.equal(r.status, 200);
  assert.equal((await despues.pedir('GET', '/api/panel/datos')).status, 200);
});

prueba('11. cerrar sesion: la cookie anterior deja de servir y /panel vuelve a pedir login', async () => {
  const c = new Cliente();
  await c.pedir('POST', '/api/login', { cuerpo: { usuario: 'luis', password: PASSWORD } });
  simularQuePasoElTiempo('luis');
  const r = await c.pedir('POST', '/api/2fa/verificar', { cuerpo: { codigo: codigoEn(secretoLuis) } });
  assert.equal(r.status, 200);
  const cookie = c.cookie;
  assert.equal((await c.pedir('GET', '/api/panel/datos')).status, 200);

  assert.equal((await c.pedir('POST', '/api/logout', { cuerpo: {} })).status, 200);
  assert.equal((await new Cliente().pedir('GET', '/api/panel/datos', { cookie })).status, 401);
  assert.equal((await new Cliente().pedir('GET', '/panel', { cookie })).destino, '/login');
});

// ---------------------------------------------------------------

(async () => {
  servidor = await levantarServidor();
  base = `http://127.0.0.1:${servidor.address().port}`;

  let n = 0;
  try {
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
    await cerrarServidor();
    db.close();
    for (const sufijo of ['', '-wal', '-shm']) {
      fs.rmSync(path.resolve(__dirname, '..', rutaTemporal + sufijo), { force: true });
    }
  }
})();
