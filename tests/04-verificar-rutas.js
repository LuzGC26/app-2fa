// tests/04-verificar-rutas.js
// Prueba de punta a punta de registro, login, sesion pendiente, proteccion de rutas y logout.
// Arranca el servidor de verdad y usa una base de datos TEMPORAL (no toca data/app.db).

const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');

// Esto debe ir ANTES de importar la aplicacion.
process.env.NODE_ENV = 'test'; // desactiva solo los limites por IP (para no bloquear las pruebas)
const rutaTemporal = `data/prueba-rutas-${process.pid}.db`;
process.env.DB_PATH = rutaTemporal;

const db = require('../src/db/database');
const app = require('../src/app');

let base = ''; // se llena al arrancar el servidor

// Cliente HTTP minimo que recuerda su cookie "sid", como lo haria un navegador.
class Cliente {
  constructor() {
    this.cookie = null;
  }

  async pedir(metodo, ruta, { cuerpo, tipo = 'application/json', cookie } = {}) {
    const cabeceras = {};
    const cookieAEnviar = cookie !== undefined ? cookie : this.cookie;
    if (cookieAEnviar) cabeceras.Cookie = cookieAEnviar;

    let body;
    if (cuerpo !== undefined) {
      body = typeof cuerpo === 'string' ? cuerpo : JSON.stringify(cuerpo);
      if (tipo) cabeceras['Content-Type'] = tipo;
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

    return {
      status: res.status,
      body: cuerpoRespuesta,
      destino: res.headers.get('location'),
      cabeceras: res.headers,
      setCookie,
    };
  }
}

// Extrae el identificador de sesion de una cookie "sid=s%3A<id>.<firma>".
function extraerSid(cookie) {
  return decodeURIComponent(cookie.slice('sid='.length)).slice(2).split('.')[0];
}

const PASSWORD = 'Secreta123';
const registro = (usuario, password = PASSWORD) => ({ usuario, password, confirmar: password });

// Inicia sesion con la cuenta "ana" y devuelve un cliente con sesion PENDIENTE_2FA.
async function iniciarSesionPendiente() {
  const c = new Cliente();
  const r = await c.pedir('POST', '/api/login', { cuerpo: { usuario: 'ana', password: PASSWORD } });
  assert.equal(r.status, 200);
  return c;
}

// Simula lo que hara la Etapa 3: cambia a mano el estado de la sesion guardada en la base.
function simularAutenticada(cliente) {
  const sid = extraerSid(cliente.cookie);
  const fila = db.prepare('SELECT datos FROM sesiones WHERE sid = ?').get(sid);
  const datos = JSON.parse(fila.datos);
  datos.estado = 'AUTENTICADA';
  db.prepare('UPDATE sesiones SET datos = ? WHERE sid = ?').run(JSON.stringify(datos), sid);
}

const pruebas = [];
function prueba(nombre, fn) {
  pruebas.push({ nombre, fn });
}

// ---------------------------------------------------------------

prueba('cabeceras de seguridad y /api/salud', async () => {
  const r = await new Cliente().pedir('GET', '/api/salud');
  assert.equal(r.status, 200);
  assert.equal(r.body.ok, true);
  assert.ok(r.cabeceras.get('content-security-policy'));
  assert.equal(r.cabeceras.get('x-content-type-options'), 'nosniff');
  assert.equal(r.cabeceras.get('x-powered-by'), null);
  assert.equal(r.cabeceras.get('cache-control'), 'no-store');
});

prueba('registro valido crea el usuario y NO abre sesion', async () => {
  const r = await new Cliente().pedir('POST', '/api/registro', { cuerpo: registro('ana') });
  assert.equal(r.status, 201);
  assert.equal(r.body.ok, true);
  assert.equal(r.body.siguiente, '/login');
  assert.equal(r.setCookie.length, 0); // no se creo ninguna sesion
  assert.equal(JSON.stringify(r.body).includes('hash'), false);

  const fila = db.prepare('SELECT * FROM usuarios WHERE usuario = ?').get('ana');
  assert.ok(fila);
  assert.notEqual(fila.password_hash, PASSWORD);
});

prueba('registro con usuario repetido (ignora mayusculas) -> 409', async () => {
  const r = await new Cliente().pedir('POST', '/api/registro', { cuerpo: registro('ANA') });
  assert.equal(r.status, 409);
  assert.ok(r.body.error);
});

prueba('registro con datos invalidos -> 400 y no crea nada', async () => {
  const antes = db.prepare('SELECT COUNT(*) AS n FROM usuarios').get().n;
  const casos = [
    registro('ab'), // usuario muy corto
    registro('usuario2', 'corta1'), // contrasena muy corta
    registro('usuario2', 'sololetrasss'), // sin numeros
    { usuario: 'usuario2', password: PASSWORD, confirmar: 'Distinta123' }, // no coinciden
    registro("x'; DROP TABLE usuarios;--"), // caracteres peligrosos
    { usuario: { $ne: 1 }, password: PASSWORD, confirmar: PASSWORD }, // un objeto en vez de texto
    {}, // vacio
  ];
  for (const cuerpo of casos) {
    const r = await new Cliente().pedir('POST', '/api/registro', { cuerpo });
    assert.equal(r.status, 400, `debia rechazar: ${JSON.stringify(cuerpo)}`);
  }
  const despues = db.prepare('SELECT COUNT(*) AS n FROM usuarios').get().n;
  assert.equal(despues, antes);
  // La tabla de usuarios sigue existiendo.
  assert.ok(db.prepare("SELECT name FROM sqlite_master WHERE name = 'usuarios'").get());
});

prueba('JSON roto -> 400 y peticion sin JSON -> 415', async () => {
  const roto = await new Cliente().pedir('POST', '/api/login', { cuerpo: '{"usuario":' });
  assert.equal(roto.status, 400);
  assert.equal(roto.body.error, 'JSON invalido');

  const sinJson = await new Cliente().pedir('POST', '/api/login', { cuerpo: '{}', tipo: 'text/plain' });
  assert.equal(sinJson.status, 415);
});

prueba('login incorrecto: mismo mensaje con usuario inexistente y sin crear sesion', async () => {
  const malaClave = await new Cliente().pedir('POST', '/api/login', {
    cuerpo: { usuario: 'ana', password: 'Incorrecta999' },
  });
  const fantasma = await new Cliente().pedir('POST', '/api/login', {
    cuerpo: { usuario: 'fantasma', password: 'Incorrecta999' },
  });
  assert.equal(malaClave.status, 401);
  assert.equal(fantasma.status, 401);
  assert.deepEqual(malaClave.body, fantasma.body);
  assert.equal(malaClave.body.error, 'Usuario o contraseña incorrectos');
  assert.equal(malaClave.setCookie.length, 0);
  assert.equal(fantasma.setCookie.length, 0);
});

prueba('login correcto: sesion PENDIENTE_2FA guardada en la base, cookie HttpOnly', async () => {
  const c = new Cliente();
  const r = await c.pedir('POST', '/api/login', { cuerpo: { usuario: 'ana', password: PASSWORD } });
  assert.equal(r.status, 200);
  assert.equal(r.body.siguiente, '/verificar');

  const cookie = r.setCookie.find((linea) => linea.startsWith('sid='));
  assert.ok(cookie, 'debe enviar la cookie sid');
  assert.ok(cookie.includes('HttpOnly'));
  assert.ok(cookie.includes('SameSite=Lax'));

  const fila = db.prepare('SELECT datos FROM sesiones WHERE sid = ?').get(extraerSid(c.cookie));
  assert.ok(fila, 'la sesion debe estar en la base de datos');
  const datos = JSON.parse(fila.datos);
  assert.equal(datos.estado, 'PENDIENTE_2FA');
  assert.equal(datos.usuario, 'ana');
  assert.equal(fila.datos.includes(PASSWORD), false);
  assert.equal(fila.datos.includes('$2b$'), false); // tampoco el hash
});

prueba('cada login crea un identificador de sesion distinto', async () => {
  const a = await iniciarSesionPendiente();
  const b = await iniciarSesionPendiente();
  assert.notEqual(extraerSid(a.cookie), extraerSid(b.cookie));
});

prueba('con sesion PENDIENTE_2FA NO se puede entrar al panel', async () => {
  const c = await iniciarSesionPendiente();

  const datos = await c.pedir('GET', '/api/panel/datos');
  assert.equal(datos.status, 403);

  const panel = await c.pedir('GET', '/panel');
  assert.equal(panel.status, 302);
  assert.equal(panel.destino, '/verificar');

  // Tampoco puede volver al login ni crear otra cuenta mientras esta pendiente.
  const login = await c.pedir('GET', '/login');
  assert.equal(login.status, 302);
  assert.equal(login.destino, '/verificar');

  const otroLogin = await c.pedir('POST', '/api/login', { cuerpo: { usuario: 'ana', password: PASSWORD } });
  assert.equal(otroLogin.status, 403);
  const otroRegistro = await c.pedir('POST', '/api/registro', { cuerpo: registro('intruso1') });
  assert.equal(otroRegistro.status, 403);
});

prueba('sin sesion NO se puede entrar a rutas privadas', async () => {
  const c = new Cliente();

  const panel = await c.pedir('GET', '/panel');
  assert.equal(panel.status, 302);
  assert.equal(panel.destino, '/login');
  assert.equal(panel.cabeceras.get('cache-control'), 'no-store');

  const verificar = await c.pedir('GET', '/verificar');
  assert.equal(verificar.status, 302);
  assert.equal(verificar.destino, '/login');

  const datos = await c.pedir('GET', '/api/panel/datos');
  assert.equal(datos.status, 401);
});

prueba('cookies inventadas, sin firma o con firma falsa no sirven', async () => {
  const c = await iniciarSesionPendiente();
  const sid = extraerSid(c.cookie);

  const falsas = [
    'sid=s%3Ainventada.firmafalsa', // identificador inventado
    `sid=${sid}`, // identificador real pero SIN firma
    `sid=s%3A${sid}.firmafalsa`, // identificador real con firma falsa
    'sid=basura',
  ];
  for (const cookie of falsas) {
    const datos = await new Cliente().pedir('GET', '/api/panel/datos', { cookie });
    assert.equal(datos.status, 401, `debia rechazar: ${cookie}`);
    const panel = await new Cliente().pedir('GET', '/panel', { cookie });
    assert.equal(panel.destino, '/login', `debia rechazar: ${cookie}`);
  }

  // La cookie verdadera sigue funcionando (403 = sesion pendiente reconocida).
  const verdadera = await c.pedir('GET', '/api/panel/datos');
  assert.equal(verdadera.status, 403);
});

prueba('cambiar la URL a archivos .html o a archivos del proyecto -> 404', async () => {
  const c = await iniciarSesionPendiente();
  const rutas = ['/panel.html', '/login.html', '/registro.html', '/verificar.html', '/.env', '/package.json', '/src/app.js', '/data/app.db'];
  for (const ruta of rutas) {
    const anonimo = await new Cliente().pedir('GET', ruta);
    assert.equal(anonimo.status, 404, `${ruta} (sin sesion)`);
    const pendiente = await c.pedir('GET', ruta);
    assert.equal(pendiente.status, 404, `${ruta} (sesion pendiente)`);
  }
});

prueba('una sesion AUTENTICADA (simulada) llega a los datos del panel', async () => {
  const c = await iniciarSesionPendiente();
  simularAutenticada(c);

  const datos = await c.pedir('GET', '/api/panel/datos');
  assert.equal(datos.status, 200);
  assert.deepEqual(datos.body, { usuario: 'ana', estado: 'AUTENTICADA' });

  // Ya autenticada no puede volver al login ni a verificar.
  const login = await c.pedir('GET', '/login');
  assert.equal(login.destino, '/panel');
  const verificar = await c.pedir('GET', '/verificar');
  assert.equal(verificar.destino, '/panel');
  const otroLogin = await c.pedir('POST', '/api/login', { cuerpo: { usuario: 'ana', password: PASSWORD } });
  assert.equal(otroLogin.status, 403);
});

prueba('logout destruye la sesion y la cookie vieja deja de servir', async () => {
  const c = await iniciarSesionPendiente();
  simularAutenticada(c);
  const cookieVieja = c.cookie;
  const sid = extraerSid(cookieVieja);

  const salida = await c.pedir('POST', '/api/logout', { cuerpo: {} });
  assert.equal(salida.status, 200);
  assert.equal(salida.body.siguiente, '/login');
  assert.equal(c.cookie, null); // el servidor pidio borrar la cookie
  assert.equal(db.prepare('SELECT sid FROM sesiones WHERE sid = ?').get(sid), undefined);

  // Aunque alguien conservara la cookie vieja, ya no funciona.
  const reuso = await new Cliente().pedir('GET', '/api/panel/datos', { cookie: cookieVieja });
  assert.equal(reuso.status, 401);

  // Cerrar sesion sin tener sesion no da error.
  const sinSesion = await new Cliente().pedir('POST', '/api/logout', { cuerpo: {} });
  assert.equal(sinSesion.status, 200);
});

prueba('bloqueo: 5 fallos bloquean la cuenta incluso con la contrasena correcta', async () => {
  const registrada = await new Cliente().pedir('POST', '/api/registro', { cuerpo: registro('carla') });
  assert.equal(registrada.status, 201);

  for (let i = 1; i <= 4; i += 1) {
    const r = await new Cliente().pedir('POST', '/api/login', { cuerpo: { usuario: 'carla', password: 'Mala12345' } });
    assert.equal(r.status, 401, `intento ${i}`);
  }
  const quinto = await new Cliente().pedir('POST', '/api/login', { cuerpo: { usuario: 'carla', password: 'Mala12345' } });
  assert.equal(quinto.status, 429);
  assert.equal(quinto.body.error, 'Demasiados intentos. Intenta más tarde');

  const conCorrecta = await new Cliente().pedir('POST', '/api/login', { cuerpo: { usuario: 'carla', password: PASSWORD } });
  assert.equal(conCorrecta.status, 429);
  assert.equal(conCorrecta.body.error, 'Cuenta bloqueada temporalmente. Intenta más tarde');
  assert.equal(conCorrecta.setCookie.length, 0); // y no se crea ninguna sesion
});

prueba('errores: rutas inexistentes y cuerpos raros no revelan detalles', async () => {
  const api = await new Cliente().pedir('GET', '/api/no-existe');
  assert.equal(api.status, 404);
  assert.deepEqual(api.body, { error: 'No encontrado' });

  const pagina = await new Cliente().pedir('GET', '/no-existe');
  assert.equal(pagina.status, 404);

  const arreglo = await new Cliente().pedir('POST', '/api/login', { cuerpo: '[1,2,3]' });
  assert.equal(arreglo.status, 400);
  assert.equal(JSON.stringify(arreglo.body).includes('at '), false); // sin rastros de codigo interno
});

// ---------------------------------------------------------------

(async () => {
  const servidor = await new Promise((resolver) => {
    const s = app.listen(0, '127.0.0.1', () => resolver(s));
  });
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
    servidor.closeAllConnections();
    await new Promise((resolver) => servidor.close(resolver));
    db.close();
    for (const sufijo of ['', '-wal', '-shm']) {
      fs.rmSync(path.resolve(__dirname, '..', rutaTemporal + sufijo), { force: true });
    }
  }
})();