// tests/05-verificar-pantallas.js
// Prueba las PANTALLAS reales (HTML, CSS y JS) contra un servidor de verdad.
// Usa una base de datos TEMPORAL (no toca data/app.db).

const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');

// Esto debe ir ANTES de importar la aplicacion.
process.env.NODE_ENV = 'test'; // desactiva solo los limites por IP
const rutaTemporal = `data/prueba-pantallas-${process.pid}.db`;
process.env.DB_PATH = rutaTemporal;

const db = require('../src/db/database');
const app = require('../src/app');
const usuarios = require('../src/services/usuarios.service');

const PASSWORD = 'Secreta123';
const carpetaPublica = path.resolve(__dirname, '..', 'public');
let base = ''; // se llena al arrancar el servidor

// Peticion HTTP minima. redirect: 'manual' = no seguir redirecciones, para poder verlas.
async function pedir(metodo, ruta, { cuerpo, cookie } = {}) {
  const cabeceras = {};
  if (cookie) cabeceras.Cookie = cookie;
  let body;
  if (cuerpo !== undefined) {
    body = JSON.stringify(cuerpo);
    cabeceras['Content-Type'] = 'application/json';
  }
  const res = await fetch(base + ruta, { method: metodo, headers: cabeceras, body, redirect: 'manual' });
  const texto = await res.text();
  return {
    status: res.status,
    texto,
    destino: res.headers.get('location'),
    cabeceras: res.headers,
    setCookie: res.headers.getSetCookie(),
  };
}

// Extrae el identificador de sesion de una cookie "sid=s%3A<id>.<firma>".
function extraerSid(cookie) {
  return decodeURIComponent(cookie.slice('sid='.length)).slice(2).split('.')[0];
}

// Inicia sesion con la cuenta "ana" y devuelve su cookie (sesion PENDIENTE_2FA).
async function iniciarSesionPendiente() {
  const r = await pedir('POST', '/api/login', { cuerpo: { usuario: 'ana', password: PASSWORD } });
  assert.equal(r.status, 200);
  const linea = r.setCookie.find((l) => l.startsWith('sid='));
  assert.ok(linea, 'el login correcto debe enviar la cookie sid');
  return linea.split(';')[0];
}

// Simula lo que hara la Etapa 3: cambia a mano el estado de la sesion guardada en la base.
function simularAutenticada(cookie) {
  const sid = extraerSid(cookie);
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

prueba('pantallas publicas: /login y /registro se muestran y no se guardan en cache', async () => {
  const raiz = await pedir('GET', '/');
  assert.equal(raiz.status, 302);
  assert.equal(raiz.destino, '/login');

  const login = await pedir('GET', '/login');
  assert.equal(login.status, 200);
  assert.match(login.cabeceras.get('content-type'), /text\/html/);
  assert.equal(login.cabeceras.get('cache-control'), 'no-store');
  assert.ok(login.texto.includes('Paso 1 de 2'));
  assert.ok(login.texto.includes('Iniciar sesión'));
  assert.ok(login.texto.includes('¿No tienes cuenta? Regístrate'));

  const registro = await pedir('GET', '/registro');
  assert.equal(registro.status, 200);
  assert.equal(registro.cabeceras.get('cache-control'), 'no-store');
  assert.ok(registro.texto.includes('Crear cuenta'));
  assert.ok(registro.texto.includes('Confirmar contraseña'));
  assert.ok(registro.texto.includes('Mínimo 8 caracteres, con letras y números'));
});

prueba('archivos estaticos: se publican css y js, y no se puede salir de esas carpetas', async () => {
  const css = await pedir('GET', '/css/estilos.css');
  assert.equal(css.status, 200);
  assert.match(css.cabeceras.get('content-type'), /text\/css/);

  const js = await pedir('GET', '/js/app.js');
  assert.equal(js.status, 200);
  assert.match(js.cabeceras.get('content-type'), /javascript/);

  // Intento de salir de la carpeta publica para leer el archivo .env (con el secreto).
  for (const ruta of ['/css/..%2F..%2F.env', '/js/..%2F..%2F.env', '/css/%2e%2e/%2e%2e/.env']) {
    const r = await pedir('GET', ruta);
    assert.notEqual(r.status, 200, `no debia entregar: ${ruta}`);
    assert.equal(r.texto.includes('SESSION_SECRET'), false, `filtro el .env con: ${ruta}`);
  }
});

prueba('sesion PENDIENTE_2FA: /verificar se muestra, /panel no y su contenido no se filtra', async () => {
  const cookie = await iniciarSesionPendiente();

  const verificar = await pedir('GET', '/verificar', { cookie });
  assert.equal(verificar.status, 200);
  assert.ok(verificar.texto.includes('Paso 2 de 2'));
  assert.ok(verificar.texto.includes('Código de 6 dígitos'));

  const panel = await pedir('GET', '/panel', { cookie });
  assert.equal(panel.status, 302);
  assert.equal(panel.destino, '/verificar');
  assert.equal(panel.texto.includes('Estado de la sesión'), false);
  assert.equal(panel.texto.includes('Panel Principal'), false);
});

prueba('sesion AUTENTICADA (simulada): /panel se muestra con los datos del usuario', async () => {
  const cookie = await iniciarSesionPendiente();
  simularAutenticada(cookie);

  const panel = await pedir('GET', '/panel', { cookie });
  assert.equal(panel.status, 200);
  assert.equal(panel.cabeceras.get('cache-control'), 'no-store');
  assert.ok(panel.texto.includes('Panel Principal'));
  assert.ok(panel.texto.includes('Estado de la sesión'));
  assert.ok(panel.texto.includes('id="nombre-usuario"'));

  const datos = await pedir('GET', '/api/panel/datos', { cookie });
  assert.equal(datos.status, 200);
  assert.deepEqual(JSON.parse(datos.texto), { usuario: 'ana', estado: 'AUTENTICADA' });

  // Ya autenticada, las pantallas de acceso la mandan de vuelta al panel.
  for (const ruta of ['/verificar', '/login', '/registro']) {
    const r = await pedir('GET', ruta, { cookie });
    assert.equal(r.status, 302, ruta);
    assert.equal(r.destino, '/panel', ruta);
  }
});

prueba('despues de cerrar sesion, la cookie vieja ya no abre el panel', async () => {
  const cookie = await iniciarSesionPendiente();
  simularAutenticada(cookie);
  assert.equal((await pedir('GET', '/panel', { cookie })).status, 200);

  const salida = await pedir('POST', '/api/logout', { cuerpo: {}, cookie });
  assert.equal(salida.status, 200);

  const despues = await pedir('GET', '/panel', { cookie });
  assert.equal(despues.status, 302);
  assert.equal(despues.destino, '/login');
  assert.equal(despues.texto.includes('Panel Principal'), false);
});

prueba('ninguna pagina tiene JavaScript ni manejadores de eventos escritos en el HTML', () => {
  const paginas = fs.readdirSync(carpetaPublica).filter((nombre) => nombre.endsWith('.html')).sort();
  assert.deepEqual(paginas, ['login.html', 'panel.html', 'registro.html', 'verificar.html', 'vincular.html']);

  for (const pagina of paginas) {
    const html = fs.readFileSync(path.join(carpetaPublica, pagina), 'utf8');
    // Un <script> sin atributo src seria codigo escrito dentro de la pagina.
    assert.equal(/<script(?![^>]*\bsrc\s*=)/i.test(html), false, `${pagina}: tiene un script en linea`);
    // Atributos como onclick="..." tambien serian codigo en linea.
    assert.equal(/\son[a-z]+\s*=/i.test(html), false, `${pagina}: tiene un manejador de evento en linea`);
    assert.equal(/javascript:/i.test(html), false, `${pagina}: tiene un enlace javascript:`);
    assert.ok(html.includes('/js/app.js'), `${pagina}: debe cargar /js/app.js`);
    assert.ok(html.includes('/css/estilos.css'), `${pagina}: debe cargar /css/estilos.css`);
    assert.ok(html.includes('lang="es"'), `${pagina}: debe declarar el idioma`);
  }
});

prueba('app.js del navegador no usa almacenamiento del navegador ni innerHTML', () => {
  const js = fs.readFileSync(path.join(carpetaPublica, 'js', 'app.js'), 'utf8');
  const prohibidos = [
    [/localStorage\s*[.[]/, 'localStorage'],
    [/sessionStorage\s*[.[]/, 'sessionStorage'],
    [/document\.cookie/, 'document.cookie'],
    [/\.innerHTML/, 'innerHTML'],
    [/\.outerHTML/, 'outerHTML'],
    [/insertAdjacentHTML/, 'insertAdjacentHTML'],
    [/\beval\s*\(/, 'eval'],
    [/new Function\s*\(/, 'new Function'],
  ];
  for (const [patron, nombre] of prohibidos) {
    assert.equal(patron.test(js), false, `app.js usa ${nombre}`);
  }
  assert.ok(js.includes('textContent'), 'los mensajes deben mostrarse con textContent');
});

prueba('las cabeceras (CSP) hacen que el navegador bloquee scripts en linea', async () => {
  const r = await pedir('GET', '/login');
  const csp = r.cabeceras.get('content-security-policy');
  assert.ok(csp, 'falta la cabecera Content-Security-Policy');
  assert.match(csp, /script-src 'self'/);
  assert.match(csp, /script-src-attr 'none'/);
  assert.match(csp, /object-src 'none'/);
  assert.match(csp, /frame-ancestors 'self'/);
  assert.equal(r.cabeceras.get('x-content-type-options'), 'nosniff');
  assert.ok(r.cabeceras.get('x-frame-options'));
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
