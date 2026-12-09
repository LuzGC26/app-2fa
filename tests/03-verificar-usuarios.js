// tests/03-verificar-usuarios.js
// Prueba la validacion de datos y la logica de usuarios (hash, intentos fallidos y bloqueo).
// Usa una base de datos TEMPORAL que se borra al terminar: no toca data/app.db.

const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');

// Esto debe ir ANTES de importar la base de datos.
const rutaTemporal = `data/prueba-usuarios-${process.pid}.db`;
process.env.DB_PATH = rutaTemporal;

const db = require('../src/db/database');
const { validarUsuario, validarPassword } = require('../src/services/validacion');
const usuarios = require('../src/services/usuarios.service');

const { RESULTADOS } = usuarios;

const pruebas = [];
function prueba(nombre, fn) {
  pruebas.push({ nombre, fn });
}

const filaDe = (nombre) => db.prepare('SELECT * FROM usuarios WHERE usuario = ?').get(nombre);
const MINUTOS = 60 * 1000;

prueba('validarUsuario acepta nombres validos y rechaza los invalidos', () => {
  assert.equal(validarUsuario('ana_01'), null);
  assert.equal(validarUsuario('a.b-c'), null);
  assert.ok(validarUsuario('ab')); // muy corto
  assert.ok(validarUsuario('a'.repeat(21))); // muy largo
  assert.ok(validarUsuario('ana lopez')); // tiene un espacio
  assert.ok(validarUsuario("ana'; DROP TABLE usuarios;--")); // caracteres peligrosos
  assert.ok(validarUsuario(''));
  assert.ok(validarUsuario(undefined));
  assert.ok(validarUsuario({ $ne: 1 })); // un objeto, no un texto
});

prueba('validarPassword aplica las reglas de contrasena', () => {
  assert.equal(validarPassword('Secreta123', 'ana'), null);
  assert.equal(validarPassword('Contraseña1', 'ana'), null); // acepta ñ y acentos
  assert.ok(validarPassword('abc12', 'ana')); // muy corta
  assert.ok(validarPassword('sololetrasss', 'ana')); // sin numeros
  assert.ok(validarPassword('1234567890', 'ana')); // sin letras
  assert.ok(validarPassword('a1'.repeat(40), 'ana')); // 80 caracteres: mas de 72
  assert.ok(validarPassword('ana12345', 'ANA12345')); // igual al usuario
  assert.ok(validarPassword(12345678, 'ana')); // un numero, no un texto
  assert.ok(validarPassword(undefined, 'ana'));
});

prueba('crearUsuario guarda un hash bcrypt, nunca la contrasena', async () => {
  const r = await usuarios.crearUsuario('ana', 'Secreta123');
  assert.equal(r.creado, true);
  const fila = filaDe('ana');
  assert.notEqual(fila.password_hash, 'Secreta123');
  assert.match(fila.password_hash, /^\$2[aby]\$12\$/); // formato bcrypt, costo 12
  assert.equal(fila.password_hash.length, 60);
  assert.equal(fila.intentos_fallidos, 0);
  assert.equal(fila.bloqueado_hasta, null);
});

prueba('dos usuarios con la misma contrasena tienen hashes distintos', async () => {
  await usuarios.crearUsuario('beto', 'Secreta123');
  assert.notEqual(filaDe('ana').password_hash, filaDe('beto').password_hash);
});

prueba('no permite un usuario repetido (ignora mayusculas)', async () => {
  const r = await usuarios.crearUsuario('ANA', 'OtraClave456');
  assert.equal(r.creado, false);
  assert.equal(r.motivo, 'USUARIO_EXISTE');
  const total = db.prepare("SELECT COUNT(*) AS n FROM usuarios WHERE usuario = 'ana'").get().n;
  assert.equal(total, 1);
});

prueba('contrasena correcta -> OK (tambien si cambian las mayusculas del usuario)', async () => {
  let r = await usuarios.verificarCredenciales('ana', 'Secreta123');
  assert.equal(r.resultado, RESULTADOS.OK);
  assert.equal(r.usuario.usuario, 'ana');
  r = await usuarios.verificarCredenciales('ANA', 'Secreta123');
  assert.equal(r.resultado, RESULTADOS.OK);
  assert.equal(r.usuario.usuario, 'ana'); // se devuelve el nombre como fue registrado
});

prueba('contrasena incorrecta y usuario inexistente dan el mismo resultado', async () => {
  const mala = await usuarios.verificarCredenciales('ana', 'Incorrecta999');
  const fantasma = await usuarios.verificarCredenciales('fantasma', 'Incorrecta999');
  assert.equal(mala.resultado, RESULTADOS.INCORRECTAS);
  assert.equal(fantasma.resultado, RESULTADOS.INCORRECTAS);
});

prueba('5 intentos fallidos bloquean la cuenta, incluso con la contrasena correcta', async () => {
  await usuarios.crearUsuario('carla', 'Secreta123');
  for (let i = 1; i <= 4; i += 1) {
    const r = await usuarios.verificarCredenciales('carla', 'Mala12345');
    assert.equal(r.resultado, RESULTADOS.INCORRECTAS, `intento ${i}`);
  }
  const quinto = await usuarios.verificarCredenciales('carla', 'Mala12345');
  assert.equal(quinto.resultado, RESULTADOS.DEMASIADOS_INTENTOS);

  const conCorrecta = await usuarios.verificarCredenciales('carla', 'Secreta123');
  assert.equal(conCorrecta.resultado, RESULTADOS.BLOQUEADA);
  assert.ok(filaDe('carla').bloqueado_hasta > Date.now());
});

prueba('el bloqueo termina a los 15 minutos', async () => {
  // Todavia bloqueada a los 14 minutos...
  const antes = await usuarios.verificarCredenciales('carla', 'Secreta123', Date.now() + 14 * MINUTOS);
  assert.equal(antes.resultado, RESULTADOS.BLOQUEADA);
  // ...y libre a los 16.
  const despues = await usuarios.verificarCredenciales('carla', 'Secreta123', Date.now() + 16 * MINUTOS);
  assert.equal(despues.resultado, RESULTADOS.OK);
  const fila = filaDe('carla');
  assert.equal(fila.bloqueado_hasta, null);
  assert.equal(fila.intentos_fallidos, 0);
});

prueba('un inicio de sesion correcto reinicia el contador de fallos', async () => {
  await usuarios.crearUsuario('dani', 'Secreta123');
  for (let i = 1; i <= 3; i += 1) {
    const r = await usuarios.verificarCredenciales('dani', 'Mala12345');
    assert.equal(r.resultado, RESULTADOS.INCORRECTAS);
  }
  const ok = await usuarios.verificarCredenciales('dani', 'Secreta123');
  assert.equal(ok.resultado, RESULTADOS.OK);
  // Si el contador NO se hubiera reiniciado, el 2.o fallo de estos ya bloquearia la cuenta.
  for (let i = 1; i <= 4; i += 1) {
    const r = await usuarios.verificarCredenciales('dani', 'Mala12345');
    assert.equal(r.resultado, RESULTADOS.INCORRECTAS);
  }
  assert.equal(filaDe('dani').bloqueado_hasta, null);
});

prueba('intentos en paralelo no superan el limite de 5', async () => {
  await usuarios.crearUsuario('eva', 'Secreta123');
  // 10 peticiones al MISMO tiempo, todas con contrasena incorrecta.
  const resultados = await Promise.all(
    Array.from({ length: 10 }, () => usuarios.verificarCredenciales('eva', 'Mala12345'))
  );
  const cuenta = (tipo) => resultados.filter((r) => r.resultado === tipo).length;
  assert.equal(cuenta(RESULTADOS.INCORRECTAS), 4);
  assert.equal(cuenta(RESULTADOS.DEMASIADOS_INTENTOS), 1);
  assert.equal(cuenta(RESULTADOS.BLOQUEADA), 5); // solo 5 alcanzaron a comparar
});

prueba('el hash nunca se devuelve en los resultados', async () => {
  const r = await usuarios.verificarCredenciales('beto', 'Secreta123');
  assert.equal(r.resultado, RESULTADOS.OK);
  assert.deepEqual(Object.keys(r.usuario).sort(), ['id', 'usuario']);
  const creado = await usuarios.crearUsuario('fabi', 'Secreta123');
  assert.deepEqual(Object.keys(creado.usuario).sort(), ['id', 'usuario']);
});

(async () => {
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
    // Cierra y borra la base de datos temporal.
    db.close();
    for (const sufijo of ['', '-wal', '-shm']) {
      fs.rmSync(path.resolve(__dirname, '..', rutaTemporal + sufijo), { force: true });
    }
  }
})();