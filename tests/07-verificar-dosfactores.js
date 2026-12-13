// Pruebas de la logica del segundo factor por usuario (Etapa 3, paso 3.3).
// Usa una base de datos TEMPORAL que se borra al terminar; no toca data/app.db.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { generateSync } = require('otplib');

// Configuracion SOLO para esta prueba (se define antes de cargar los servicios).
const nombreBD = `prueba-dosfactores-${process.pid}-${crypto.randomBytes(4).toString('hex')}.db`;
process.env.DB_PATH = path.join('data', nombreBD);
process.env.TOTP_CLAVE_CIFRADO = crypto.randomBytes(32).toString('hex');

const db = require('../src/db/database');
const usuarios = require('../src/services/usuarios.service');
const dos = require('../src/services/dosfactores.service');

const { RESULTADOS_2FA: R } = dos;
const { MAX_INTENTOS, BLOQUEO_MS } = usuarios;

const pruebas = [];
function prueba(nombre, fn) {
  pruebas.push({ nombre, fn });
}

// ---------- ayudas ----------

let contador = 0;
const insertar = db.prepare('INSERT INTO usuarios (usuario, password_hash, creado_en) VALUES (?, ?, ?)');
const leer = db.prepare('SELECT * FROM usuarios WHERE id = ?');

// Usuario de mentira (sin bcrypt, para que las pruebas sean rapidas).
function nuevoUsuario() {
  contador += 1;
  const nombre = `prueba${contador}`;
  const id = Number(insertar.run(nombre, 'hash-de-mentira', Date.now()).lastInsertRowid);
  return { id, nombre };
}

const secretoDe = (claveManual) => claveManual.replaceAll(' ', '');
const codigoEn = (secreto, ms) => generateSync({ secret: secreto, epoch: Math.floor(ms / 1000) });

// Crea un usuario con el 2FA ya ACTIVO. Devuelve su secreto y la hora usada.
async function usuarioConDosFactores() {
  const u = nuevoUsuario();
  const T = Date.now();
  const config = await dos.iniciarConfiguracion(u.id, T);
  const secreto = secretoDe(config.claveManual);
  const r = dos.confirmarConfiguracion(u.id, codigoEn(secreto, T), T);
  assert.equal(r.resultado, R.OK);
  return { ...u, secreto, T };
}

// Un codigo que sabemos incorrecto (distinto de los de los pasos cercanos).
function codigoMalo(secreto, ms) {
  const cercanos = [-60, -30, 0, 30, 60].map((d) => codigoEn(secreto, ms + d * 1000));
  for (let n = 0; n < 1000000; n += 1) {
    const candidato = String(n).padStart(6, '0');
    if (!cercanos.includes(candidato)) return candidato;
  }
  throw new Error('no se encontro un codigo malo');
}

// ---------- pruebas ----------

prueba('un usuario nuevo no tiene 2FA configurado ni activo; un id inexistente tampoco', () => {
  const u = nuevoUsuario();
  assert.deepEqual(dos.leerEstado(u.id), { existe: true, configurado: false, activo: false });
  assert.equal(dos.leerEstado(99999).existe, false);
  assert.equal(dos.verificarLogin(u.id, '123456').resultado, R.NO_CONFIGURADO);
  assert.equal(dos.confirmarConfiguracion(u.id, '123456').resultado, R.NO_CONFIGURADO);
  assert.equal(dos.verificarLogin(99999, '123456').resultado, R.NO_CONFIGURADO);
});

prueba('iniciarConfiguracion da QR y clave manual, y guarda el secreto CIFRADO sin activarlo', async () => {
  const u = nuevoUsuario();
  const config = await dos.iniciarConfiguracion(u.id);
  assert.equal(config.resultado, R.OK);
  assert.ok(config.qr.startsWith('data:image/png;base64,'));
  assert.match(config.claveManual, /^([A-Z2-7]{4} ){7}[A-Z2-7]{4}$/);
  const fila = leer.get(u.id);
  assert.ok(fila.totp_secret.startsWith('v1:'));
  assert.ok(!fila.totp_secret.includes(secretoDe(config.claveManual)));
  assert.equal(fila.totp_activo, 0);
  assert.deepEqual(dos.leerEstado(u.id), { existe: true, configurado: true, activo: false });
});

prueba('repetir la configuracion antes de confirmar reemplaza el secreto anterior', async () => {
  const u = nuevoUsuario();
  const T = Date.now();
  const a = await dos.iniciarConfiguracion(u.id, T);
  const b = await dos.iniciarConfiguracion(u.id, T);
  assert.notEqual(a.claveManual, b.claveManual);
  const codigoViejo = codigoEn(secretoDe(a.claveManual), T);
  assert.equal(dos.confirmarConfiguracion(u.id, codigoViejo, T).resultado, R.INCORRECTO);
  assert.equal(leer.get(u.id).totp_activo, 0);
});

prueba('confirmar con un codigo incorrecto NO activa el 2FA y cuenta el intento', async () => {
  const u = nuevoUsuario();
  const T = Date.now();
  const config = await dos.iniciarConfiguracion(u.id, T);
  const malo = codigoMalo(secretoDe(config.claveManual), T);
  const r = dos.confirmarConfiguracion(u.id, malo, T);
  assert.equal(r.resultado, R.INCORRECTO);
  assert.equal(r.intentosRestantes, MAX_INTENTOS - 1);
  const fila = leer.get(u.id);
  assert.equal(fila.totp_activo, 0);
  assert.equal(fila.intentos_codigo, 1);
});

prueba('confirmar con el primer codigo correcto ACTIVA el 2FA y guarda el paso usado', async () => {
  const u = nuevoUsuario();
  const T = Date.now();
  const config = await dos.iniciarConfiguracion(u.id, T);
  const r = dos.confirmarConfiguracion(u.id, codigoEn(secretoDe(config.claveManual), T), T);
  assert.equal(r.resultado, R.OK);
  const fila = leer.get(u.id);
  assert.equal(fila.totp_activo, 1);
  assert.equal(fila.totp_ultimo_paso, Math.floor(T / 1000 / 30));
  assert.equal(fila.intentos_codigo, 0);
});

prueba('con el 2FA activo no se puede volver a configurar ni cambiar el secreto', async () => {
  const u = await usuarioConDosFactores();
  const antes = leer.get(u.id).totp_secret;
  const r = await dos.iniciarConfiguracion(u.id, u.T);
  assert.equal(r.resultado, R.YA_ACTIVO);
  assert.equal(r.qr, undefined);
  assert.equal(r.claveManual, undefined);
  assert.equal(leer.get(u.id).totp_secret, antes);
  assert.equal(dos.confirmarConfiguracion(u.id, '123456', u.T).resultado, R.YA_ACTIVO);
});

prueba('verificarLogin acepta el codigo del siguiente intervalo', async () => {
  const u = await usuarioConDosFactores();
  const T2 = u.T + 30000;
  const r = dos.verificarLogin(u.id, codigoEn(u.secreto, T2), T2);
  assert.equal(r.resultado, R.OK);
  assert.equal(leer.get(u.id).totp_ultimo_paso, Math.floor(T2 / 1000 / 30));
});

prueba('un codigo ya usado se rechaza (reutilizacion), tambien el de un paso anterior', async () => {
  const u = await usuarioConDosFactores();
  const T2 = u.T + 30000;
  assert.equal(dos.verificarLogin(u.id, codigoEn(u.secreto, T2), T2).resultado, R.OK);
  assert.equal(dos.verificarLogin(u.id, codigoEn(u.secreto, T2), T2).resultado, R.INCORRECTO);
  assert.equal(dos.verificarLogin(u.id, codigoEn(u.secreto, u.T), T2).resultado, R.INCORRECTO);
});

prueba('un codigo expirado (de hace 90 s o mas) se rechaza', async () => {
  const u = await usuarioConDosFactores();
  const T2 = u.T + 120000;
  const viejo = codigoEn(u.secreto, T2 - 90000);
  assert.equal(dos.verificarLogin(u.id, viejo, T2).resultado, R.INCORRECTO);
});

prueba('un codigo con formato raro cuenta como intento fallido', async () => {
  const u = await usuarioConDosFactores();
  const T = u.T + 30000;
  for (const raro of ['', 'abcdef', '12345', null]) {
    assert.equal(dos.verificarLogin(u.id, raro, T).resultado, R.INCORRECTO);
  }
  assert.equal(leer.get(u.id).intentos_codigo, 4);
  // El quinto intento (aunque sea un numero en vez de texto) ya bloquea.
  assert.equal(dos.verificarLogin(u.id, 123456, T).resultado, R.DEMASIADOS_INTENTOS);
});

prueba('5 fallos bloquean la cuenta 15 minutos, incluso con el codigo correcto', async () => {
  const u = await usuarioConDosFactores();
  const T = u.T + 30000;
  const malo = codigoMalo(u.secreto, T);
  for (let n = 1; n < MAX_INTENTOS; n += 1) {
    const r = dos.verificarLogin(u.id, malo, T);
    assert.equal(r.resultado, R.INCORRECTO);
    assert.equal(r.intentosRestantes, MAX_INTENTOS - n);
  }
  assert.equal(dos.verificarLogin(u.id, malo, T).resultado, R.DEMASIADOS_INTENTOS);
  assert.equal(leer.get(u.id).bloqueado_hasta, T + BLOQUEO_MS);
  assert.equal(dos.verificarLogin(u.id, codigoEn(u.secreto, T), T).resultado, R.BLOQUEADA);
  assert.equal((await dos.iniciarConfiguracion(u.id, T)).resultado, R.BLOQUEADA);
});

prueba('el bloqueo termina a los 15 minutos', async () => {
  const u = await usuarioConDosFactores();
  const T = u.T + 30000;
  const malo = codigoMalo(u.secreto, T);
  for (let n = 0; n < MAX_INTENTOS; n += 1) dos.verificarLogin(u.id, malo, T);
  const casi = T + BLOQUEO_MS - 1;
  assert.equal(dos.verificarLogin(u.id, codigoEn(u.secreto, casi), casi).resultado, R.BLOQUEADA);
  const despues = T + BLOQUEO_MS + 1;
  assert.equal(dos.verificarLogin(u.id, codigoEn(u.secreto, despues), despues).resultado, R.OK);
  assert.equal(leer.get(u.id).bloqueado_hasta, null);
});

prueba('muchos intentos seguidos: solo 5 se evaluan, el resto ya encuentra la cuenta bloqueada', async () => {
  const u = await usuarioConDosFactores();
  const T = u.T + 30000;
  const malo = codigoMalo(u.secreto, T);
  const resultados = Array.from({ length: 12 }, () => dos.verificarLogin(u.id, malo, T).resultado);
  assert.equal(resultados.filter((x) => x === R.INCORRECTO).length, MAX_INTENTOS - 1);
  assert.equal(resultados.filter((x) => x === R.DEMASIADOS_INTENTOS).length, 1);
  assert.equal(resultados.filter((x) => x === R.BLOQUEADA).length, 12 - MAX_INTENTOS);
});

prueba('un acierto reinicia el contador de fallos', async () => {
  const u = await usuarioConDosFactores();
  const T = u.T + 30000;
  const malo = codigoMalo(u.secreto, T);
  for (let n = 0; n < MAX_INTENTOS - 1; n += 1) dos.verificarLogin(u.id, malo, T);
  assert.equal(leer.get(u.id).intentos_codigo, MAX_INTENTOS - 1);
  assert.equal(dos.verificarLogin(u.id, codigoEn(u.secreto, T), T).resultado, R.OK);
  assert.equal(leer.get(u.id).intentos_codigo, 0);
});

prueba('con la contrasena correcta NO se reinician los fallos de codigo, y un bloqueo por codigo bloquea el login', async () => {
  const creado = await usuarios.crearUsuario('conpassword', 'Prueba12345');
  assert.equal(creado.creado, true);
  const id = creado.usuario.id;
  const T = Date.now();
  const config = await dos.iniciarConfiguracion(id, T);
  const secreto = secretoDe(config.claveManual);
  assert.equal(dos.confirmarConfiguracion(id, codigoEn(secreto, T), T).resultado, R.OK);

  const T2 = T + 30000;
  const malo = codigoMalo(secreto, T2);
  for (let n = 0; n < MAX_INTENTOS - 1; n += 1) dos.verificarLogin(id, malo, T2);
  // Vuelve a entrar con la contrasena (primer factor correcto)...
  assert.equal((await usuarios.verificarCredenciales('conpassword', 'Prueba12345', T2)).resultado, 'OK');
  // ...y el contador de codigos sigue donde estaba.
  assert.equal(leer.get(id).intentos_codigo, MAX_INTENTOS - 1);
  // El siguiente fallo bloquea, y entonces ni la contrasena correcta deja entrar.
  assert.equal(dos.verificarLogin(id, malo, T2).resultado, R.DEMASIADOS_INTENTOS);
  assert.equal((await usuarios.verificarCredenciales('conpassword', 'Prueba12345', T2)).resultado, 'BLOQUEADA');
});

prueba('el secreto cifrado de un usuario no sirve si se copia a otro', async () => {
  const a = await usuarioConDosFactores();
  const b = await usuarioConDosFactores();
  const secretoA = leer.get(a.id).totp_secret;
  db.prepare('UPDATE usuarios SET totp_secret = ? WHERE id = ?').run(secretoA, b.id);
  assert.throws(() => dos.verificarLogin(b.id, codigoEn(a.secreto, b.T + 30000), b.T + 30000), /No se pudo descifrar/);
});

// ---------- ejecutor ----------

function borrarBaseTemporal() {
  try {
    db.close();
  } catch {
    // ya estaba cerrada
  }
  const base = path.resolve(__dirname, '..', 'data', nombreBD);
  for (const sufijo of ['', '-wal', '-shm']) {
    fs.rmSync(base + sufijo, { force: true });
  }
}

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
        return;
      }
    }
    console.log(`\nTodas las pruebas pasaron (${n}).`);
  } finally {
    borrarBaseTemporal();
  }
})();