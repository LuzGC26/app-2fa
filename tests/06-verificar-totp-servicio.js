// Pruebas del servicio TOTP (Etapa 3, paso 3.2).
// No usa la base de datos ni el servidor: solo src/services/totp.service.js.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { generateSync } = require('otplib');

// Clave de cifrado SOLO para esta prueba (no es la de tu .env).
process.env.TOTP_CLAVE_CIFRADO = crypto.randomBytes(32).toString('hex');

const totp = require('../src/services/totp.service');

const pruebas = [];
function prueba(nombre, fn) {
  pruebas.push({ nombre, fn });
}

const ahora = () => Math.floor(Date.now() / 1000);

// Crea un usuario de mentira con su secreto ya cifrado.
function usuarioDePrueba(id = 7) {
  const secreto = totp.generarSecreto();
  const contexto = `usuario:${id}`;
  return { secreto, contexto, secretoCifrado: totp.cifrarSecreto(secreto, contexto) };
}

prueba('validarConfiguracion acepta una clave buena y rechaza clave ausente, corta o no hex', () => {
  const original = process.env.TOTP_CLAVE_CIFRADO;
  try {
    assert.doesNotThrow(() => totp.validarConfiguracion());
    delete process.env.TOTP_CLAVE_CIFRADO;
    assert.throws(() => totp.validarConfiguracion(), /TOTP_CLAVE_CIFRADO/);
    process.env.TOTP_CLAVE_CIFRADO = 'abc123';
    assert.throws(() => totp.validarConfiguracion(), /TOTP_CLAVE_CIFRADO/);
    process.env.TOTP_CLAVE_CIFRADO = 'z'.repeat(64);
    assert.throws(() => totp.validarConfiguracion(), /TOTP_CLAVE_CIFRADO/);
  } finally {
    process.env.TOTP_CLAVE_CIFRADO = original;
  }
});

prueba('cifrar y descifrar devuelve el mismo secreto, y el texto guardado no lo contiene', () => {
  const { secreto, contexto, secretoCifrado } = usuarioDePrueba();
  assert.ok(secretoCifrado.startsWith('v1:'));
  assert.ok(!secretoCifrado.includes(secreto));
  assert.equal(totp.descifrarSecreto(secretoCifrado, contexto), secreto);
});

prueba('cifrar dos veces el mismo secreto da textos distintos (IV aleatorio)', () => {
  const secreto = totp.generarSecreto();
  const a = totp.cifrarSecreto(secreto, 'usuario:1');
  const b = totp.cifrarSecreto(secreto, 'usuario:1');
  assert.notEqual(a, b);
});

prueba('descifrar con el contexto de otro usuario falla', () => {
  const { secretoCifrado } = usuarioDePrueba(7);
  assert.throws(() => totp.descifrarSecreto(secretoCifrado, 'usuario:8'), /No se pudo descifrar/);
});

prueba('un texto cifrado alterado se rechaza', () => {
  const { contexto, secretoCifrado } = usuarioDePrueba();
  const partes = secretoCifrado.split(':');
  const bytes = Buffer.from(partes[3], 'base64');
  bytes[0] ^= 0xff;
  partes[3] = bytes.toString('base64');
  assert.throws(() => totp.descifrarSecreto(partes.join(':'), contexto), /No se pudo descifrar/);
  assert.throws(() => totp.descifrarSecreto('basura', contexto), /No se pudo descifrar/);
});

prueba('descifrar con otra clave falla', () => {
  const { contexto, secretoCifrado } = usuarioDePrueba();
  const original = process.env.TOTP_CLAVE_CIFRADO;
  try {
    process.env.TOTP_CLAVE_CIFRADO = crypto.randomBytes(32).toString('hex');
    assert.throws(() => totp.descifrarSecreto(secretoCifrado, contexto), /No se pudo descifrar/);
  } finally {
    process.env.TOTP_CLAVE_CIFRADO = original;
  }
});

prueba('generarSecreto crea secretos Base32 de 32 caracteres, distintos cada vez', () => {
  const a = totp.generarSecreto();
  const b = totp.generarSecreto();
  assert.match(a, /^[A-Z2-7]{32}$/);
  assert.notEqual(a, b);
});

prueba('construirUri y formatearClaveManual', () => {
  const secreto = totp.generarSecreto();
  const uri = totp.construirUri('usuario.1', secreto);
  assert.ok(uri.startsWith('otpauth://totp/'));
  assert.ok(uri.includes('issuer=App2FA'));
  assert.ok(uri.includes(`secret=${secreto}`));
  assert.ok(uri.includes('usuario.1'));
  const manual = totp.formatearClaveManual(secreto);
  assert.match(manual, /^([A-Z2-7]{4} ){7}[A-Z2-7]{4}$/);
  assert.equal(manual.replaceAll(' ', ''), secreto);
});

prueba('generarQr devuelve una imagen PNG en texto', async () => {
  const imagen = await totp.generarQr(totp.construirUri('usuario1', totp.generarSecreto()));
  assert.ok(imagen.startsWith('data:image/png;base64,'));
  assert.ok(imagen.length > 500);
});

prueba('verificarCodigo acepta el codigo actual y devuelve el paso', () => {
  const u = usuarioDePrueba();
  const t = ahora();
  const codigo = generateSync({ secret: u.secreto, epoch: t });
  const r = totp.verificarCodigo({ ...u, codigo, ahora: t });
  assert.equal(r.valido, true);
  assert.equal(r.paso, Math.floor(t / 30));
});

prueba('verificarCodigo acepta el codigo con espacios en medio', () => {
  const u = usuarioDePrueba();
  const t = ahora();
  const codigo = generateSync({ secret: u.secreto, epoch: t });
  const conEspacio = `${codigo.slice(0, 3)} ${codigo.slice(3)}`;
  assert.equal(totp.verificarCodigo({ ...u, codigo: conEspacio, ahora: t }).valido, true);
});

prueba('verificarCodigo rechaza codigos incorrectos y entradas con formato raro (sin lanzar error)', () => {
  const u = usuarioDePrueba();
  const t = ahora();
  const bueno = generateSync({ secret: u.secreto, epoch: t });
  const malo = bueno === '000000' ? '111111' : '000000';
  assert.equal(totp.verificarCodigo({ ...u, codigo: malo, ahora: t }).valido, false);
  for (const raro of ['', '12345', '1234567', 'abcdef', '12345a', null, undefined, 123456, {}, ['123456']]) {
    assert.equal(totp.verificarCodigo({ ...u, codigo: raro, ahora: t }).valido, false);
  }
});

prueba('un codigo ya aceptado no se puede reutilizar (ultimoPaso)', () => {
  const u = usuarioDePrueba();
  const t = ahora();
  const codigo = generateSync({ secret: u.secreto, epoch: t });
  const primero = totp.verificarCodigo({ ...u, codigo, ahora: t });
  assert.equal(primero.valido, true);
  const repetido = totp.verificarCodigo({ ...u, codigo, ultimoPaso: primero.paso, ahora: t });
  assert.equal(repetido.valido, false);
});

prueba('con ultimoPaso se rechazan tambien los codigos de pasos anteriores, y se acepta el siguiente', () => {
  const u = usuarioDePrueba();
  const t = ahora();
  const pasoActual = Math.floor(t / 30);
  const anterior = generateSync({ secret: u.secreto, epoch: t - 30 });
  const siguiente = generateSync({ secret: u.secreto, epoch: t + 30 });
  assert.equal(totp.verificarCodigo({ ...u, codigo: anterior, ultimoPaso: pasoActual, ahora: t }).valido, false);
  const r = totp.verificarCodigo({ ...u, codigo: siguiente, ultimoPaso: pasoActual, ahora: t });
  assert.equal(r.valido, true);
  assert.equal(r.paso, pasoActual + 1);
});

prueba('expiracion: acepta +-30 s de desfase y rechaza 60 s o 90 s', () => {
  const u = usuarioDePrueba();
  const t = ahora();
  for (const desfase of [-30, 30]) {
    const codigo = generateSync({ secret: u.secreto, epoch: t + desfase });
    assert.equal(totp.verificarCodigo({ ...u, codigo, ahora: t }).valido, true, `desfase ${desfase}`);
  }
  for (const desfase of [-60, -90, 60, 90]) {
    const codigo = generateSync({ secret: u.secreto, epoch: t + desfase });
    assert.equal(totp.verificarCodigo({ ...u, codigo, ahora: t }).valido, false, `desfase ${desfase}`);
  }
});

prueba('el codigo de un usuario no sirve para otro', () => {
  const a = usuarioDePrueba(1);
  const b = usuarioDePrueba(2);
  const t = ahora();
  const codigoDeA = generateSync({ secret: a.secreto, epoch: t });
  assert.equal(totp.verificarCodigo({ ...b, codigo: codigoDeA, ahora: t }).valido, false);
});

prueba('si el secreto guardado esta danado, verificarCodigo falla con error (no acepta)', () => {
  const u = usuarioDePrueba();
  assert.throws(
    () => totp.verificarCodigo({ ...u, secretoCifrado: 'v1:malo:malo:malo', codigo: '123456' }),
    /No se pudo descifrar/,
  );
});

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