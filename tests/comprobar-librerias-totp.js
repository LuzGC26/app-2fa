// Comprobacion rapida de las librerias del segundo factor (Etapa 3, paso 3.1).
// No toca la base de datos ni el servidor: solo prueba otplib y qrcode.
const assert = require('node:assert/strict');
const { generateSecret, generateSync, verifySync, generateURI } = require('otplib');
const QRCode = require('qrcode');

const pruebas = [];
function prueba(nombre, fn) {
  pruebas.push({ nombre, fn });
}

prueba('generateSecret crea un secreto Base32 de 32 caracteres', () => {
  const secreto = generateSecret();
  assert.equal(secreto.length, 32);
  assert.match(secreto, /^[A-Z2-7]+$/);
  assert.notEqual(secreto, generateSecret());
});

prueba('generateSync crea un codigo de 6 digitos', () => {
  const secreto = generateSecret();
  assert.match(generateSync({ secret: secreto }), /^\d{6}$/);
});

prueba('verifySync acepta el codigo recien generado', () => {
  const secreto = generateSecret();
  const codigo = generateSync({ secret: secreto });
  const resultado = verifySync({ secret: secreto, token: codigo });
  assert.equal(resultado.valid, true);
  assert.equal(typeof resultado.timeStep, 'number');
});

prueba('verifySync rechaza un codigo incorrecto', () => {
  const secreto = generateSecret();
  const codigo = generateSync({ secret: secreto });
  const malo = codigo === '000000' ? '111111' : '000000';
  assert.equal(verifySync({ secret: secreto, token: malo }).valid, false);
});

prueba('afterTimeStep rechaza un codigo que ya se uso', () => {
  const secreto = generateSecret();
  const codigo = generateSync({ secret: secreto });
  const primero = verifySync({ secret: secreto, token: codigo });
  assert.equal(primero.valid, true);
  const repetido = verifySync({
    secret: secreto,
    token: codigo,
    afterTimeStep: primero.timeStep,
  });
  assert.equal(repetido.valid, false);
});

prueba('la tolerancia acepta 30 s de atraso y rechaza 90 s', () => {
  const secreto = generateSecret();
  const ahora = Math.floor(Date.now() / 1000);
  const codigoReciente = generateSync({ secret: secreto, epoch: ahora - 30 });
  const codigoViejo = generateSync({ secret: secreto, epoch: ahora - 90 });
  const opciones = { secret: secreto, epochTolerance: [30, 0] };
  assert.equal(verifySync({ ...opciones, token: codigoReciente }).valid, true);
  assert.equal(verifySync({ ...opciones, token: codigoViejo }).valid, false);
});

prueba('generateURI crea una direccion otpauth:// para la app', () => {
  const secreto = generateSecret();
  const uri = generateURI({ issuer: 'App2FA', label: 'usuario1', secret: secreto });
  assert.ok(uri.startsWith('otpauth://totp/'));
  assert.ok(uri.includes('issuer=App2FA'));
  assert.ok(uri.includes(`secret=${secreto}`));
});

prueba('qrcode crea una imagen PNG', async () => {
  const imagen = await QRCode.toDataURL('otpauth://totp/App2FA:prueba?secret=ABCDEFGH');
  assert.ok(imagen.startsWith('data:image/png;base64,'));
  assert.ok(imagen.length > 500);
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
  console.log(`\nLas librerias del segundo factor funcionan (${n} pruebas).`);
})();