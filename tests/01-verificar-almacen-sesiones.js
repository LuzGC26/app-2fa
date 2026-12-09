// tests/01-verificar-almacen-sesiones.js
// Prueba que el almacen guarda, lee, renueva y borra sesiones, y que ignora las vencidas.
// Usa sesiones de prueba (su identificador empieza con "prueba-") y las borra al terminar.

const assert = require('node:assert/strict');
const { promisify } = require('node:util');
const db = require('../src/db/database');
const AlmacenSesiones = require('../src/db/almacen-sesiones');

async function main() {
  const almacen = new AlmacenSesiones(db);

  // promisify convierte las funciones con "cb" en funciones que se pueden usar con await.
  const guardar = promisify(almacen.set.bind(almacen));
  const obtener = promisify(almacen.get.bind(almacen));
  const renovar = promisify(almacen.touch.bind(almacen));
  const destruir = promisify(almacen.destroy.bind(almacen));

  const enMs = (ms) => new Date(Date.now() + ms).toISOString();
  const filaDe = (sid) => db.prepare('SELECT * FROM sesiones WHERE sid = ?').get(sid);

  const sid = 'prueba-' + Date.now();
  const sidVencida = sid + '-vencida';

  try {
    // 1. Guardar y recuperar una sesion.
    await guardar(sid, { cookie: { expires: enMs(60000) }, estado: 'PENDIENTE_2FA', usuarioId: 1 });
    const s1 = await obtener(sid);
    assert.equal(s1.estado, 'PENDIENTE_2FA');
    assert.equal(s1.usuarioId, 1);
    console.log('OK 1: guarda y recupera una sesion');

    // 2. Actualizar la misma sesion no crea una fila nueva.
    await guardar(sid, { cookie: { expires: enMs(60000) }, estado: 'AUTENTICADA', usuarioId: 1 });
    const s2 = await obtener(sid);
    assert.equal(s2.estado, 'AUTENTICADA');
    const total = db.prepare('SELECT COUNT(*) AS n FROM sesiones WHERE sid = ?').get(sid).n;
    assert.equal(total, 1);
    console.log('OK 2: actualiza una sesion existente');

    // 3. touch alarga el vencimiento.
    await renovar(sid, { cookie: { expires: enMs(120000) } });
    assert.ok(filaDe(sid).expira > Date.now() + 100000);
    console.log('OK 3: touch renueva la expiracion');

    // 4. Una sesion vencida no se devuelve.
    await guardar(sidVencida, { cookie: { expires: enMs(-1000) }, estado: 'PENDIENTE_2FA' });
    assert.equal(await obtener(sidVencida), null);
    console.log('OK 4: una sesion vencida no se devuelve');

    // 5. destroy borra la sesion.
    await destruir(sid);
    assert.equal(await obtener(sid), null);
    assert.equal(filaDe(sid), undefined);
    console.log('OK 5: destroy borra la sesion');

    // 6. limpiar elimina las vencidas de la tabla.
    assert.ok(filaDe(sidVencida));
    almacen.limpiar();
    assert.equal(filaDe(sidVencida), undefined);
    console.log('OK 6: limpiar elimina las sesiones vencidas');

    console.log('\nTodas las pruebas del almacen pasaron.');
  } finally {
    // Pase lo que pase, borra las sesiones de prueba y cierra la base.
    db.prepare("DELETE FROM sesiones WHERE sid LIKE 'prueba-%'").run();
    db.close();
  }
}

main().catch((error) => {
  console.error('FALLO:', error.message);
  process.exitCode = 1;
});