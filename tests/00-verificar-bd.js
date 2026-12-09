// tests/00-verificar-bd.js
// Comprueba que la base de datos se creo bien. No modifica ningun dato.

const db = require('../src/db/database');

const tablas = db
  .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
  .all();
console.log('Tablas:', tablas.map((t) => t.name).join(', '));

console.log('\nColumnas de la tabla usuarios:');
for (const columna of db.pragma('table_info(usuarios)')) {
  console.log(` - ${columna.name} (${columna.type})`);
}

console.log('\nModo del diario:', db.pragma('journal_mode', { simple: true }));
console.log('Usuarios registrados:', db.prepare('SELECT COUNT(*) AS total FROM usuarios').get().total);

db.close();