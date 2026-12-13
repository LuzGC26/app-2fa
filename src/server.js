// src/server.js
// Arranca el servidor web y lo apaga ordenadamente.

const app = require('./app');
const db = require('./db/database');
const { validarConfiguracion } = require('./services/totp.service');

// Sin la clave que cifra los secretos TOTP no arrancamos: mejor un error claro que guardar
// secretos sin proteccion.
try {
  validarConfiguracion();
} catch (error) {
  console.error(error.message);
  process.exit(1);
}

const puerto = Number(process.env.PORT) || 3000;
// 127.0.0.1 = solo esta computadora puede conectarse.
const host = '127.0.0.1';

const servidor = app.listen(puerto, host);

servidor.on('listening', () => {
  console.log(`Servidor listo en http://localhost:${puerto}`);
  console.log('Para detenerlo presiona Ctrl + C');
});

servidor.on('error', (error) => {
  if (error.code === 'EADDRINUSE') {
    console.error(`El puerto ${puerto} ya esta en uso. Cierra el otro servidor o cambia PORT en .env`);
  } else {
    console.error('No se pudo iniciar el servidor:', error.message);
  }
  process.exit(1);
});

// Cierre ordenado: deja de aceptar peticiones y cierra la base de datos.
function apagar() {
  console.log('\nCerrando servidor...');
  servidor.close(() => {
    db.close();
    process.exit(0);
  });
  // Si algo queda colgado, se fuerza el cierre a los 5 segundos.
  setTimeout(() => process.exit(1), 5000).unref();
}

process.on('SIGINT', apagar); // Ctrl + C
process.on('SIGTERM', apagar);