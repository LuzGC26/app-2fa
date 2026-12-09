// tests/ejecutar-todo.js
// Ejecuta TODAS las pruebas (los archivos tests/NN-*.js) en orden, muestra el resultado
// y guarda un informe en docs/etapa-2/resultado-pruebas.txt.
// Se usa con:  npm test

const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const raiz = path.resolve(__dirname, '..');
const archivos = fs
  .readdirSync(__dirname)
  .filter((nombre) => /^\d{2}-.+\.js$/.test(nombre))
  .sort();

const informe = [];
const resumen = [];

// Escribe en pantalla y tambien en el informe.
function escribir(texto = '') {
  console.log(texto);
  informe.push(texto);
}

const linea = '='.repeat(70);

escribir('INFORME DE PRUEBAS - ETAPA 2 (PRIMER FACTOR)');
escribir(`Fecha: ${new Date().toLocaleString('es-MX', { timeZone: 'America/Mexico_City' })}`);
escribir(`Node.js: ${process.version}`);
escribir(`Archivos de prueba: ${archivos.length}`);

for (const archivo of archivos) {
  escribir('');
  escribir(linea);
  escribir(`Ejecutando ${archivo} ...`);

  const inicio = Date.now();
  const resultado = spawnSync(process.execPath, ['--env-file=.env', path.join('tests', archivo)], {
    cwd: raiz,
    encoding: 'utf8',
  });
  const segundos = ((Date.now() - inicio) / 1000).toFixed(1);

  const salida = `${resultado.stdout || ''}${resultado.stderr || ''}`.trimEnd();
  if (salida) {
    escribir(salida);
  }

  const paso = resultado.status === 0;
  resumen.push({ archivo, paso, segundos });
  escribir(paso ? `-> PASO (${segundos} s)` : `-> FALLO (codigo de salida ${resultado.status}, ${segundos} s)`);
}

escribir('');
escribir(linea);
escribir('RESUMEN');
for (const { archivo, paso, segundos } of resumen) {
  escribir(`${paso ? 'PASO ' : 'FALLO'}  ${archivo}  (${segundos} s)`);
}

const fallos = resumen.filter((r) => !r.paso).length;
escribir('');
escribir(fallos === 0 ? `Todas las pruebas pasaron (${resumen.length} archivos).` : `${fallos} archivo(s) con fallos.`);

const carpetaInforme = path.join(raiz, 'docs', 'etapa-2');
fs.mkdirSync(carpetaInforme, { recursive: true });
fs.writeFileSync(path.join(carpetaInforme, 'resultado-pruebas.txt'), informe.join('\n') + '\n', 'utf8');
console.log('\nInforme guardado en docs/etapa-2/resultado-pruebas.txt');

process.exitCode = fallos === 0 ? 0 : 1;