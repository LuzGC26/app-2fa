// src/services/usuarios.service.js
// Logica de usuarios: crear cuentas, verificar contrasenas y bloquear tras demasiados fallos.
// No sabe nada de peticiones web: solo habla con la base de datos.

const bcrypt = require('bcrypt');
const db = require('../db/database');

const COSTO_BCRYPT = 12; // cada +1 duplica el tiempo del calculo
const MAX_INTENTOS = 5; // fallos permitidos antes de bloquear
const BLOQUEO_MS = 15 * 60 * 1000; // 15 minutos

const RESULTADOS = Object.freeze({
  OK: 'OK',
  INCORRECTAS: 'INCORRECTAS', // usuario o contrasena incorrectos
  BLOQUEADA: 'BLOQUEADA', // la cuenta ya estaba bloqueada
  DEMASIADOS_INTENTOS: 'DEMASIADOS_INTENTOS', // este fallo acaba de bloquear la cuenta
});

// Hash "de mentira". Si el usuario no existe, igual hacemos una comparacion con este hash
// para que la respuesta tarde lo mismo y no se pueda adivinar que usuarios existen.
const HASH_FALSO = bcrypt.hashSync('contrasena-falsa-para-igualar-tiempos', COSTO_BCRYPT);

// Consultas preparadas: los "?" se llenan aparte, asi no existe la inyeccion SQL.
// La columna "usuario" ignora mayusculas (COLLATE NOCASE), por eso "Ana" y "ana" coinciden.
const sentencias = {
  porNombre: db.prepare('SELECT * FROM usuarios WHERE usuario = ?'),
  crear: db.prepare('INSERT INTO usuarios (usuario, password_hash, creado_en) VALUES (?, ?, ?)'),
  sumarIntento: db.prepare('UPDATE usuarios SET intentos_fallidos = intentos_fallidos + 1 WHERE id = ?'),
  leerIntentos: db.prepare('SELECT intentos_fallidos FROM usuarios WHERE id = ?'),
  bloquear: db.prepare('UPDATE usuarios SET intentos_fallidos = 0, bloqueado_hasta = ? WHERE id = ?'),
  limpiar: db.prepare('UPDATE usuarios SET intentos_fallidos = 0, bloqueado_hasta = NULL WHERE id = ?'),
};

// Crea una cuenta. Guarda el HASH de la contrasena, nunca la contrasena.
async function crearUsuario(nombre, password) {
  if (sentencias.porNombre.get(nombre)) {
    return { creado: false, motivo: 'USUARIO_EXISTE' };
  }
  const hash = await bcrypt.hash(password, COSTO_BCRYPT);
  try {
    const info = sentencias.crear.run(nombre, hash, Date.now());
    return { creado: true, usuario: { id: Number(info.lastInsertRowid), usuario: nombre } };
  } catch (error) {
    // Por si dos registros del mismo nombre llegan casi al mismo tiempo.
    if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return { creado: false, motivo: 'USUARIO_EXISTE' };
    }
    throw error;
  }
}

// Verifica usuario y contrasena (primer factor).
// "ahora" se puede pasar para simular el paso del tiempo en las pruebas.
async function verificarCredenciales(nombre, password, ahora = Date.now()) {
  const usuario = sentencias.porNombre.get(nombre);

  // Usuario inexistente: comparamos igual contra un hash falso (mismo tiempo de respuesta).
  if (!usuario) {
    await bcrypt.compare(password, HASH_FALSO);
    return { resultado: RESULTADOS.INCORRECTAS };
  }

  // Cuenta bloqueada: ni siquiera se mira la contrasena.
  if (usuario.bloqueado_hasta && usuario.bloqueado_hasta > ahora) {
    return { resultado: RESULTADOS.BLOQUEADA };
  }

  // El bloqueo ya vencio: se limpia y se empieza de cero.
  if (usuario.bloqueado_hasta) {
    sentencias.limpiar.run(usuario.id);
  }

  // Se cuenta el intento ANTES de comparar. Asi, aunque lleguen muchas peticiones al mismo
  // tiempo, solo MAX_INTENTOS alcanzan a pasar. (Todo esto es sincrono: no hay "await" aqui.)
  sentencias.sumarIntento.run(usuario.id);
  const intentos = sentencias.leerIntentos.get(usuario.id).intentos_fallidos;
  if (intentos >= MAX_INTENTOS) {
    sentencias.bloquear.run(ahora + BLOQUEO_MS, usuario.id);
  }

  const coincide = await bcrypt.compare(password, usuario.password_hash);

  if (coincide) {
    // Contrasena correcta: se reinicia el contador y se quita cualquier bloqueo.
    sentencias.limpiar.run(usuario.id);
    return { resultado: RESULTADOS.OK, usuario: { id: usuario.id, usuario: usuario.usuario } };
  }

  return {
    resultado: intentos >= MAX_INTENTOS ? RESULTADOS.DEMASIADOS_INTENTOS : RESULTADOS.INCORRECTAS,
  };
}

module.exports = { crearUsuario, verificarCredenciales, RESULTADOS, MAX_INTENTOS, BLOQUEO_MS };