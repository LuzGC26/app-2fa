// src/services/validacion.js
// Reglas para los datos que escribe el usuario.
// Cada funcion devuelve null si el dato es valido, o un texto con el motivo si no lo es.

const USUARIO_MIN = 3;
const USUARIO_MAX = 20;
const PASSWORD_MIN = 8;
// bcrypt solo lee los primeros 72 bytes de una contrasena; mas alla se ignora.
const PASSWORD_MAX_BYTES = 72;

function validarUsuario(usuario) {
  // typeof comprueba que sea un TEXTO (y no un objeto, un numero, etc.).
  if (typeof usuario !== 'string' || usuario.length === 0) {
    return 'El usuario es obligatorio';
  }
  if (usuario.length < USUARIO_MIN || usuario.length > USUARIO_MAX) {
    return `El usuario debe tener entre ${USUARIO_MIN} y ${USUARIO_MAX} caracteres`;
  }
  if (!/^[A-Za-z0-9._-]+$/.test(usuario)) {
    return 'El usuario solo puede tener letras sin acentos, números, punto, guion y guion bajo';
  }
  return null;
}

function validarPassword(password, usuario) {
  if (typeof password !== 'string' || password.length === 0) {
    return 'La contraseña es obligatoria';
  }
  if (password.length < PASSWORD_MIN) {
    return `La contraseña debe tener al menos ${PASSWORD_MIN} caracteres`;
  }
  if (Buffer.byteLength(password, 'utf8') > PASSWORD_MAX_BYTES) {
    return 'La contraseña es demasiado larga (máximo 72 caracteres)';
  }
  // \p{L} = cualquier letra (incluye acentos y la ñ); [0-9] = un digito.
  if (!/\p{L}/u.test(password) || !/[0-9]/.test(password)) {
    return 'La contraseña debe incluir letras y números';
  }
  if (typeof usuario === 'string' && password.toLowerCase() === usuario.toLowerCase()) {
    return 'La contraseña no puede ser igual al usuario';
  }
  return null;
}

module.exports = { validarUsuario, validarPassword, PASSWORD_MAX_BYTES };