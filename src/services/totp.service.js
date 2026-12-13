// Servicio del segundo factor (TOTP). Etapa 3, paso 3.2.
//
// Reune todo lo "criptografico" en un solo archivo para que el resto del
// proyecto no tenga que saber como funciona:
//   - Crear el secreto y la direccion otpauth:// del codigo QR.
//   - Cifrar y descifrar el secreto antes de guardarlo en la base (AES-256-GCM).
//   - Verificar un codigo de 6 digitos con tolerancia de tiempo limitada y
//     sin permitir reutilizarlo.
//
// NO inventamos ningun algoritmo: el calculo del codigo lo hace la libreria
// otplib (RFC 6238) y el cifrado usa el modulo "crypto" que trae Node.
const crypto = require('node:crypto');
const { generateSecret, generateURI, verifySync } = require('otplib');
const QRCode = require('qrcode');

// Nombre que mostrara la app autenticadora junto a la cuenta.
const EMISOR = 'App2FA';

// Margen de tiempo: se acepta el codigo del intervalo actual, el anterior y el
// siguiente (30 s a cada lado). Cubre relojes del telefono ligeramente
// desfasados y el tiempo que tarda el usuario en escribir.
const TOLERANCIA_SEGUNDOS = 30;

// Version del formato guardado en la base. Permite cambiarlo en el futuro.
const VERSION_FORMATO = 'v1';

// ---------- clave de cifrado ----------

function obtenerClave() {
  const texto = process.env.TOTP_CLAVE_CIFRADO || '';
  if (!/^[0-9a-fA-F]{64}$/.test(texto)) {
    throw new Error(
      'Falta TOTP_CLAVE_CIFRADO en .env (debe tener 64 caracteres hexadecimales). ' +
        "Genera una con: node -e \"console.log(require('crypto').randomBytes(32).toString('hex'))\"",
    );
  }
  return Buffer.from(texto, 'hex');
}

// Se llama al arrancar el servidor: mejor fallar con un mensaje claro que
// guardar secretos con una proteccion que no existe.
function validarConfiguracion() {
  obtenerClave();
}

// ---------- cifrado del secreto ----------

// "contexto" identifica al dueno del secreto (por ejemplo "usuario:7"). Se
// mezcla en la autenticacion de AES-GCM: si alguien copia el secreto cifrado de
// un usuario a otro en la base de datos, el descifrado falla.
function cifrarSecreto(secreto, contexto) {
  const iv = crypto.randomBytes(12);
  const cifrador = crypto.createCipheriv('aes-256-gcm', obtenerClave(), iv);
  cifrador.setAAD(Buffer.from(String(contexto), 'utf8'));
  const cifrado = Buffer.concat([cifrador.update(secreto, 'utf8'), cifrador.final()]);
  const etiqueta = cifrador.getAuthTag();
  return [
    VERSION_FORMATO,
    iv.toString('base64'),
    etiqueta.toString('base64'),
    cifrado.toString('base64'),
  ].join(':');
}

function descifrarSecreto(textoCifrado, contexto) {
  try {
    const partes = String(textoCifrado).split(':');
    if (partes.length !== 4 || partes[0] !== VERSION_FORMATO) {
      throw new Error('formato');
    }
    const iv = Buffer.from(partes[1], 'base64');
    const etiqueta = Buffer.from(partes[2], 'base64');
    const cifrado = Buffer.from(partes[3], 'base64');
    const descifrador = crypto.createDecipheriv('aes-256-gcm', obtenerClave(), iv);
    descifrador.setAAD(Buffer.from(String(contexto), 'utf8'));
    descifrador.setAuthTag(etiqueta);
    return Buffer.concat([descifrador.update(cifrado), descifrador.final()]).toString('utf8');
  } catch {
    // No revelamos el motivo exacto del fallo.
    throw new Error('No se pudo descifrar el secreto TOTP');
  }
}

// ---------- secreto, URI y QR ----------

// Secreto aleatorio de 160 bits en Base32 (32 caracteres), el formato que
// entienden Google Authenticator y Microsoft Authenticator.
function generarSecreto() {
  return generateSecret();
}

function construirUri(usuario, secreto) {
  return generateURI({ issuer: EMISOR, label: usuario, secret: secreto });
}

// Devuelve una imagen PNG codificada como texto ("data:image/png;base64,...")
// que el navegador puede mostrar directamente en una etiqueta <img>.
function generarQr(uri) {
  return QRCode.toDataURL(uri, { errorCorrectionLevel: 'M', margin: 2, width: 240 });
}

// Para quien no puede escanear: "ABCD EFGH IJKL ..." en grupos de 4.
function formatearClaveManual(secreto) {
  return secreto.match(/.{1,4}/g).join(' ');
}

// ---------- verificacion del codigo ----------

// Devuelve { valido: false } o { valido: true, paso }.
//   - "ultimoPaso": el intervalo (paso de 30 s) del ultimo codigo aceptado a
//     este usuario. Todo codigo de ese paso o anterior se rechaza: asi un
//     codigo bueno no sirve dos veces.
//   - "paso": hay que guardarlo como nuevo "ultimoPaso" si el codigo es valido.
//   - "ahora": reloj en segundos; solo se usa en las pruebas.
function verificarCodigo({ secretoCifrado, contexto, codigo, ultimoPaso, ahora }) {
  if (typeof codigo !== 'string') {
    return { valido: false };
  }
  const limpio = codigo.replace(/\s+/g, '');
  if (!/^\d{6}$/.test(limpio)) {
    return { valido: false };
  }

  const secreto = descifrarSecreto(secretoCifrado, contexto);
  const opciones = {
    secret: secreto,
    token: limpio,
    epochTolerance: TOLERANCIA_SEGUNDOS,
  };
  if (Number.isInteger(ultimoPaso) && ultimoPaso > 0) {
    opciones.afterTimeStep = ultimoPaso;
  }
  if (typeof ahora === 'number') {
    opciones.epoch = ahora;
  }

  const resultado = verifySync(opciones);
  if (!resultado.valid) {
    return { valido: false };
  }
  return { valido: true, paso: resultado.timeStep };
}

module.exports = {
  EMISOR,
  TOLERANCIA_SEGUNDOS,
  validarConfiguracion,
  cifrarSecreto,
  descifrarSecreto,
  generarSecreto,
  construirUri,
  generarQr,
  formatearClaveManual,
  verificarCodigo,
};