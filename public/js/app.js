// public/js/app.js
// Logica de las pantallas. Se carga en TODAS las paginas, pero cada bloque solo actua
// si encuentra su formulario o boton en la pagina actual.
//
// Seguridad: aqui NO se guarda nada de autenticacion en el navegador (ni localStorage ni
// sessionStorage). La sesion vive en el servidor; el navegador solo tiene la cookie
// HttpOnly "sid", que ningun script puede leer.

(function () {
  'use strict';

  // ---------- Utilidades ----------

  // Envia una peticion al servidor y devuelve { estado, datos }.
  // El navegador agrega solo la cookie de sesion (credentials: 'same-origin').
  async function enviarJson(metodo, ruta, cuerpo) {
    const opciones = { method: metodo, headers: {}, credentials: 'same-origin' };
    if (metodo !== 'GET') {
      opciones.headers['Content-Type'] = 'application/json';
      opciones.body = JSON.stringify(cuerpo || {});
    }

    let respuesta;
    try {
      respuesta = await fetch(ruta, opciones);
    } catch {
      return { estado: 0, datos: { error: 'No se pudo conectar con el servidor' } };
    }

    let datos = {};
    try {
      datos = await respuesta.json();
    } catch {
      // La respuesta no traia JSON: se deja vacio.
    }
    return { estado: respuesta.status, datos };
  }

  // Muestra un mensaje en una caja. textContent (NO innerHTML) evita inyectar HTML.
  function mostrar(caja, texto) {
    caja.textContent = texto;
    caja.hidden = false;
  }

  function ocultar(caja) {
    caja.textContent = '';
    caja.hidden = true;
  }

  // ---------- Pantalla de inicio de sesion (/login) ----------

  const formularioLogin = document.getElementById('formulario-login');
  if (formularioLogin) {
    const campoUsuario = document.getElementById('usuario');
    const campoPassword = document.getElementById('password');
    const botonEnviar = document.getElementById('boton-enviar');
    const cajaError = document.getElementById('mensaje');
    const cajaExito = document.getElementById('aviso-exito');

    // Si viene de registrarse, muestra el aviso verde.
    if (new URLSearchParams(window.location.search).get('registrado') === '1') {
      mostrar(cajaExito, 'Cuenta creada. Ahora inicia sesión.');
    }

    formularioLogin.addEventListener('submit', async (evento) => {
      evento.preventDefault(); // evita que el navegador recargue la pagina
      ocultar(cajaError);
      ocultar(cajaExito);

      const usuario = campoUsuario.value.trim();
      const password = campoPassword.value;
      if (!usuario || !password) {
        mostrar(cajaError, 'Escribe tu usuario y contraseña');
        return;
      }

      botonEnviar.disabled = true;
      const { estado, datos } = await enviarJson('POST', '/api/login', { usuario, password });

      if (estado === 200 && datos.siguiente) {
        window.location.assign(datos.siguiente); // va a /verificar
        return;
      }

      mostrar(cajaError, datos.error || 'No se pudo iniciar sesión');
      campoPassword.value = ''; // no dejar la contraseña escrita tras un error
      campoPassword.focus();
      botonEnviar.disabled = false;
    });
  }

  // ---------- Pantalla de registro (/registro) ----------

  const formularioRegistro = document.getElementById('formulario-registro');
  if (formularioRegistro) {
    const campoUsuario = document.getElementById('usuario');
    const campoPassword = document.getElementById('password');
    const campoConfirmar = document.getElementById('confirmar');
    const botonEnviar = document.getElementById('boton-enviar');
    const cajaError = document.getElementById('mensaje');

    formularioRegistro.addEventListener('submit', async (evento) => {
      evento.preventDefault();
      ocultar(cajaError);

      const usuario = campoUsuario.value.trim();
      const password = campoPassword.value;
      const confirmar = campoConfirmar.value;

      // Comodidad para el usuario. La validacion que cuenta es la del servidor.
      if (password !== confirmar) {
        mostrar(cajaError, 'Las contraseñas no coinciden');
        return;
      }

      botonEnviar.disabled = true;
      const { estado, datos } = await enviarJson('POST', '/api/registro', { usuario, password, confirmar });

      if (estado === 201 && datos.siguiente) {
        window.location.assign(datos.siguiente + '?registrado=1'); // al login, con aviso verde
        return;
      }

      mostrar(cajaError, datos.error || 'No se pudo crear la cuenta');
      campoPassword.value = '';
      campoConfirmar.value = '';
      botonEnviar.disabled = false;
    });
  }

  // ---------- Segundo factor: piezas comunes de /vincular y /verificar ----------

  const PATRON_CODIGO = /^\d{6}$/;

  // El campo del codigo solo deja escribir digitos (maximo 6). Tambien limpia lo que se pega,
  // por ejemplo "123 456".
  function soloDigitos(campo) {
    campo.addEventListener('input', () => {
      campo.value = campo.value.replace(/\D/g, '').slice(0, 6);
    });
  }

  // Envia el codigo a la API y decide que mostrar o a donde ir. La decision de dejarte entrar
  // la toma el servidor; aqui solo se muestra lo que responde.
  async function enviarCodigo(ruta, campo, boton, cajaMensaje) {
    ocultar(cajaMensaje);

    // Comodidad para el usuario. La validacion que cuenta es la del servidor.
    if (!PATRON_CODIGO.test(campo.value)) {
      mostrar(cajaMensaje, 'Escribe el código de 6 dígitos');
      campo.focus();
      return;
    }

    boton.disabled = true;
    const { estado, datos } = await enviarJson('POST', ruta, { codigo: campo.value });

    // Codigo correcto: el servidor ya cambio la sesion a AUTENTICADA.
    if (estado === 200 && datos.siguiente) {
      window.location.assign(datos.siguiente);
      return;
    }

    // Estado de 2FA distinto al esperado (por ejemplo, aun no vinculaste la app): ir a donde diga.
    if (estado === 409 && datos.siguiente) {
      window.location.assign(datos.siguiente);
      return;
    }

    // Sesion vencida o inexistente: no es un codigo mal escrito, hay que volver a empezar.
    if (estado === 401 && datos.intentosRestantes === undefined) {
      window.location.assign('/login');
      return;
    }

    // Cuenta bloqueada (demasiados intentos): se informa y se manda al login.
    if (estado === 429) {
      mostrar(cajaMensaje, datos.error || 'Demasiados intentos. Intenta más tarde');
      campo.disabled = true;
      if (datos.siguiente) {
        setTimeout(() => window.location.assign(datos.siguiente), 4000);
      }
      return;
    }

    // Codigo incorrecto, expirado o ya usado (u otro error): se puede volver a intentar.
    let texto = datos.error || 'No se pudo verificar el código';
    if (typeof datos.intentosRestantes === 'number') {
      const n = datos.intentosRestantes;
      texto += `. Te ${n === 1 ? 'queda 1 intento' : `quedan ${n} intentos`}`;
    }
    mostrar(cajaMensaje, texto);
    campo.value = '';
    campo.focus();
    boton.disabled = false;
  }

  // ---------- Pantalla de vincular la app (/vincular) ----------

  const formularioVincular = document.getElementById('formulario-vincular');
  if (formularioVincular) {
    const campoCodigo = document.getElementById('codigo');
    const botonEnviar = document.getElementById('boton-enviar');
    const cajaMensaje = document.getElementById('mensaje');
    const zonaQr = document.getElementById('zona-qr');
    const imagenQr = document.getElementById('imagen-qr');
    const claveManual = document.getElementById('clave-manual');
    const cargando = document.getElementById('cargando');

    soloDigitos(campoCodigo);

    formularioVincular.addEventListener('submit', (evento) => {
      evento.preventDefault();
      enviarCodigo('/api/2fa/confirmar', campoCodigo, botonEnviar, cajaMensaje);
    });

    (async () => {
      // 1. Preguntar al servidor en que punto va esta sesion.
      const estado2fa = await enviarJson('GET', '/api/2fa/estado');
      if (estado2fa.estado === 403) {
        window.location.assign('/panel');
        return;
      }
      if (estado2fa.estado !== 200) {
        window.location.assign('/login');
        return;
      }
      if (estado2fa.datos.activo) {
        window.location.assign('/verificar'); // ya vinculaste tu app: solo falta el codigo
        return;
      }

      // 2. Pedir el secreto. El servidor lo entrega SOLO ahora, mientras el 2FA no esta activo.
      const { estado, datos } = await enviarJson('POST', '/api/2fa/configurar', {});
      if (estado === 200) {
        imagenQr.src = datos.qr;
        claveManual.textContent = datos.claveManual;
        cargando.hidden = true;
        zonaQr.hidden = false;
        formularioVincular.hidden = false;
        campoCodigo.focus();
        return;
      }
      if (estado === 409 && datos.siguiente) {
        window.location.assign(datos.siguiente);
        return;
      }
      cargando.hidden = true;
      mostrar(cajaMensaje, datos.error || 'No se pudo generar el código QR. Recarga la página.');
      if (estado === 429 && datos.siguiente) {
        setTimeout(() => window.location.assign(datos.siguiente), 4000);
      }
    })();
  }

  // ---------- Pantalla de verificacion (/verificar) ----------

  const formularioVerificar = document.getElementById('formulario-verificar');
  if (formularioVerificar) {
    const campoCodigo = document.getElementById('codigo');
    const botonEnviar = document.getElementById('boton-enviar');
    const cajaMensaje = document.getElementById('mensaje');
    const cargando = document.getElementById('cargando');

    soloDigitos(campoCodigo);

    formularioVerificar.addEventListener('submit', (evento) => {
      evento.preventDefault();
      enviarCodigo('/api/2fa/verificar', campoCodigo, botonEnviar, cajaMensaje);
    });

    (async () => {
      // El servidor decide: sin sesion -> login; ya autenticada -> panel; sin 2FA -> vincular.
      const { estado, datos } = await enviarJson('GET', '/api/2fa/estado');
      if (estado === 403) {
        window.location.assign('/panel');
        return;
      }
      if (estado !== 200) {
        window.location.assign('/login');
        return;
      }
      if (!datos.activo) {
        window.location.assign('/vincular');
        return;
      }
      cargando.hidden = true;
      formularioVerificar.hidden = false;
      campoCodigo.focus();
    })();
  }

  // ---------- Panel principal (/panel) ----------

  const nombreUsuario = document.getElementById('nombre-usuario');
  if (nombreUsuario) {
    (async () => {
      const { estado, datos } = await enviarJson('GET', '/api/panel/datos');
      if (estado === 200) {
        nombreUsuario.textContent = datos.usuario;
        document.getElementById('estado-sesion').textContent = datos.estado;
      } else {
        // Sin sesion valida: /login decide a donde mandarte (login o verificacion).
        window.location.assign('/login');
      }
    })();
  }

  // ---------- Boton "Cerrar sesion" / "Cancelar" (panel, vincular y verificar) ----------

  const botonCerrarSesion = document.getElementById('boton-cerrar-sesion');
  if (botonCerrarSesion) {
    botonCerrarSesion.addEventListener('click', async () => {
      botonCerrarSesion.disabled = true;
      await enviarJson('POST', '/api/logout', {});
      window.location.assign('/login');
    });
  }
})();