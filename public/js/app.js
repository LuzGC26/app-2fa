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

  // ---------- Pantalla de verificacion (/verificar) - PROVISIONAL de la Etapa 2 ----------

  const formularioVerificar = document.getElementById('formulario-verificar');
  if (formularioVerificar) {
    const campoCodigo = document.getElementById('codigo');
    const cajaMensaje = document.getElementById('mensaje');

    // Solo deja escribir digitos, maximo 6.
    campoCodigo.addEventListener('input', () => {
      campoCodigo.value = campoCodigo.value.replace(/\D/g, '').slice(0, 6);
    });

    formularioVerificar.addEventListener('submit', (evento) => {
      evento.preventDefault();
      mostrar(
        cajaMensaje,
        'Aún no disponible: la validación del código se implementa en la Etapa 3. Tu sesión sigue pendiente y no da acceso al panel.'
      );
    });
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

  // ---------- Boton "Cerrar sesion" (panel y pantalla provisional de verificacion) ----------

  const botonCerrarSesion = document.getElementById('boton-cerrar-sesion');
  if (botonCerrarSesion) {
    botonCerrarSesion.addEventListener('click', async () => {
      botonCerrarSesion.disabled = true;
      await enviarJson('POST', '/api/logout', {});
      window.location.assign('/login');
    });
  }
})();