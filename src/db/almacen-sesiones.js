// src/db/almacen-sesiones.js
// Almacen de sesiones para express-session que guarda todo en SQLite (tabla "sesiones").
// express-session espera que este objeto tenga estas funciones:
//   get(sid, cb)          -> devuelve la sesion guardada con ese identificador
//   set(sid, sesion, cb)  -> guarda (o actualiza) una sesion
//   touch(sid, sesion, cb)-> renueva el vencimiento sin reescribir los datos
//   destroy(sid, cb)      -> borra la sesion
// "cb" es la funcion que hay que llamar al terminar: cb(error) o cb(null, resultado).

const session = require('express-session');

const UNA_HORA_MS = 60 * 60 * 1000;
const UN_DIA_MS = 24 * UNA_HORA_MS;

class AlmacenSesiones extends session.Store {
  // db: la conexion a SQLite (la de src/db/database.js)
  constructor(db, opciones = {}) {
    super();

    // Si la cookie no trae fecha de vencimiento, la sesion dura un dia.
    this.duracionPorDefectoMs = opciones.duracionPorDefectoMs || UN_DIA_MS;

    // Las sentencias SQL se preparan UNA vez. Los signos "?" son parametros:
    // los datos se envian aparte del texto SQL, asi nadie puede "inyectar" SQL.
    this.sentencias = {
      obtener: db.prepare('SELECT datos FROM sesiones WHERE sid = ? AND expira > ?'),
      guardar: db.prepare(
        `INSERT INTO sesiones (sid, datos, expira) VALUES (?, ?, ?)
         ON CONFLICT(sid) DO UPDATE SET datos = excluded.datos, expira = excluded.expira`
      ),
      renovar: db.prepare('UPDATE sesiones SET expira = ? WHERE sid = ?'),
      borrar: db.prepare('DELETE FROM sesiones WHERE sid = ?'),
      limpiar: db.prepare('DELETE FROM sesiones WHERE expira <= ?'),
    };

    // Borra las sesiones vencidas al arrancar y despues cada 15 minutos.
    this.limpiar();
    const cadaMs = opciones.limpiezaCadaMs || 15 * 60 * 1000;
    this.temporizador = setInterval(() => this.limpiar(), cadaMs);
    // unref() evita que este temporizador impida que el programa termine.
    this.temporizador.unref();
  }

  // Calcula en que momento (en milisegundos) vence la sesion.
  calcularExpira(sesion) {
    const expires = sesion && sesion.cookie && sesion.cookie.expires;
    if (expires) {
      const momento = new Date(expires).getTime();
      if (!Number.isNaN(momento)) {
        return momento;
      }
    }
    return Date.now() + this.duracionPorDefectoMs;
  }

  get(sid, cb) {
    try {
      const fila = this.sentencias.obtener.get(sid, Date.now());
      cb(null, fila ? JSON.parse(fila.datos) : null);
    } catch (error) {
      cb(error);
    }
  }

  set(sid, sesion, cb) {
    try {
      this.sentencias.guardar.run(sid, JSON.stringify(sesion), this.calcularExpira(sesion));
      if (cb) cb(null);
    } catch (error) {
      if (cb) cb(error);
    }
  }

  touch(sid, sesion, cb) {
    try {
      this.sentencias.renovar.run(this.calcularExpira(sesion), sid);
      if (cb) cb(null);
    } catch (error) {
      if (cb) cb(error);
    }
  }

  destroy(sid, cb) {
    try {
      this.sentencias.borrar.run(sid);
      if (cb) cb(null);
    } catch (error) {
      if (cb) cb(error);
    }
  }

  // Elimina todas las sesiones vencidas.
  limpiar() {
    this.sentencias.limpiar.run(Date.now());
  }
}

module.exports = AlmacenSesiones;