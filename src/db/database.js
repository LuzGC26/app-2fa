// src/db/database.js
// Abre (o crea) la base de datos SQLite y prepara las tablas del proyecto.
// Este archivo se ejecuta una sola vez, la primera vez que otro archivo lo importa.

const fs = require('node:fs');
const path = require('node:path');
const Database = require('better-sqlite3');

// La raiz del proyecto esta dos carpetas arriba de este archivo (src/db -> src -> raiz).
const raizProyecto = path.resolve(__dirname, '..', '..');

// Ruta del archivo de la base de datos. Viene del archivo .env (variable DB_PATH).
// Si no existe esa variable, se usa data/app.db.
const rutaBD = path.resolve(raizProyecto, process.env.DB_PATH || 'data/app.db');

// Si la carpeta "data" no existe, la crea.
fs.mkdirSync(path.dirname(rutaBD), { recursive: true });

// Abre el archivo (lo crea si no existe).
const db = new Database(rutaBD);

// WAL = modo de escritura mas rapido y seguro ante cierres inesperados.
db.pragma('journal_mode = WAL');
// Activa las reglas de relacion entre tablas (por seguridad; las usaremos mas adelante).
db.pragma('foreign_keys = ON');

// Tabla de usuarios. "IF NOT EXISTS" evita errores si ya fue creada antes.
db.exec(`
  CREATE TABLE IF NOT EXISTS usuarios (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    usuario           TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    password_hash     TEXT    NOT NULL,
    intentos_fallidos INTEGER NOT NULL DEFAULT 0,
    bloqueado_hasta   INTEGER,
    intentos_codigo   INTEGER NOT NULL DEFAULT 0,
    totp_secret       TEXT,
    totp_activo       INTEGER NOT NULL DEFAULT 0,
    totp_ultimo_paso  INTEGER NOT NULL DEFAULT 0,
    creado_en         INTEGER NOT NULL
  )
`);

// Tabla de sesiones: aqui se guarda el estado de cada sesion (PENDIENTE_2FA, AUTENTICADA...).
// sid     = identificador de la sesion (el que viaja en la cookie)
// datos   = contenido de la sesion en formato JSON
// expira  = momento en que la sesion deja de ser valida (milisegundos)
db.exec(`
  CREATE TABLE IF NOT EXISTS sesiones (
    sid    TEXT    PRIMARY KEY,
    datos  TEXT    NOT NULL,
    expira INTEGER NOT NULL
  )
`);

// Indice para encontrar rapido las sesiones vencidas y poder borrarlas.
db.exec('CREATE INDEX IF NOT EXISTS idx_sesiones_expira ON sesiones (expira)');

module.exports = db;