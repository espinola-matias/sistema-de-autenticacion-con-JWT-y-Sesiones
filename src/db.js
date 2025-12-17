const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');

const rutaBD = process.env.RUTA_BD || './base_datos/app.db';
fs.mkdirSync(path.dirname(rutaBD), {recursive: true});

const db = new Database(rutaBD);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.pragma('recursive_triggers = OFF');

db.exec(`
    CREATE TABLE IF NOT EXISTS usuarios(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    correo TEXT UNIQUE NOT NULL COLLATE NOCASE,
    contraseña_hash TEXT NOT NULL,
    rol TEXT NOT NULL DEFAULT 'USUARIO',
    intentos_fallidos INTEGER NOT NULL DEFAULT 0,
    bloqueado_hasta INTEGER,
    creado DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    actualizado DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    `);

db.exec(`
    CREATE TRIGGER IF NOT EXISTS usuarios_set_actualizado
    AFTER UPDATE ON usuarios
    FOR EACH ROW
    BEGIN 
        UPDATE usuarios 
        SET actualizado = CURRENT_TIMESTAMP 
        WHERE id = OLD.id;
    END;
    
    CREATE TRIGGER IF NOT EXISTS usuarios_valida_rol_ins
    BEFORE INSERT ON usuarios
    FOR EACH ROW
    WHEN NEW.rol NOT IN ('USUARIO','ADMIN')
    BEGIN
        SELECT RAISE(FAIL, 'Rol invalido');
    END;

    CREATE TRIGGER IF NOT EXISTS usuarios_valida_rol_upd
    BEFORE UPDATE OF rol ON usuarios
    FOR EACH ROW
    WHEN NEW.rol NOT IN ('USUARIO', 'ADMIN')
    BEGIN
        SELECT RAISE(FAIL, 'Rol invalido');
    END;
    `);

db.exec(`
    CREATE TABLE IF NOT EXISTS tokens_refresco (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    jti TEXT UNIQUE NOT NULL,
    usuario_id INTEGER NOT NULL,
    revocado INTEGER NOT NULL DEFAULT 0,
    expira INTEGER NOT NULL,
    creado DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (usuario_id) REFERENCES usuarios(id) ON DELETE CASCADE
  );
    CREATE INDEX IF NOT EXISTS idx_tokens_refresco_usuario ON tokens_refresco(usuario_id);
    CREATE INDEX IF NOT EXISTS idx_tokens_refresco_jti ON tokens_refresco(jti);

    CREATE INDEX IF NOT EXISTS idx_tokens_refresco_estado ON tokens_refresco(revocado, expira);
    CREATE INDEX IF NOT EXISTS idx_tokens_refresco_usuario_expira ON tokens_refresco(usuario_id, expira);

`);

module.exports = {db};