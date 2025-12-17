const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);

const ENTORNO = process.env.ENTORNO || 'development';
const esProduction = ENTORNO === 'production';

/* manejo de inicio de sesion, nombre en cada peticion, detectar manipulacion,
verificar que la sesion no sea manipulada, no recibe cookie de sesion si no hay datos que guardar */
const sesionIniciada = session({
    store: new SQLiteStore({
        dir: process.env.RUTA_SESIONES_DIR || './base_datos',
        db: process.env.NOMBRE_BD_SESIONES || 'sesiones.db',
    }),
    name: 'sid',
    secret: process.env.SECRETO_SESION || 'dev_cambia_esto',
    resave: false,
    saveUninitialized: false,
    rolling: true,
    cookie: {
        httpOnly: true,
        sameSite: 'lax',
        secure: esProduction,
        maxAge: 1000 * 60 * 60 * 2
    }

});
module.exports = {sesionIniciada};