require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const morgan = require('morgan');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');
const csrf = require('csurf');
const { sesionIniciada } = require('./config/sesion');
const path = require('path');

// inicializamos bd y rutas
require('./db');
const rutasAutenticacion = require ('./rutas/autenticacion');

const app = express();
const PUERTO = Number(process.env.PUERTO || 3000);
const ENTORNO = process.env.ENTORNO || 'development';
const esProduction = ENTORNO === 'production';

// filtros de seguridad
app.use(cookieParser());
app.use(helmet());
app.use(morgan(ENTORNO === 'development' ? 'dev': 'combined'));
app.use(express.json({ limit: '10kb'}));

app.use(sesionIniciada);
app.use(express.static(path.join(__dirname, 'public')));

app.use(csrf({
    cookie: {
        httpOnly: true,
        sameSite: 'strict',
        secure: esProduction,
        path: '/'
    }
})
);

// end point para entregar el token de csrf al cliente 
app.get('/auth/csrf', (req, res) => {
    res.json({csrftoken: req.csrfToken()});
});

// limitar los intentos de inicios y muchos registros desde la misma ip, expone, resetea y no permite enviar limites antiguos
const limitarLogin = rateLimit({
    windowMs: 10* 60 *1000,
    max: 20,
    standardHeaders: true,
    legacyHeaders: false,
    message: {error: 'Demasiados intentos de inicio, intentar mas tarde'}
});
app.use('/auth/iniciar-sesion', limitarLogin);

const limitarRegistro = rateLimit({
    windowMs: 60* 60* 1000,
    max: 30,
    standardHeaders: true,
    legacyHeaders: false,
    message: {error: 'Demasiados registros desde esta IP, Vuelva a intentar registros mas tarde'}
});
app.use('/auth/registrar', limitarRegistro);

// rutas  
app.get('/saludar', (req, res) => res.json({ok: true, mensaje: 'Estamos activo mi gente'}));

// ruta de registro 
app.use('/auth', rutasAutenticacion);

// control de errores 
app.use((req, res) => res.status(404).json({error: 'No encontrado'}));

// control de error en concreto cuando no manda o manda un csrf invalido 
app.use((error, req, res, next) => {
  if (error.code === 'EBADCSRFTOKEN') {
    return res.status(403).json({ error: 'CSRF invalido' });
  }
  return next(error);
});

app.use((error, req, res, next) => {
    console.error(error);
    res.status(500).json({error: 'Error en el sistema intente dentro de unos minutos '})
})

app.listen(PUERTO, () => {
    console.log(`Servidor activo en http://localhost:${PUERTO}`);
});