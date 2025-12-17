const express = require('express');
const {body, validationResult} = require('express-validator');
const bcrypt = require('bcrypt');
const {db} = require('../db');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const {cifrarJSON, descifrarJSON} = require('../seguridad/crypto');

const router = express.Router();

// middleware que autentica tanto la sesion activa y si no hay busca si tiene un jwt
function identificarUsuario(req, res, next){
    if (req.session?.usuario){
        req.usuario = req.session.usuario;
        return next();
    }
    // jwt
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7): null;
    if (!token) return res.status(401).json({error: 'No autenticado'});

    // si encuentra saca el id, correo y rol y mete en req
    try{
        const dec = jwt.verify(token, process.env.SECRETO_JWT_ACCESO, {algorithms: ['HS256'], issuer: 'passport-inc', audience: 'passport-app'});
        req.usuario = {id: Number(dec.sub), correo: dec.correo || null, rol: dec.rol || 'USUARIO'};
        return next();
    } catch {
        return res.status(401).json({error: 'Token invalido o vencido'});
    }
}

// middleware sirve para proteger rutas donde solo el admin tiene permiso
function requiereRol(rol){
    return (req, res, next) => {
        if (!req.usuario) return res.status(401).json({error: 'No autenticado'});
        if (req.usuario.rol !== rol) return res.status(403).json({error: 'Prohibido'});
        next();
    };
}

const esProduction = (process.env.ENTORNO || 'development') === 'production';
const diasRefresh = Number(process.env.DIAS_REFRESH || 7);

// validacion de registro, que sea valido el correo y normalizado y la contraseña tenga 8 y 24 caracteres
const validarRegistro = [
    body('correo').isEmail().withMessage('Correo Invalido').bail().normalizeEmail(),
    body('contraseña').isString().isLength({min: 8, max: 24}).withMessage('La contraseña debe tener entre 8 y 24 caracteres').trim()
];

// chequea que tenga correo valido y contraseña y pide el metodo de inicio de sesion 
const validarAcesso = [
    body('correo').isEmail().withMessage('Correo invalido').bail().normalizeEmail(),
    body('contraseña').isString().isLength({min: 8, max: 24}).withMessage('La contraseña debe tener entre 8 y 24 caracteres').trim(),
    body('modo').isIn(['sesion', 'jwt']).withMessage('Modo invalido')
];

// registrar usuarios nuevos, hacemos los controles con la funcion y con el validador nativo de express
router.post('/registrar', validarRegistro, async (req, res) => {
    const error = validationResult(req);
    if (!error.isEmpty()){
        return res.status(400).json({error: error.array ()});
    }
    const {correo, contraseña} = req.body;
    const correo_normalizado = String(correo).trim().toLowerCase();

    
    // verificar si existe 
    const verificarCorreo = db.prepare('SELECT id FROM usuarios WHERE correo = ?');
    const existente = verificarCorreo.get(correo_normalizado);
    if (existente){
        return res.status(409).json({error: 'Ese correo ya esta registrado'});
    }

    //hash de contraseña para luego insertar a la base de datos 
    const costo = Number(process.env.COSTO_BCRYPT || 12);
    const contraseña_hash = await bcrypt.hash(contraseña, costo);

    // insertar
    const InsertarUsuarios = db.prepare(`
        INSERT INTO usuarios (correo, contraseña_hash)
        VALUES (?, ?)`);
    InsertarUsuarios.run(correo_normalizado, contraseña_hash);
    return res.status(201).json({correo: correo_normalizado, rol: 'USUARIO'});
});

// iniciar sesion, primero verifico la valides y luego extraigo y doy el formato
router.post('/iniciar-sesion', validarAcesso, async (req, res) => {
    const error = validationResult(req);
    if (!error.isEmpty()) return res.status(400).json({error: error.array()});

    const {correo, contraseña, modo} = req.body;
    const correo_normalizado = String(correo).trim().toLowerCase();

    const usuario = db.prepare('SELECT * FROM usuarios WHERE correo = ?').get(correo_normalizado);
    if (!usuario) return res.status(401).json({error: 'El correo o la contraseña son incorrectas'});

    // bloquear por tiempo verificamos si esta bloqueado y devolvemos el tiempo restante  
    const ahora = Date.now();
    if (usuario.bloqueado_hasta && Number(usuario.bloqueado_hasta) > ahora){
        const minRestantes = Number(usuario.bloqueado_hasta) - ahora;
        return res.status(423).json({error: 'Cuenta bloqueada temporalmente', Tiempo_restante: Math.ceil(minRestantes/ 1000)});
    }

    // verificar la contraseña y contar intentos,  bloquear si supera el limite 
    const ok = await bcrypt.compare(contraseña, usuario.contraseña_hash);
    if(!ok){
        const MAX_INTENTOS = Number(process.env.MAX_INTENTOS || 3);
        const MINUTOS_BLOQUEO = Number(process.env.MINUTOS_BLOQUEO || 5);

        const intentos = usuario.intentos_fallidos + 1;

        // llega al limite de intentos 
        if (intentos >= MAX_INTENTOS){
            db.prepare(`
                UPDATE usuarios
                SET intentos_fallidos = 0,
                bloqueado_hasta = ?
                WHERE id = ?`)
            .run(ahora + MINUTOS_BLOQUEO *60 * 1000, usuario.id);

        return res.status(423).json({error: 'Has superado el numero de intentos permitidos, La cuenta fue bloqueada temporalmente', minutos_bloqueados: MINUTOS_BLOQUEO});
        }
        db.prepare(`UPDATE usuarios SET intentos_fallidos = ? WHERE id = ?`).run(intentos, usuario.id);
        
    
        const restantes = MAX_INTENTOS - intentos;
        return res.status(401).json({error: 'El correo o la contraseña son incorrectas', intentos_restantes: restantes,
            aviso: `Si fallas ${restantes === 1 ? '1 intento': restantes + 'intentos'} mas, se bloqueara temporalmente la cuenta `
        });
    }

    // login ok resetea el contador y debloquea
    db.prepare(`
        UPDATE usuarios 
        SET intentos_fallidos = 0,
        bloqueado_hasta = NULL
        WHERE id = ?`)
        .run(usuario.id);

    // guarda datos minimos de sesion, regenerando el sid de la sesion y eliminando el sid anterior evitando que no hagan (session faxation ) 
    if (modo === 'sesion') {
    return req.session.regenerate(error => {
    if (error) return res.status(500).json({ error: 'No se pudo crear la sesion' });
    req.session.usuario = { id: usuario.id, correo: usuario.correo, rol: usuario.rol };
    return res.json({ ok: true, modo: 'sesion' });
    });
    }

    // modo jwt, genera acceso identifica al usuario, verifica el origen y destino
    const tokenAcceso = jwt.sign({correo: usuario.correo, rol : usuario.rol},
        process.env.SECRETO_JWT_ACCESO, 
        {expiresIn: process.env.EXPIRA_JWT_ACCESO || '50m', subject: String(usuario.id), issuer: 'passport-inc', audience: 'passport-app', algorithm: 'HS256'}
    );

    const jti = crypto.randomUUID();
    const payloadRT = {sub: usuario.id, jti, rol:usuario.rol, iat: Date.now()};
    const rtCifrado = cifrarJSON(payloadRT);

    db.prepare(`
        INSERT INTO tokens_refresco (jti, usuario_id, expira)
        VALUES (?, ?, ?)`).run(jti, usuario.id, Date.now() + diasRefresh *24 *60 *60 *1000);
    
    res.cookie('rt', rtCifrado, {
        httpOnly: true,
        secure: esProduction,
        sameSite: 'strict',
        maxAge: diasRefresh *24 *60 *60 *1000,
        path: '/'
    });
    return res.json({ok: true, modo: 'jwt', accessToken: tokenAcceso});
});

// refrescar cookie y devuelve nuevo acceso
router.post('/refresh', (req, res) => {
    const enc = req.cookies?.rt;
    if (!enc) return res.status(401).json({error: 'Sin refresh'});

    let datos;
    try {datos = descifrarJSON(enc);}
    catch {return res.status(401).json({error: 'Refresh invalido'});}

    const registro = db.prepare('SELECT * FROM tokens_refresco WHERE jti = ?').get(datos.jti);
    if (!registro || registro.revocado || Number(registro.expira) < Date.now()){
        return res.status(401).json({error: 'Refresh revocado o vencido'});
    }

    // revocar viejo y emitir nuevo implementa la rotacion 
    db.prepare('UPDATE tokens_refresco SET revocado = 1 WHERE jti = ?').run(datos.jti);

    // le asignamos un nuevo id a nuestro jwt, para guardar en db 
    const nuevoJti = crypto.randomUUID();
    db.prepare(`
        INSERT INTO tokens_refresco (jti, usuario_id, expira)
        VALUES (?, ?, ?)`).run(nuevoJti, registro.usuario_id, Date.now() + diasRefresh *24 *60 *60 *1000);

        // cifra y guara el nuevo refresh token 
        const nuevoRT = cifrarJSON({sub: registro.usuario_id, jti: nuevoJti, iat: Date.now()});
        res.cookie('rt', nuevoRT, {
            httpOnly: true,
            secure: esProduction,
            sameSite: 'strict',
            maxAge: diasRefresh *24 *60 *60 *1000,
            path: '/'
        });

        // emite el nuevo jwt de acceso para el usuario 
        const usu = db.prepare('SELECT correo, rol FROM usuarios WHERE id = ?').get(registro.usuario_id);
        const tokenAcceso = jwt.sign(
            {correo: usu?.correo || null, rol: usu?.rol || 'USUARIO'}, process.env.SECRETO_JWT_ACCESO,
            {expiresIn: process.env.EXPIRA_JWT_ACCESO || '50m', subject: String(registro.usuario_id),
                issuer: 'passport-inc', audience: 'passport-app', algorithm: 'HS256'
            }
        );
        res.json({accessToken: tokenAcceso});
});

// usuario acepta sesion contraseña y jwt
router.get('/yo', identificarUsuario, (req, res) => {
  res.json({ yo: req.usuario });
});

// cerrar sesion 
router.post('/cerrar-sesion', (req, res) => {
    const correo = req.session?.usuario?.correo || null;

    // revocar refresh si existen cookie
    const enc = req.cookies?.rt;
    if (enc){
        try {
            const p = descifrarJSON(enc);
            db.prepare('UPDATE tokens_refresco SET revocado = 1 WHERE jti = ?').run(p.jti);}
            catch {}
        }
    res.clearCookie('rt', {path: '/'});
    
    // si hay sesion cerrar o lipiar el sid y responder
    if (req.session){
        req.session.destroy((error) => {
            res.clearCookie('sid', {path: '/'});
            if (error){
                console.error('error al cerrar sesion:', error);
                return res.status(500).json({error: 'No se pudo cerrar la sesion', correo_cerrado: correo});
            }
            return res.json({ok: true, mensaje: 'Sesion cerrada', correo_cerrado: correo});
        });
    } else {
        res.clearCookie('sid', {path: '/'});
        return res.json({ ok: true, mensaje: 'Sesion cerrada', correo_cerrado: correo});
    }
});

router.get('/admin/usuarios', identificarUsuario, requiereRol('ADMIN'), (req, res) => {
    const rows = db.prepare(`SELECT id, correo, rol, creado, actualizado FROM usuarios ORDER BY id`).all();
    res.json({usuarios: rows});
});

module.exports = router;