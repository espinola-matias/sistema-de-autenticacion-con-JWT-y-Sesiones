// crypto para generar numeros seudoaleatorio, buffer para decodificar 32 bytes (256 bits)
const crypto = require('crypto');
const CLAVE_AES = Buffer.from((process.env.CLAVE_AES_RT_BASE64 || '').trim(), 'base64');
if (CLAVE_AES.length !== 32){
    const message =('[aviso] clave invalida o ausente (debe ser 32 bytes base64)');
    if ((process.env.ENTORNO || 'development') === 'production') throw new Error(message);
    console.warn(message);
}


/*random genero 12 bytes de longitud, cipher cifra y detecta modificaciones, convertimos a json y producimos datos cifrados 
 con el tag vemos al descifrar si hubo una alteracion, empaquetamos concatenando y devolvemos  */
function cifrarJSON(objeto){
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', CLAVE_AES, iv);
    const plaintext = Buffer.from(JSON.stringify(objeto), 'utf8');
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    return Buffer.concat([iv, tag, ciphertext]).toString('base64');
}


/* vemos que tenga la longitud, y procedemos a descifrar */
function descifrarJSON(base64){
    const buf = Buffer.from(base64, 'base64');
    if (buf.length < 12 + 16 +1) throw new Error('ciphertext demasiado corto');
    const iv = buf.subarray(0, 12);
    const tag = buf.subarray(12, 28);
    const ciphertext = buf.subarray(28);
    const decipher = crypto.createDecipheriv('aes-256-gcm', CLAVE_AES, iv);
    decipher.setAuthTag(tag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return JSON.parse(plaintext.toString('utf8'));
}
module.exports = {cifrarJSON, descifrarJSON};