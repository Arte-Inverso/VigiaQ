// Cliente de facturación (código de demostración)
const crypto = require('crypto');
const tls = require('tls');
const jwt = require('jsonwebtoken');

function cifrar_tarjeta(clave, texto) {
  const cipher = crypto.createCipheriv('aes-128-cbc', clave, Buffer.alloc(16, 0));
  return Buffer.concat([cipher.update(texto), cipher.final()]);
}

function token_sesion(payload, privKey) {
  return jwt.sign(payload, privKey, { algorithm: 'RS256', expiresIn: '2h' });
}

function socket_seguro(host, puerto) {
  return tls.connect({ host, port: puerto, secureProtocol: 'TLSv1_2_method' });
}

module.exports = { cifrar_tarjeta, token_sesion, socket_seguro };
