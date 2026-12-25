package com.ejemplo.service;

import javax.crypto.Cipher;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;

/** Servicio de órdenes (código de demostración). */
public class OrderService {

    public byte[] cifrar_pedido(byte[] datos, java.security.Key clave) throws Exception {
        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, clave);
        return c.doFinal(datos);
    }

    public java.security.KeyPair generar_par() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }

    public byte[] huella(byte[] datos) throws Exception {
        return MessageDigest.getInstance("MD5").digest(datos);
    }
}
