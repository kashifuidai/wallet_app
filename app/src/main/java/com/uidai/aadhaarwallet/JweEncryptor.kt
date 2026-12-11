package com.uidai.aadhaarwallet

import android.content.Context
import android.util.Base64
import com.nimbusds.jose.EncryptionMethod
import com.nimbusds.jose.JWEAlgorithm
import com.nimbusds.jose.JWEHeader
import com.nimbusds.jose.JWEObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.RSAEncrypter
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.KeyUse
import com.nimbusds.jose.jwk.RSAKey
import java.security.KeyStore
import java.security.interfaces.RSAPublicKey

object JweEncryptor {

    fun encryptAndBase64(plainJson: String, jwksJson: String): String {

        // Parse JWKS
        val jwkSet = JWKSet.parse(jwksJson)

        // Pick enc key (fallback to first)
        val rsaKey = jwkSet.keys
            .filterIsInstance<RSAKey>()
            .firstOrNull { it.keyUse == KeyUse.ENCRYPTION }
            ?: jwkSet.keys.filterIsInstance<RSAKey>().firstOrNull()
            ?: throw IllegalStateException("No RSA key found")

//        val rsaKey = RSAKey.parse(jwksJson)
//
//        if (rsaKey.keyUse != KeyUse.ENCRYPTION) {
//            throw IllegalStateException("RSA key is not for encryption")
//        }

        // Header (NO kid – match Go)
        val header = JWEHeader.Builder(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM).build()

        // Payload as raw bytes (match Go)
        val payload = Payload(plainJson.toByteArray(Charsets.UTF_8))

        // Create JWE
        val jweObject = JWEObject(header, payload)

        // Encrypt
        jweObject.encrypt(RSAEncrypter(rsaKey.toRSAPublicKey()))

        // Compact JWE
        val compactJwe = jweObject.serialize()

        // Base64 encode (standard, not URL-safe)
        return Base64.encodeToString(compactJwe.toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
//        return compactJwe

    }

    fun encryptAndBase64WithKeystore(
        context: Context,
        alias: String,
        plainJson: String
    ): String {

        // 1. Load Android Keystore
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply {
            load(null)
        }

        val entry = keyStore.getEntry(alias, null) as KeyStore.PrivateKeyEntry
        val publicKey = entry.certificate.publicKey as RSAPublicKey

        // 2. JWE header (match Go)
        val header = JWEHeader.Builder(
            JWEAlgorithm.RSA_OAEP_256,
            EncryptionMethod.A256GCM
        ).build()

        // 3. Payload as raw bytes
        val payload = Payload(plainJson.toByteArray(Charsets.UTF_8))

        // 4. Create JWE object
        val jweObject = JWEObject(header, payload)

        // 5. Encrypt using Keystore public key
        jweObject.encrypt(RSAEncrypter(publicKey))

        // 6. Compact JWE (already Base64URL encoded)
        return jweObject.serialize()
    }
}

