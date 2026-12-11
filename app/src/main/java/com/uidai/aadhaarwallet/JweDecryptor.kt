package com.uidai.aadhaarwallet

import android.util.Base64
import android.util.Log
import com.fasterxml.jackson.databind.JsonNode
import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.dataformat.cbor.CBORFactory
import com.nimbusds.jose.JWEObject
import com.nimbusds.jose.crypto.RSADecrypter
import com.nimbusds.jose.util.Base64URL
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.security.PrivateKey
import java.security.spec.MGF1ParameterSpec
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

object JweDecryptor {


    fun decrypt(
        compactJwe: String,
        privateKey: PrivateKey
    ): String {

        val parts = compactJwe.split(".")
        require(parts.size == 5)

//        val headerB64 = parts[0]
//        val encryptedKey = Base64URL.from(parts[1]).decode()
//        val iv = Base64URL.from(parts[2]).decode()
//        val cipherText = Base64URL.from(parts[3]).decode()
//        val tag = Base64URL.from(parts[4]).decode()

        val headerJson = String(base64UrlDecode(parts[0]))
        val header = JSONObject(headerJson)

        val alg = header.optString("alg")
        val enc = header.optString("enc")

        Log.d("Values---", "$alg $enc")

        val headerB64 = parts[0]
        val iv = base64UrlDecode(parts[2])
        val cipherText = base64UrlDecode(parts[3])
        val tag = base64UrlDecode(parts[4])

        require(alg.isNotEmpty() && enc.isNotEmpty()) {
            "Missing alg or enc in JWE header"
        }

        val encryptedKey = base64UrlDecode(parts[1])

        val cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-1AndMGF1Padding")
        val oeapSpec = OAEPParameterSpec(
            "SHA-1",
            "MGF1",
            MGF1ParameterSpec.SHA1,
            PSource.PSpecified.DEFAULT
        )
        cipher.init(Cipher.DECRYPT_MODE, privateKey, oeapSpec)
        val cekBytes = cipher.doFinal(encryptedKey)

        val cek = SecretKeySpec(cekBytes, "AES")


        val aesCipher = Cipher.getInstance("AES/GCM/NoPadding")
        val gcmSpec = GCMParameterSpec(128, iv)

        aesCipher.init(Cipher.DECRYPT_MODE, cek, gcmSpec)

        // 🔴 THIS LINE WAS MISSING
        aesCipher.updateAAD(headerB64.toByteArray(Charsets.US_ASCII))

        val combined = cipherText + tag
        val plainBytes = aesCipher.doFinal(combined)

        return String(plainBytes, Charsets.UTF_8)

    }

    fun decryptJwe(
        compactJwe: String,
        privateKey: PrivateKey
    ): String {

        val jweObject = JWEObject.parse(compactJwe)
        jweObject.decrypt(RSADecrypter(privateKey))
        return jweObject.payload.toString()
    }


    private fun base64UrlDecode(input: String): ByteArray {
        return Base64.decode(
            input,
            Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP
        )
    }


}