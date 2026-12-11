package com.uidai.aadhaarwallet

import android.content.Context
import com.nimbusds.jose.JWSObject
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.KeyUse
import com.nimbusds.jose.jwk.RSAKey

object JwsVerifier {

    /**
     * Verifies a signed JWS (RS256) using a JWKS stored in assets.
     *
     * @param context Android context
     * @param jwsCompact Signed JWS in compact serialization
     * @param jwksAssetFile Name of JWKS file in assets
     * @return Verified payload as String
     * @throws SecurityException if verification fails
     */
    @Throws(SecurityException::class)
    fun verifyAndGetPayload(
        context: Context,
        jwsCompact: String,
        jwksAssetFile: String
    ): String {

        // ─────────────────────────────────────────────
        // 1. Parse JWS
        // ─────────────────────────────────────────────
        val jwsObject = try {
            JWSObject.parse(jwsCompact)
        } catch (e: Exception) {
            throw SecurityException("Invalid JWS format", e)
        }

        // ─────────────────────────────────────────────
        // 2. Validate JWS header
        // ─────────────────────────────────────────────
        val header = jwsObject.header

        require(header.algorithm.name == "RS256") {
            "Unexpected JWS algorithm: ${header.algorithm.name}"
        }

        val kid = header.keyID
            ?: throw SecurityException("Missing 'kid' in JWS header")

        // ─────────────────────────────────────────────
        // 3. Load JWKS from assets
        // ─────────────────────────────────────────────
        val jwksJson = context.assets
            .open(jwksAssetFile)
            .bufferedReader()
            .use { it.readText() }

        val jwkSet = try {
            JWKSet.parse(jwksJson)
        } catch (e: Exception) {
            throw SecurityException("Invalid JWKS JSON", e)
        }

        // ─────────────────────────────────────────────
        // 4. Select correct JWK using kid
        // ─────────────────────────────────────────────
        val jwk = jwkSet.getKeyByKeyId(kid)
            ?: throw SecurityException("No matching JWK found for kid=$kid")

        require(jwk.keyUse == KeyUse.SIGNATURE) {
            "JWK is not meant for signature verification"
        }

        val rsaKey = jwk as? RSAKey
            ?: throw SecurityException("JWK is not an RSA key")

        // ─────────────────────────────────────────────
        // 5. Verify signature
        // ─────────────────────────────────────────────
        val verifier = RSASSAVerifier(rsaKey)

        val isValid = try {
            jwsObject.verify(verifier)
        } catch (e: Exception) {
            throw SecurityException("Signature verification error", e)
        }

        if (!isValid) {
            throw SecurityException("Invalid JWS signature")
        }

        // ─────────────────────────────────────────────
        // 6. Signature valid → return payload
        // ─────────────────────────────────────────────
        return jwsObject.payload.toString()
    }
}