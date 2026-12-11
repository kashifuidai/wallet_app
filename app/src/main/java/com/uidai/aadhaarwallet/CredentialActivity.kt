package com.uidai.aadhaarwallet

import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.service.credentials.CredentialProviderService
import android.util.Base64
import android.util.Log
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.core.net.toUri
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.credentials.CreateCredentialRequest
import androidx.credentials.CreateCredentialRequest.DisplayInfo
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.ProviderCreateCredentialRequest
import org.json.JSONArray
import org.json.JSONObject
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PublicKey
import java.security.cert.X509Certificate
import java.security.interfaces.RSAPublicKey
import java.security.spec.RSAKeyGenParameterSpec
import java.util.Calendar
import java.util.Date
import java.util.UUID
import javax.security.auth.x500.X500Principal

@Suppress("RestrictedApi")
class CredentialActivity : ComponentActivity() {

    companion object {
        const val TAG = "CredentialActivity"
    }


    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        setContent {
            Scaffold(Modifier.fillMaxSize()) { paddingValues ->
                Text("Credential Issuance Activity", modifier = Modifier.padding(paddingValues))
            }
        }


        Log.d(TAG, "New CredentialActivity")
        val request = toRequest(intent)

        if (request == null) {
            Log.e(TAG, "[CredentialActivity] Got empty request!")
            finish()
            return
        }

        try {

            val requestJsonString: String = request.callingRequest.credentialData.getString(
                "androidx.credentials.BUNDLE_KEY_REQUEST_JSON"
            )!!
            Log.d(
                AadhaarWalletApplication.TAG,
                "Request json received: $requestJsonString"
            )

            val requestJson = JSONObject(requestJsonString)
            require(requestJson.has("requests")) { "request json missing required field `requests`" }
            val requestsJson = requestJson.getJSONArray("requests")

            for (i in 0..<requestsJson.length()) {
                val digitalCredentialCreateRequest = requestsJson.getJSONObject(i)
                require(digitalCredentialCreateRequest.has("protocol")) { "request json missing required field protocol" }
                require(digitalCredentialCreateRequest.has("data")) { "request json missing required field data" }

                if (setOf("openid4vci1.0", "openid4vci", "openid4vci-v1").contains(
                        digitalCredentialCreateRequest.getString("protocol")
                    )
                ) {

                    val dataJob = digitalCredentialCreateRequest?.optJSONObject("data")
                    val grantsJob = dataJob?.optJSONObject("grants")
                    val authorizationCodeJob = grantsJob?.optJSONObject("authorization_code")
                    val nonce = authorizationCodeJob?.optString("issuer_state") ?: ""

                    val hasStrongBox = packageManager.hasSystemFeature(
                        PackageManager.FEATURE_STRONGBOX_KEYSTORE
                    )

                    val alias = "AadhaarWallet"
                    val softwareKeyalias = "SoftwareKey"

                    val keyStore = KeyStore.getInstance("AndroidKeyStore")
                    keyStore.load(null)
                    keyStore.deleteEntry(alias)

                    generateKeyPair(nonce)
                    //createAsymmetricKeyPair(softwareKeyalias)

//                    val keyPairGenerator =
//                        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore")
//                    val keyGenParameterSpec = KeyGenParameterSpec.Builder(
//                        alias,
//                        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
//                    )
//                        .setBlockModes(KeyProperties.BLOCK_MODE_ECB)
//                        .setDigests(KeyProperties.DIGEST_SHA256)
//                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
//                        .setAttestationChallenge(nonce.toByteArray())
//                        .apply { if (hasStrongBox) setIsStrongBoxBacked(true) }
//
//
//                    keyPairGenerator.initialize(keyGenParameterSpec.build())
//                    keyPairGenerator.generateKeyPair()

                    val entry = keyStore.getEntry(alias, null) as KeyStore.PrivateKeyEntry
                    val publicKey = entry.certificate.publicKey

                    val privateKey = entry.privateKey

                    Log.d("KEY", "Algorithm = ${privateKey.algorithm}")
                    Log.d("KEY", "Format = ${privateKey.format}") // will be null for keystore

                    val cert = entry.certificate as X509Certificate
                    val keyUsage = cert.keyUsage
                    Log.d("KEY", "KeyUsage = ${keyUsage?.joinToString()}")


//                    val softwareKeyEntry = keyStore.getEntry(softwareKeyalias, null) as KeyStore.PrivateKeyEntry
//                    val publicKey = softwareKeyEntry.certificate.publicKey

                    val credentialResponseEncryption =
                        buildCredentialResponseEncryption(publicKey)

                    val certChain = entry.certificateChain
                    val base64Chain = certChain.map { cert ->
                        Base64.encodeToString(cert.encoded, Base64.NO_WRAP)
                    }

                    val jsonArray = JSONArray()
                    val chainArray = JSONArray()

                    base64Chain.forEach { chainArray.put(it) }
                    jsonArray.put(chainArray)

                    // 3. Build JSON
                    val request = JSONObject().apply {

                        put("credential_identifier", "1_${UUID.randomUUID()}")
                        put("credential_configuration_id", "")
                        put("credential_type", "mdoc") //mdoc or sd-jwt

                        put(
                            "proof",
                            JSONObject().apply {
                                put("proof_type", "attestation")
                                put(
                                    "attestation",
                                    JSONObject().apply {
                                        put(
                                            "android_keystore_attestation",
                                            jsonArray
                                        )
                                    }.toString()
                                )
                            }
                        )

                        put(
                            "credential_response_encryption",
                            credentialResponseEncryption
                        )
                    }

                    val credentialRequestJson = request.toString()

                    Log.d("AAA", "credentialRequest=========" + credentialRequestJson)

                    val jwksJson = //assets.open("uidai_pub_jwks.json")
                        assets.open("uidai_pub_jwks_prod.json")
                        .bufferedReader()
                        .use { it.readText() }

                    val encryptedRequest = JweEncryptor.encryptAndBase64(
                        plainJson = credentialRequestJson,
                        jwksJson = jwksJson
                    )

                    Log.d("AAA", "encryptedRequest=========" + encryptedRequest)


//                    val deepLink = "https://uidai.gov.in/app/credentialRequest/com.uidai.aadhaarwallet?data=${
//                        Uri.encode(encryptedRequest)
//                    }".toUri()

                    // Calling app sends its own package so wallet knows who to respond to
                    val deepLink = "https://uidai.gov.in/app/credentialRequest?clientPackage=${this.packageName}&data=${
                        Uri.encode(encryptedRequest)
                    }".toUri()

                    val deepLinkUri =
                        "appverifier://launch?credential_request=${Uri.encode(encryptedRequest)}".toUri()

                    try {
                        val intent = Intent(Intent.ACTION_VIEW, deepLink)
                        //intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        startActivity(intent)
                        Toast.makeText(
                            this@CredentialActivity,
                            "sending deep link",
                            Toast.LENGTH_SHORT
                        ).show()
                        this@CredentialActivity.finish()
                    } catch (e: Exception) {
                        Toast.makeText(this@CredentialActivity, "exception", Toast.LENGTH_SHORT)
                            .show()
                        e.printStackTrace()
                    }

                }
            }
        } catch (e: Exception) {
            Log.e(AadhaarWalletApplication.TAG, "Exception processing request", e)
        }


    }


    private fun generateKeyPair(nonce: String) {
        val keyStore = KeyStore.getInstance("AndroidKeyStore")
        keyStore.load(null)
        try {
            generateKeyPairInternal(true, nonce)
        } catch (e: StrongBoxUnavailableException) {
            Log.d(
                "MainActivity",
                "StrongBox unavailable, falling back to normal Keystore: $e"
            )
            generateKeyPairInternal(false, nonce)
        } catch (e: Exception) {
            Log.d("MainActivity", "Failed to generate key pair: $e")
        }

    }

    private fun generateKeyPairInternal(useStrongBox: Boolean, nonce: String) {
        val alias = "AadhaarWallet"

        val keyPairGenerator =
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore")

        val keyGenParameterSpec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_ECB)
            .setDigests(KeyProperties.DIGEST_SHA1)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
            .apply { if (useStrongBox) setIsStrongBoxBacked(true) }

        try {
            keyGenParameterSpec.setAttestationChallenge(nonce.toByteArray())
        } catch (e: Exception) {
            Log.d("CredentialActivity", "Cannot set attestation challenge: $e")
        }

        keyPairGenerator.initialize(keyGenParameterSpec.build())
        keyPairGenerator.generateKeyPair()
    }

    fun createAsymmetricKeyPair(alias : String) {
        val keyPairGenerator = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore"
        )
        keyPairGenerator.initialize(
            KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_ECB)
                .setDigests(KeyProperties.DIGEST_SHA1)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                .build()
        )
        keyPairGenerator.generateKeyPair()
    }

    fun toRequest(intent: Intent): ProviderCreateCredentialRequest? {
        val tmpRequestInto = DisplayInfo("userId")
        if (Build.VERSION.SDK_INT >= 34) {
            val request = intent.getParcelableExtra(
                CredentialProviderService.EXTRA_CREATE_CREDENTIAL_REQUEST,
                android.service.credentials.CreateCredentialRequest::class.java
            ) ?: return null
            return try {
                ProviderCreateCredentialRequest(
                    callingRequest =
                        CreateCredentialRequest.createFrom(
                            request.type,
                            request.data.apply {
                                putBundle(
                                    DisplayInfo.BUNDLE_KEY_REQUEST_DISPLAY_INFO,
                                    tmpRequestInto.toBundle(),
                                )
                            },
                            request.data,
                            requireSystemProvider = false,
                            request.callingAppInfo.origin
                        ),
                    callingAppInfo =
                        CallingAppInfo.create(
                            request.callingAppInfo.packageName,
                            request.callingAppInfo.signingInfo,
                            request.callingAppInfo.origin
                        ),
                    biometricPromptResult = null
                )
            } catch (e: IllegalArgumentException) {
                return null
            }
        } else {
            val requestBundle = intent.getBundleExtra(
                "android.service.credentials.extra.CREATE_CREDENTIAL_REQUEST"
            ) ?: return null
            val requestDataBundle = requestBundle.getBundle(
                "androidx.credentials.provider.extra.CREATE_REQUEST_CREDENTIAL_DATA"
            ) ?: Bundle()
            requestDataBundle.putBundle(
                DisplayInfo.BUNDLE_KEY_REQUEST_DISPLAY_INFO,
                tmpRequestInto.toBundle(),
            )
            requestBundle.putBundle(
                "androidx.credentials.provider.extra.CREATE_REQUEST_CREDENTIAL_DATA",
                requestDataBundle
            )
            return try {
                ProviderCreateCredentialRequest.fromBundle(requestBundle)
            } catch (e: Exception) {
                Log.e(TAG, "Parsing error", e)
                null
            }
        }
    }

    fun buildCredentialResponseEncryption(publicKey: PublicKey): JSONObject {
        val kid = UUID.randomUUID().toString().replace("-", "").uppercase()

        val jwk = rsaPublicKeyToJwk(publicKey, kid)

        return JSONObject().apply {
            put("jwk", jwk)
            put("enc", "A256GCM")
            put("zip", "none")
        }
    }

    fun rsaPublicKeyToJwk(
        publicKey: PublicKey,
        kid: String
    ): JSONObject {
        val rsaKey = publicKey as RSAPublicKey

        val n = base64Url(rsaKey.modulus.toByteArray().stripLeadingZero())
        val e = base64Url(rsaKey.publicExponent.toByteArray())

        return JSONObject().apply {
            put("kty", "RSA")
            put("kid", kid)
            put("use", "enc")
            //put("alg", "RSA-OAEP-256")
            put("alg", "RSA-OAEP")
            put("n", n)
            put("e", e)
        }
    }

    private fun base64Url(bytes: ByteArray): String =
        Base64.encodeToString(
            bytes,
            Base64.NO_PADDING or Base64.NO_WRAP or Base64.URL_SAFE
        )

    private fun ByteArray.stripLeadingZero(): ByteArray {
        return if (this.size > 1 && this[0] == 0.toByte()) {
            copyOfRange(1, size)
        } else {
            this
        }
    }

}