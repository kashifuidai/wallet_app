package com.uidai.aadhaarwallet

import android.os.Bundle
import android.util.Log
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.appcompat.app.AppCompatActivity
import com.uidai.aadhaarwallet.AadhaarWalletApplication.Companion.TAG
import org.json.JSONObject
import java.security.KeyStore

class CredentialResponseActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val credentialResponse = intent.data?.getQueryParameter("credential_response")

        Log.d( TAG,"Reached CredentialResponseActivity"  )
        Log.d( TAG,credentialResponse ?: ""  )

        if(credentialResponse != null) {

            //val jwsJob = JSONObject(credentialResponse)
            val jwsString = credentialResponse

            val alias = "AadhaarWallet"
            val softwareKeyalias = "SoftwareKey"


            val keyStore = KeyStore.getInstance("AndroidKeyStore")
            keyStore.load(null)

            if (keyStore.containsAlias(alias)) {
                val entry = keyStore.getEntry(alias, null) as KeyStore.PrivateKeyEntry
                val privateKey = entry.privateKey

                try {
                    val payload = JwsVerifier.verifyAndGetPayload(
                        context = this,
                        jwsCompact = jwsString,
                        //jwksAssetFile = "uidai_pub_jwks.json"
                       jwksAssetFile = "uidai_pub_jwks_prod.json"
                    )
                    logLong("JWS", "Verified payload:\n$payload")

                    val payloadJob = JSONObject(payload)
                    val encryptedRequest = payloadJob.getString("encrypted_credential_payload")

                    val decryptedJson = JweDecryptor.decryptJwe(
                        compactJwe = encryptedRequest, // NOT base64
                        privateKey = privateKey
                    )
                    logLong("JWS", "Decrypted JSON:\n$decryptedJson")

                } catch (e: SecurityException) {
                    Log.e("JWS", "Verification failed", e)
                }
            }

        } else {
            Toast.makeText(this, "Empty Credential Recieved", Toast.LENGTH_LONG ).show()
        }


    }

    fun logLong(tag: String, message: String) {
        val chunkSize = 4000
        var i = 0
        while (i < message.length) {
            Log.d(tag, message.substring(i, minOf(message.length, i + chunkSize)))
            i += chunkSize
        }
    }
}