package com.uidai.aadhaarwallet

import android.os.Bundle
import android.util.Log
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.tooling.preview.Preview
import com.uidai.aadhaarwallet.AadhaarWalletApplication.Companion.TAG
import com.uidai.aadhaarwallet.ui.theme.AadhaarWalletTheme
import org.json.JSONObject
import java.security.KeyStore
import kotlin.math.min

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            AadhaarWalletTheme {
                Scaffold(modifier = Modifier.fillMaxSize()) { innerPadding ->
                    Greeting(
                        name = "Android",
                        modifier = Modifier.padding(innerPadding)
                    )
                }
            }
        }

//        val credentialResponse = intent.data?.getQueryParameter("credential_response")
//
//        Log.d( TAG,"Reached MainActivity"  )
//        Log.d( TAG,credentialResponse ?: ""  )
//
//        if(credentialResponse != null){
//
//            val jwsJob = JSONObject(credentialResponse)
//            val jwsString = jwsJob.getString("provisioning_data_jws")
//
//            val alias = "AadhaarWallet"
//
//            val keyStore = KeyStore.getInstance("AndroidKeyStore")
//            keyStore.load(null)
//
//            if (keyStore.containsAlias(alias)) {
//                val entry = keyStore.getEntry(alias, null) as KeyStore.PrivateKeyEntry
//                val privateKey = entry.privateKey
//
//                try {
//                    val payload = JwsVerifier.verifyAndGetPayload(
//                        context = this,
//                        jwsCompact = jwsString,
//                        jwksAssetFile = "uidai_pub_jwks.json"
//                    )
//                    logLong("JWS", "Verified payload:\n$payload")
//
//                    val payloadJob = JSONObject(payload)
//                    val encryptedRequest = payloadJob.getString("encrypted_credential_payload")
//
//                    val decryptedJson = JweDecryptor.decrypt(
//                        compactJwe = encryptedRequest, // NOT base64
//                        privateKey = privateKey
//                    )
//                    logLong("JWS", "Decrypted JSON:\n$decryptedJson")
//
//                } catch (e: SecurityException) {
//                    Log.e("JWS", "Verification failed", e)
//                }
//            }
//
//        } else {
//            Toast.makeText(this, "Empty Credential Recieved", Toast.LENGTH_LONG ).show()
//        }


    }

}

@Composable
fun Greeting(name: String, modifier: Modifier = Modifier) {
    Text(
        text = "Hello $name!",
        modifier = modifier
    )
}

@Preview(showBackground = true)
@Composable
fun GreetingPreview() {
    AadhaarWalletTheme {
        Greeting("Android")
    }
}