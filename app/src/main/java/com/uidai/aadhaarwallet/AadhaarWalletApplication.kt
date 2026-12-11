package com.uidai.aadhaarwallet

import android.app.Application
import android.graphics.Bitmap
import android.util.Log
import androidx.core.graphics.drawable.toBitmap
import androidx.credentials.DigitalCredential
import androidx.credentials.ExperimentalDigitalCredentialApi
import com.google.android.gms.identitycredentials.IdentityCredentialClient
import com.google.android.gms.identitycredentials.IdentityCredentialManager
import com.google.android.gms.identitycredentials.RegisterCreationOptionsRequest
import java.io.ByteArrayOutputStream

class AadhaarWalletApplication: Application() {

    companion object {
        const val TAG = "AadhaarWalletApplication"
        lateinit var walletIcon: Bitmap

    }

    private lateinit var identityCredentialClient: IdentityCredentialClient


    @OptIn(ExperimentalDigitalCredentialApi::class)
    override fun onCreate() {
        super.onCreate()

        identityCredentialClient = IdentityCredentialManager.getClient(applicationContext)

        walletIcon = resources.getDrawable(R.drawable.ic_aadhaar_logo).toBitmap()

        identityCredentialClient.registerCreationOptions(
            RegisterCreationOptionsRequest(
                createOptions = buildIssuanceData(),
                matcher = loadIssuanceMatcher(),
                type = DigitalCredential.TYPE_DIGITAL_CREDENTIAL,
                id = "openid4vci",
                fulfillmentActionName = "",
            )
        ).addOnSuccessListener {
            Log.d(TAG, "Issuance registration succeeded.")
        }.addOnFailureListener { e ->
            Log.e(TAG, "Issuance registration failed.", e)
        }

    }

    private fun buildIssuanceData(): ByteArray {
        val walletIcon = resources.getDrawable(R.drawable.ic_aadhaar_logo).toBitmap()
        val iconBuffer = ByteArrayOutputStream()
        walletIcon.compress(Bitmap.CompressFormat.PNG, 100, iconBuffer)

        val data = CredentialRepository.IssuanceRegistryData(
            icon = iconBuffer.toByteArray(),
            title = resources.getString(R.string.app_name),
            subtitle = "Save your Aadhaar to AadhaarWallet",
            issuerAllowlist = null
        )

        return data.toRegistryDatabase()
    }

    private fun readAsset(fileName: String): ByteArray {
        val stream = assets.open(fileName)
        val data = ByteArray(stream.available())
        stream.read(data)
        stream.close()
        return data
    }

    private fun loadIssuanceMatcher(): ByteArray {
        return readAsset("provision_hardcoded.wasm")
    }


}