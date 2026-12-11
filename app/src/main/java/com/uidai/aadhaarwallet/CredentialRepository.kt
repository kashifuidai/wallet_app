package com.uidai.aadhaarwallet

import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

class CredentialRepository {

    class IssuanceRegistryData(
        val icon: ByteArray, // Entry icon for display
        val title: String, // Entry subtitle for display
        val subtitle: String?, // Entry subtitle for display
        val issuerAllowlist: List<String>?,
    ) {
        fun toRegistryDatabase(): ByteArray {
            val out = ByteArrayOutputStream()

            // Write the offset to the json
            val jsonOffset = 4 + icon.size
            val buffer = ByteBuffer.allocate(4)
            buffer.order(ByteOrder.LITTLE_ENDIAN)
            buffer.putInt(jsonOffset)
            out.write(buffer.array())

            // Write the icons, currently write just one, being the wallet logo
            out.write(icon)

            val json = JSONObject().apply {
                put("display", JSONObject().apply {
                    put(TITLE, title)
                    putOpt(SUBTITLE, subtitle)
                    val iconJson = JSONObject().apply {
                        put(START, 4)
                        put(LENGTH, icon.size)
                    } // Hardcoded for now
                    put(ICON, iconJson)
                })
                if (issuerAllowlist != null) {
                    val capabilities = JSONObject()
                    for (iss in issuerAllowlist) {
                        capabilities.put(iss, JSONObject())
                    }
                    put("capabilities", capabilities)
                }
            }
            out.write(json.toString().toByteArray())
            return out.toByteArray()
        }
    }

    companion object {
        const val TAG = "CredentialRepository"

        // Wasm database json keys
        const val CREDENTIALS = "credentials"
        const val ID = "id"
        const val TITLE = "title"
        const val SUBTITLE = "subtitle"
        const val ICON = "icon"
        const val START = "start"
        const val LENGTH = "length"
        const val NAMESPACES = "namespaces"
        const val PATHS = "paths"
        const val VALUE = "value"
        const val DISPLAY = "display"
        const val DISPLAY_VALUE = "display_value"
    }
}