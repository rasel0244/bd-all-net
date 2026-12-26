package com.bdallnet.vpn.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Device-local storage for the Export Config backup password.
 *
 * The password is encrypted with an AES-256-GCM key held by Android Keystore
 * (non-exportable) and only the ciphertext + IV are persisted in app-private
 * SharedPreferences. The plaintext password is never written to exported
 * backup files or logs.
 */
object ExportPasswordStore {

    private const val KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "bd_export_backup_password_v1"
    private const val PREFS = "bd_export_password_prefs"
    private const val KEY_CIPHERTEXT = "password_ciphertext"
    private const val KEY_IV = "password_iv"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val TAG_BITS = 128

    private fun existingKey(): SecretKey? = runCatching {
        val keyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        val key = keyStore.getKey(KEY_ALIAS, null) as? SecretKey
        key
    }.getOrNull()

    private fun getOrCreateKey(): SecretKey {
        existingKey()?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }

    /** Returns the saved password, or null when none is stored or it cannot be decrypted. */
    fun load(context: Context): String? {
        val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val ciphertext = prefs.getString(KEY_CIPHERTEXT, null) ?: return null
        val iv = prefs.getString(KEY_IV, null) ?: return null
        val key = existingKey() ?: return null
        return runCatching {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(
                Cipher.DECRYPT_MODE,
                key,
                GCMParameterSpec(TAG_BITS, Base64.decode(iv, Base64.NO_WRAP))
            )
            val plainBytes = cipher.doFinal(Base64.decode(ciphertext, Base64.NO_WRAP))
            try {
                String(plainBytes, Charsets.UTF_8)
            } finally {
                plainBytes.fill(0)
            }
        }.getOrNull()?.takeIf { it.isNotEmpty() }
    }

    /** Encrypts and persists the export password. Failures are ignored so export still works. */
    fun save(context: Context, password: String) {
        if (password.isEmpty()) return
        val plainBytes = password.toByteArray(Charsets.UTF_8)
        try {
            val key = getOrCreateKey()
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val ciphertext = cipher.doFinal(plainBytes)
            val iv = cipher.iv
            context.applicationContext
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_CIPHERTEXT, Base64.encodeToString(ciphertext, Base64.NO_WRAP))
                .putString(KEY_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
                .apply()
        } catch (_: Throwable) {
            // Keystore unavailable: keep existing export flow unchanged.
        } finally {
            plainBytes.fill(0)
        }
    }
}
