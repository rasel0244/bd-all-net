package com.bdallnet.vpn.data

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import com.bdallnet.vpn.model.Profile
import com.bdallnet.vpn.util.HardwareId
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import java.security.MessageDigest
import java.security.SecureRandom

/** User-facing error for encrypted .bd backup export/import. */
class BackupException(message: String) : Exception(message)

/** Security mode selected for a `.bd` backup. */
enum class BackupSecurityMode(val label: String) {
    HARDWARE_ID_LOCK("Hardware ID Lock"),
    PASSWORD_ONLY("Password Only Lock")
}

data class ParsedBackup(
    val profiles: List<Profile>,
    val activeId: String?,
    val mode: BackupSecurityMode = BackupSecurityMode.PASSWORD_ONLY,
    val hardwareId: String? = null,
    /** Original export display name stored inside the encrypted payload (v2+). */
    val originalFileName: String? = null
)

/**
 * AES-256-GCM encrypted `.bd` backup container.
 *
 * Legacy format version 1 (password only):
 *   magic "BDBK" (4) | version 1 (1) | kdf 1 = PBKDF2-HMAC-SHA256 (1)
 *   | iterations (4, big-endian) | salt length 16 (1) | nonce length 12 (1)
 *   | salt (16) | nonce (12) | AES-GCM ciphertext + 16-byte tag
 *
 * Current format version 2 (adds security mode + hardware binding):
 *   magic "BDBK" (4) | version 2 (1) | kdf 1 = PBKDF2-HMAC-SHA256 (1)
 *   | iterations (4, big-endian) | salt length 16 (1) | nonce length 12 (1)
 *   | mode (1: password only, 2: hardware ID lock) | hwId length (1)
 *   | salt (16) | nonce (12) | hwId bytes (0 when not bound)
 *   | AES-GCM ciphertext + 16-byte tag
 *
 * The header through the nonce/hardware ID is authenticated as GCM associated
 * data, so any header or ciphertext modification fails decryption. The key is
 * derived from the user's password with a fresh random salt per export; a
 * fresh random 96-bit nonce is used for every export. The password is never
 * written into the file or persisted. Hardware ID Lock stores the app-scoped
 * hardware ID in the authenticated header and refuses to decrypt on any device
 * whose current hardware ID does not match.
 */
object BackupManager {

    const val EXTENSION = ".bd"
    const val MIME_TYPE = "application/octet-stream"
    const val MIN_PASSWORD_LENGTH = 8

    private const val MAGIC = "BDBK"
    private const val VERSION_LEGACY: Byte = 1
    private const val VERSION_CURRENT: Byte = 2
    private const val KDF_PBKDF2_SHA256: Byte = 1
    private const val MODE_PASSWORD_ONLY: Byte = 1
    private const val MODE_HARDWARE_ID_LOCK: Byte = 2
    private const val ITERATIONS = 210_000
    private const val MIN_ITERATIONS = 100_000
    private const val MAX_ITERATIONS = 2_000_000
    private const val SALT_LEN = 16
    private const val NONCE_LEN = 12
    private const val TAG_LEN = 16
    private const val KEY_LEN = 32
    private const val LEGACY_HEADER_LEN = 4 + 1 + 1 + 4 + 1 + 1 + SALT_LEN + NONCE_LEN
    private const val V2_BASE_HEADER_LEN = 4 + 1 + 1 + 4 + 1 + 1 + 1 + 1 + SALT_LEN + NONCE_LEN
    private const val MAX_HW_BYTES = 128
    private const val MAX_FILE_BYTES = 4 * 1024 * 1024
    private const val MAX_PROFILES = 500

    /** Authenticated, encrypted JSON metadata key holding the export file name. */
    private const val KEY_BACKUP_FILE_NAME = "backupFileName"

    private val random = SecureRandom()

    fun suggestedFileName(): String {
        val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
        return "bd-all-net-backup-$stamp$EXTENSION"
    }

    fun isBackupFileName(name: String): Boolean =
        name.lowercase(Locale.ROOT).endsWith(EXTENSION)

    /**
     * Stable identity of an encrypted `.bd` backup derived from its exact file
     * bytes. The same backup file always produces the same fingerprint in both
     * Password Only Lock and Hardware ID Lock modes; a separately exported
     * backup file (fresh salt/nonce) produces a different fingerprint even when
     * its display name matches.
     */
    fun fingerprint(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val out = StringBuilder(digest.size * 2)
        digest.forEach { b ->
            val value = b.toInt() and 0xFF
            out.append("0123456789abcdef"[value ushr 4])
            out.append("0123456789abcdef"[value and 0x0F])
        }
        return out.toString()
    }

    private fun queryDisplayName(context: Context, uri: Uri): String? {
        // First query the standard OpenableColumns.DISPLAY_NAME projection;
        // some custom providers reject explicit projections, so retry with a
        // null projection and read the same column from the full row.
        val projections = arrayOf<Array<String>?>(arrayOf(OpenableColumns.DISPLAY_NAME), null)
        for (projection in projections) {
            val name = runCatching {
                context.contentResolver.query(
                    uri,
                    projection,
                    null,
                    null,
                    null
                )?.use { cursor ->
                    if (!cursor.moveToFirst()) return@use null
                    val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (index >= 0) cursor.getString(index) else null
                }
            }.getOrNull()
            if (!name.isNullOrBlank()) return name
        }
        return null
    }

    fun displayName(context: Context, uri: Uri): String {
        val queried = queryDisplayName(context, uri)
        val candidate = queried?.takeIf { it.isNotBlank() }
            ?: uri.lastPathSegment?.takeIf { it.isNotBlank() }
        val base = candidate?.let(BackupFileNames::baseName)
        return BackupFileNames.sanitizeStandalone(base)
            ?: BackupFileNames.FALLBACK_BACKUP_NAME
    }

    /**
     * Resolve the filename shown in the Import Config dialog. Normal document
     * providers already return the exact original filename. When a provider
     * exposes a generated cache name (for example Telegram's
     * 5_6165870889976997178.bd), recover the original name from the local
     * export history or the backup's authenticated filename metadata using the
     * device-local saved export password, without ever showing the generated ID.
     */
    fun resolveBackupNameForDialog(
        context: Context,
        uri: Uri,
        selectedName: String
    ): String {
        val friendly = BackupFileNames.friendlySelectedName(selectedName)
        if (!BackupFileNames.isGeneratedCacheFileName(selectedName)) return friendly
        val bytes = runCatching { readBytes(context, uri) }.getOrNull() ?: return friendly
        val backupFingerprint = fingerprint(bytes)
        BackupExportNameStore.lookup(context, backupFingerprint)?.let { remembered ->
            BackupFileNames.safeOriginalFileName(remembered)?.let { return it }
        }
        val savedPassword = ExportPasswordStore.load(context)
        if (!savedPassword.isNullOrEmpty()) {
            val original = runCatching {
                decrypt(bytes, savedPassword, HardwareId.raw(context)).originalFileName
            }.getOrNull()
            BackupFileNames.safeOriginalFileName(original)?.let { return it }
        }
        return friendly
    }

    /**
     * Pick the locked-config display name to restore after decryption.
     *
     * A file exported by this version carries its exact original display name
     * inside the encrypted payload; prefer it over the possibly renamed file
     * currently selected from storage. Legacy backups without metadata keep
     * using the selected file's display name, but generated cache/provider
     * names are never displayed.
     */
    fun resolveImportedFileName(originalFileName: String?, selectedDisplayName: String): String =
        BackupFileNames.resolveImportedFileName(originalFileName, selectedDisplayName)

    /** Export passwords must be at least 8 characters; there is no confirm field. */
    fun validatePassword(password: String): String? {
        if (password.length < MIN_PASSWORD_LENGTH) {
            return "Password must be at least $MIN_PASSWORD_LENGTH characters"
        }
        return null
    }

    fun encrypt(
        plainJson: String,
        password: String,
        mode: BackupSecurityMode = BackupSecurityMode.PASSWORD_ONLY,
        hardwareId: String? = null,
        originalFileName: String? = null
    ): ByteArray {
        if (password.length < MIN_PASSWORD_LENGTH) {
            throw BackupException("Password must be at least $MIN_PASSWORD_LENGTH characters.")
        }
        val boundId = when (mode) {
            BackupSecurityMode.HARDWARE_ID_LOCK -> {
                val id = hardwareId?.trim()?.uppercase(Locale.ROOT).orEmpty()
                if (id.isBlank()) {
                    throw BackupException("Hardware ID is unavailable on this device.")
                }
                id
            }
            BackupSecurityMode.PASSWORD_ONLY -> ""
        }
        val hwBytes = boundId.toByteArray(Charsets.UTF_8)
        if (hwBytes.size > MAX_HW_BYTES) {
            throw BackupException("Hardware ID is too long for a backup header.")
        }
        val modeByte = when (mode) {
            BackupSecurityMode.HARDWARE_ID_LOCK -> MODE_HARDWARE_ID_LOCK
            BackupSecurityMode.PASSWORD_ONLY -> MODE_PASSWORD_ONLY
        }

        val payload = embedOriginalFileName(plainJson, originalFileName)
        val salt = ByteArray(SALT_LEN).also { random.nextBytes(it) }
        val nonce = ByteArray(NONCE_LEN).also { random.nextBytes(it) }

        val headerOut = ByteArrayOutputStream()
        headerOut.write(MAGIC.toByteArray(Charsets.US_ASCII))
        headerOut.write(VERSION_CURRENT.toInt())
        headerOut.write(KDF_PBKDF2_SHA256.toInt())
        headerOut.write((ITERATIONS ushr 24) and 0xFF)
        headerOut.write((ITERATIONS ushr 16) and 0xFF)
        headerOut.write((ITERATIONS ushr 8) and 0xFF)
        headerOut.write(ITERATIONS and 0xFF)
        headerOut.write(SALT_LEN)
        headerOut.write(NONCE_LEN)
        headerOut.write(modeByte.toInt())
        headerOut.write(hwBytes.size)
        headerOut.write(salt)
        headerOut.write(nonce)
        headerOut.write(hwBytes)
        val header = headerOut.toByteArray()

        val passwordBytes = password.toByteArray(Charsets.UTF_8)
        var key: ByteArray? = null
        try {
            key = pbkdf2HmacSha256(passwordBytes, salt, ITERATIONS, KEY_LEN)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(key, "AES"),
                GCMParameterSpec(128, nonce)
            )
            cipher.updateAAD(header)
            val ciphertext = cipher.doFinal(payload.toByteArray(Charsets.UTF_8))
            val out = ByteArrayOutputStream(header.size + ciphertext.size)
            out.write(header)
            out.write(ciphertext)
            return out.toByteArray()
        } catch (e: BackupException) {
            throw e
        } catch (t: Throwable) {
            throw BackupException("Could not encrypt backup: ${t.message ?: "crypto failure"}")
        } finally {
            passwordBytes.fill(0)
            key?.fill(0)
        }
    }

    /**
     * Store the exact original display name inside the encrypted JSON payload.
     * It is therefore authenticated by AES-GCM along with the profiles and is
     * never present in plaintext in the file header.
     */
    private fun embedOriginalFileName(plainJson: String, originalFileName: String?): String {
        val name = originalFileName?.takeIf { it.isNotBlank() } ?: return plainJson
        return try {
            val root = JSONObject(plainJson)
            root.put(KEY_BACKUP_FILE_NAME, name)
            root.toString(2)
        } catch (_: Throwable) {
            plainJson
        }
    }

    fun decrypt(
        bytes: ByteArray,
        password: String,
        currentHardwareId: String
    ): ParsedBackup {
        if (bytes.size < 5) {
            throw BackupException("Not a valid .bd backup file (file is too short).")
        }
        val magic = String(bytes, 0, 4, Charsets.US_ASCII)
        if (magic != MAGIC) {
            throw BackupException("Not a valid encrypted .bd backup file.")
        }
        val version = bytes[4].toInt() and 0xFF
        return when (version) {
            VERSION_LEGACY.toInt() -> decryptLegacy(bytes, password)
            VERSION_CURRENT.toInt() -> decryptV2(bytes, password, currentHardwareId)
            else -> throw BackupException("Unsupported .bd backup version ($version).")
        }
    }

    private fun decryptLegacy(bytes: ByteArray, password: String): ParsedBackup {
        if (bytes.size < LEGACY_HEADER_LEN + TAG_LEN) {
            throw BackupException("Not a valid .bd backup file (file is too short).")
        }
        val kdf = bytes[5].toInt() and 0xFF
        if (kdf != KDF_PBKDF2_SHA256.toInt()) {
            throw BackupException("Unsupported backup key derivation method.")
        }
        val iterations = readIterations(bytes)
        if (iterations !in MIN_ITERATIONS..MAX_ITERATIONS) {
            throw BackupException("Backup file has an invalid key-derivation setting.")
        }
        val saltLen = bytes[10].toInt() and 0xFF
        val nonceLen = bytes[11].toInt() and 0xFF
        if (saltLen != SALT_LEN || nonceLen != NONCE_LEN) {
            throw BackupException("Backup file header is damaged or unsupported.")
        }
        val salt = bytes.copyOfRange(12, 12 + SALT_LEN)
        val nonce = bytes.copyOfRange(12 + SALT_LEN, 12 + SALT_LEN + NONCE_LEN)
        val header = bytes.copyOfRange(0, LEGACY_HEADER_LEN)
        val ciphertext = bytes.copyOfRange(LEGACY_HEADER_LEN, bytes.size)
        val plain = decryptAesGcm(header, ciphertext, salt, nonce, iterations, password)
        val parsed = parsePlainJson(plain)
        // Legacy .bd files predate Hardware ID Lock and are password-only.
        return parsed.copy(mode = BackupSecurityMode.PASSWORD_ONLY, hardwareId = null)
    }

    private fun decryptV2(
        bytes: ByteArray,
        password: String,
        currentHardwareId: String
    ): ParsedBackup {
        if (bytes.size < V2_BASE_HEADER_LEN + TAG_LEN) {
            throw BackupException("Not a valid .bd backup file (file is too short).")
        }
        val kdf = bytes[5].toInt() and 0xFF
        if (kdf != KDF_PBKDF2_SHA256.toInt()) {
            throw BackupException("Unsupported backup key derivation method.")
        }
        val iterations = readIterations(bytes)
        if (iterations !in MIN_ITERATIONS..MAX_ITERATIONS) {
            throw BackupException("Backup file has an invalid key-derivation setting.")
        }
        val saltLen = bytes[10].toInt() and 0xFF
        val nonceLen = bytes[11].toInt() and 0xFF
        if (saltLen != SALT_LEN || nonceLen != NONCE_LEN) {
            throw BackupException("Backup file header is damaged or unsupported.")
        }
        val modeByte = bytes[12].toInt() and 0xFF
        val mode = when (modeByte) {
            MODE_PASSWORD_ONLY.toInt() -> BackupSecurityMode.PASSWORD_ONLY
            MODE_HARDWARE_ID_LOCK.toInt() -> BackupSecurityMode.HARDWARE_ID_LOCK
            else -> throw BackupException("Backup file uses an unknown security mode.")
        }
        val hwLen = bytes[13].toInt() and 0xFF
        if (mode == BackupSecurityMode.PASSWORD_ONLY && hwLen != 0) {
            throw BackupException("Backup file header is damaged or unsupported.")
        }
        if (mode == BackupSecurityMode.HARDWARE_ID_LOCK &&
            (hwLen == 0 || hwLen > MAX_HW_BYTES)
        ) {
            throw BackupException("Backup file header is damaged or unsupported.")
        }
        val headerLen = V2_BASE_HEADER_LEN + hwLen
        if (bytes.size < headerLen + TAG_LEN) {
            throw BackupException("Not a valid .bd backup file (file is too short).")
        }
        val salt = bytes.copyOfRange(14, 14 + SALT_LEN)
        val nonce = bytes.copyOfRange(14 + SALT_LEN, 14 + SALT_LEN + NONCE_LEN)
        val storedHwId = if (hwLen > 0) {
            String(
                bytes.copyOfRange(V2_BASE_HEADER_LEN, V2_BASE_HEADER_LEN + hwLen),
                Charsets.UTF_8
            ).trim()
        } else {
            null
        }
        if (mode == BackupSecurityMode.HARDWARE_ID_LOCK) {
            val current = currentHardwareId.trim()
            if (current.isBlank() || storedHwId.isNullOrBlank() ||
                !storedHwId.equals(current, ignoreCase = true)
            ) {
                throw BackupException("This backup is locked to a different device's Hardware ID.")
            }
        }
        val header = bytes.copyOfRange(0, headerLen)
        val ciphertext = bytes.copyOfRange(headerLen, bytes.size)
        val plain = decryptAesGcm(header, ciphertext, salt, nonce, iterations, password)
        val parsed = parsePlainJson(plain)
        return parsed.copy(mode = mode, hardwareId = storedHwId)
    }

    private fun readIterations(bytes: ByteArray): Int =
        ((bytes[6].toInt() and 0xFF) shl 24) or
            ((bytes[7].toInt() and 0xFF) shl 16) or
            ((bytes[8].toInt() and 0xFF) shl 8) or
            (bytes[9].toInt() and 0xFF)

    private fun decryptAesGcm(
        header: ByteArray,
        ciphertext: ByteArray,
        salt: ByteArray,
        nonce: ByteArray,
        iterations: Int,
        password: String
    ): ByteArray {
        val passwordBytes = password.toByteArray(Charsets.UTF_8)
        var key: ByteArray? = null
        return try {
            key = pbkdf2HmacSha256(passwordBytes, salt, iterations, KEY_LEN)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(key, "AES"),
                GCMParameterSpec(128, nonce)
            )
            cipher.updateAAD(header)
            cipher.doFinal(ciphertext)
        } catch (t: Throwable) {
            throw BackupException("Incorrect password, or the backup file is damaged/modified.")
        } finally {
            passwordBytes.fill(0)
            key?.fill(0)
        }
    }

    fun readBytes(context: Context, uri: Uri): ByteArray {
        val scheme = uri.scheme?.lowercase(Locale.ROOT)
        if (scheme != "content" && scheme != "file") {
            throw BackupException("Unsupported file source. Select a .bd backup file.")
        }
        return try {
            val input = context.contentResolver.openInputStream(uri)
                ?: throw BackupException("Could not open the selected backup file.")
            input.use { readLimited(it) }
        } catch (e: BackupException) {
            throw e
        } catch (t: Throwable) {
            throw BackupException("Could not read the selected backup file: ${t.message ?: "permission denied"}")
        }
    }

    fun writeBytes(context: Context, uri: Uri, bytes: ByteArray) {
        try {
            val output = context.contentResolver.openOutputStream(uri, "wt")
                ?: throw BackupException("Could not open the selected export location.")
            output.use {
                it.write(bytes)
                it.flush()
            }
        } catch (e: BackupException) {
            throw e
        } catch (t: Throwable) {
            throw BackupException("Could not save the backup file: ${t.message ?: "write failed"}")
        }
    }

    private fun readLimited(input: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0
        while (true) {
            val read = input.read(buffer)
            if (read < 0) break
            total += read
            if (total > MAX_FILE_BYTES) {
                throw BackupException("The selected backup file is too large (limit 4 MB).")
            }
            out.write(buffer, 0, read)
        }
        return out.toByteArray()
    }

    private fun parsePlainJson(plain: ByteArray): ParsedBackup {
        val root = try {
            JSONObject(plain.toString(Charsets.UTF_8).trim().removePrefix("\uFEFF"))
        } catch (t: Throwable) {
            throw BackupException("Decrypted data is not a valid BD All Net backup.")
        }
        val app = root.optString("app")
        if (app.isNotBlank() && app != "BD All Net") {
            throw BackupException("This backup was not created by BD All Net.")
        }
        val arr = root.optJSONArray("profiles")
            ?: throw BackupException("Backup does not contain any server profiles.")
        if (arr.length() > MAX_PROFILES) {
            throw BackupException("Backup contains too many server profiles (limit $MAX_PROFILES).")
        }
        val profiles = mutableListOf<Profile>()
        for (i in 0 until arr.length()) {
            val obj = arr.optJSONObject(i)
                ?: throw BackupException("Backup profile #${i + 1} is invalid.")
            try {
                profiles += Profile.fromJson(obj)
            } catch (t: Throwable) {
                throw BackupException("Backup profile #${i + 1} could not be read: ${t.message ?: "invalid data"}")
            }
        }
        val activeId = root.optString("activeId").takeIf { it.isNotBlank() }
        val originalFileName = root.optString(KEY_BACKUP_FILE_NAME)
            .takeIf { it.isNotBlank() }
        return ParsedBackup(
            profiles = profiles,
            activeId = activeId,
            originalFileName = originalFileName
        )
    }

    /** PBKDF2-HMAC-SHA256 implemented with Mac for all supported API levels. */
    private fun pbkdf2HmacSha256(
        password: ByteArray,
        salt: ByteArray,
        iterations: Int,
        keyLength: Int
    ): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(password, "HmacSHA256"))
        val hLen = mac.macLength
        val blocks = (keyLength + hLen - 1) / hLen
        val result = ByteArray(keyLength)
        var offset = 0
        for (block in 1..blocks) {
            mac.reset()
            mac.update(salt)
            mac.update((block ushr 24).toByte())
            mac.update((block ushr 16).toByte())
            mac.update((block ushr 8).toByte())
            mac.update(block.toByte())
            var u = mac.doFinal()
            val t = u.copyOf()
            for (i in 1 until iterations) {
                u = mac.doFinal(u)
                for (j in t.indices) {
                    t[j] = (t[j].toInt() xor u[j].toInt()).toByte()
                }
            }
            val take = minOf(hLen, keyLength - offset)
            System.arraycopy(t, 0, result, offset, take)
            offset += take
        }
        return result
    }
}
