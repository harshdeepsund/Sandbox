package com.opsec.mediasandbox.security

import android.content.Context
import android.util.Base64
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.io.InputStream
import java.net.Proxy
import java.security.KeyStore
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

data class QuarantinedVideo(val id: String, val file: File)

class EncryptedMediaRepository(context: Context) {
    private val appContext = context.applicationContext
    private val quarantine = File(appContext.filesDir, "quarantine")
    private val random = SecureRandom()
    private val keyStore: KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private val preferences = EncryptedSharedPreferences.create(
        appContext,
        "media_key_store",
        MasterKey.Builder(appContext).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
    )
    private val dns = PublicOnlyDns()
    private val client = OkHttpClient.Builder()
        .dns(dns)
        .addInterceptor(HttpsPublicAddressInterceptor(dns))
        .proxy(Proxy.NO_PROXY)
        .followRedirects(false)
        .followSslRedirects(false)
        .connectionSpecs(listOf(
            okhttp3.ConnectionSpec.Builder(okhttp3.ConnectionSpec.MODERN_TLS)
                .tlsVersions(okhttp3.TlsVersion.TLS_1_3, okhttp3.TlsVersion.TLS_1_2)
                .build()
        ))
        .connectTimeout(20, TimeUnit.SECONDS)
        .readTimeout(60, TimeUnit.SECONDS)
        .build()

    init {
        if (!quarantine.exists() && !quarantine.mkdirs()) {
            throw IOException("Unable to create the private quarantine directory")
        }
        if (!quarantine.isDirectory) {
            throw IOException("The quarantine path is not a directory")
        }
    }

    fun downloadAndEncrypt(url: String): String {
        val request = Request.Builder().url(url).get().build()
        client.newCall(request).execute().use { response ->
            if (!response.isSuccessful) {
                throw IOException("Download failed with HTTP ${response.code}")
            }
            val body = response.body ?: throw IOException("The response did not contain a body")
            val source = body.byteStream()
            val prefix = readMagicPrefix(source)
            validateVideoHeader(prefix)

            val id = UUID.randomUUID().toString()
            val temporary = File(quarantine, "$id.partial")
            val destination = File(quarantine, "$id.vault")
            val key = createAndStoreFileKey(id)
            try {
                source.use { input ->
                    FileOutputStreamCompat(temporary).use { output ->
                        val prefixInput = PrefixInputStream(prefix, input)
                        encryptChunks(prefixInput, output, key)
                    }
                }
                if (!temporary.renameTo(destination)) {
                    throw IOException("Unable to finalize the encrypted quarantine file")
                }
                return id
            } catch (failure: Exception) {
                temporary.delete()
                removeFileKey(id)
                throw failure
            }
        }
    }

    fun listVideos(): List<QuarantinedVideo> {
        val files = quarantine.listFiles() ?: throw IOException("Unable to list quarantine files")
        return files.asSequence()
            .filter { it.isFile && it.name.endsWith(".vault") }
            .map { file -> QuarantinedVideo(file.name.removeSuffix(".vault"), file) }
            .filter { preferences.contains(keyPreference(it.id)) }
            .sortedByDescending { it.file.lastModified() }
            .toList()
    }

    fun openDecrypted(id: String): InputStream {
        val file = vaultFile(id)
        if (!file.isFile) {
            throw IOException("The quarantined video does not exist")
        }
        return ChunkDecryptingInputStream(FileInputStream(file), getFileKey(id))
    }

    fun nuke(id: String) {
        removeFileKey(id)
        val file = vaultFile(id)
        if (file.exists() && !file.delete()) {
            throw IOException("The key was destroyed, but the encrypted file could not be deleted")
        }
    }

    fun nukeAll() {
        val files = quarantine.listFiles() ?: throw IOException("Unable to list quarantine files")
        files.filter { it.isFile && it.name.endsWith(".vault") }
            .forEach { nuke(it.name.removeSuffix(".vault")) }
        files.filter { it.isFile && it.name.endsWith(".partial") }.forEach { partial ->
            removeFileKey(partial.name.removeSuffix(".partial"))
            if (!partial.delete()) throw IOException("Unable to remove an incomplete quarantine file")
        }
    }

    private fun createAndStoreFileKey(id: String): javax.crypto.SecretKey {
        val alias = wrappingAlias(id)
        val generator = KeyGenerator.getInstance("AES", "AndroidKeyStore")
        generator.init(
            android.security.keystore.KeyGenParameterSpec.Builder(
                alias,
                android.security.keystore.KeyProperties.PURPOSE_ENCRYPT or
                    android.security.keystore.KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(android.security.keystore.KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(android.security.keystore.KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        val wrappingKey = generator.generateKey()
        val fileKeyBytes = ByteArray(32).also(random::nextBytes)
        val nonce = ByteArray(12).also(random::nextBytes)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, wrappingKey, GCMParameterSpec(128, nonce))
        cipher.updateAAD(id.toByteArray(Charsets.UTF_8))
        val wrapped = nonce + cipher.doFinal(fileKeyBytes)
        val committed = preferences.edit()
            .putString(keyPreference(id), Base64.encodeToString(wrapped, Base64.NO_WRAP))
            .commit()
        if (!committed) {
            keyStore.deleteEntry(alias)
            fileKeyBytes.fill(0)
            throw IOException("Unable to persist the encrypted per-file key")
        }
        val fileKey = SecretKeySpec(fileKeyBytes, "AES")
        fileKeyBytes.fill(0)
        return fileKey
    }

    private fun getFileKey(id: String): javax.crypto.SecretKey {
        val encoded = preferences.getString(keyPreference(id), null)
            ?: throw IOException("The per-file decryption key is unavailable")
        val wrapped = try {
            Base64.decode(encoded, Base64.NO_WRAP)
        } catch (failure: IllegalArgumentException) {
            throw IOException("The stored per-file key is invalid", failure)
        }
        if (wrapped.size != 12 + 32 + 16) {
            throw IOException("The stored per-file key has an invalid length")
        }
        val alias = wrappingAlias(id)
        val wrappingKey = keyStore.getKey(alias, null) as? javax.crypto.SecretKey
            ?: throw IOException("The per-file wrapping key is unavailable")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, wrappingKey, GCMParameterSpec(128, wrapped, 0, 12))
        cipher.updateAAD(id.toByteArray(Charsets.UTF_8))
        val fileKey = cipher.doFinal(wrapped, 12, wrapped.size - 12)
        if (fileKey.size != 32) {
            fileKey.fill(0)
            throw IOException("The unwrapped per-file key has an invalid length")
        }
        val secretKey = SecretKeySpec(fileKey, "AES")
        fileKey.fill(0)
        return secretKey
    }

    private fun removeFileKey(id: String) {
        val alias = wrappingAlias(id)
        if (keyStore.containsAlias(alias)) {
            keyStore.deleteEntry(alias)
        }
        if (!preferences.edit().remove(keyPreference(id)).commit()) {
            throw IOException("Unable to remove the per-file key record")
        }
    }

    private fun keyPreference(id: String) = "file_key_$id"

    private fun wrappingAlias(id: String): String {
        if (!UUID.fromString(id).toString().equals(id, ignoreCase = true)) {
            throw IOException("Invalid quarantined video identifier")
        }
        return "media_file_key_$id"
    }

    private fun vaultFile(id: String): File = File(quarantine, "${UUID.fromString(id)}.vault")

    private fun readMagicPrefix(input: InputStream): ByteArray {
        val bytes = ByteArray(MAGIC_PREFIX_SIZE)
        var offset = 0
        while (offset < bytes.size) {
            val count = input.read(bytes, offset, bytes.size - offset)
            if (count < 0) break
            if (count == 0) continue
            offset += count
        }
        if (offset != bytes.size) {
            throw IOException("The response is too short to contain a recognized video header")
        }
        return bytes
    }

    private fun validateVideoHeader(prefix: ByteArray) {
        if (prefix[0] == 'P'.code.toByte() && prefix[1] == 'K'.code.toByte()) {
            throw IOException("Archive or APK content is not a video")
        }
        if (prefix[0] == 'M'.code.toByte() && prefix[1] == 'Z'.code.toByte()) {
            throw IOException("Executable content is not a video")
        }

        val text = prefix.toString(Charsets.ISO_8859_1).trimStart().lowercase()
        if (text.startsWith("<!doctype html") || text.startsWith("<html") || text.startsWith("<script")) {
            throw IOException("HTML content is not a video")
        }

        val isMp4 = prefix[4] == 'f'.code.toByte() &&
            prefix[5] == 't'.code.toByte() &&
            prefix[6] == 'y'.code.toByte() &&
            prefix[7] == 'p'.code.toByte()
        val isMatroska = prefix[0] == 0x1a.toByte() &&
            prefix[1] == 0x45.toByte() &&
            prefix[2] == 0xdf.toByte() &&
            prefix[3] == 0xa3.toByte()
        if (!isMp4 && !isMatroska) {
            throw IOException("The response does not have a supported video magic header")
        }
    }

    private fun encryptChunks(input: InputStream, output: java.io.OutputStream, key: javax.crypto.SecretKey) {
        val data = DataOutputStream(BufferedOutputStream(output))
        val noncePrefix = ByteArray(NONCE_PREFIX_SIZE).also(random::nextBytes)
        data.write(HEADER_MAGIC)
        data.writeByte(FORMAT_VERSION)
        data.write(noncePrefix)
        data.writeInt(CHUNK_SIZE)
        var chunkIndex = 0L
        val buffer = ByteArray(CHUNK_SIZE)
        while (true) {
            val length = fillChunk(input, buffer)
            if (length == 0) break
            val nonce = noncePrefix + longToBytes(chunkIndex)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, nonce))
            cipher.updateAAD(chunkAad(chunkIndex, length))
            val encrypted = cipher.doFinal(buffer, 0, length)
            data.writeInt(length)
            data.write(encrypted)
            chunkIndex++
        }
        data.writeInt(0)
        data.flush()
    }

    private fun fillChunk(input: InputStream, buffer: ByteArray): Int {
        var count = 0
        while (count < buffer.size) {
            val read = input.read(buffer, count, buffer.size - count)
            if (read < 0) break
            if (read == 0) continue
            count += read
        }
        return count
    }

    private class PrefixInputStream(private val prefix: ByteArray, private val remainder: InputStream) : InputStream() {
        private var position = 0

        override fun read(): Int {
            if (position < prefix.size) return prefix[position++].toInt() and 0xff
            return remainder.read()
        }

        override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            if (length == 0) return 0
            if (position < prefix.size) {
                val count = minOf(length, prefix.size - position)
                prefix.copyInto(buffer, offset, position, position + count)
                position += count
                return count
            }
            return remainder.read(buffer, offset, length)
        }
    }

    private class FileOutputStreamCompat(file: File) : java.io.FileOutputStream(file)

    private class ChunkDecryptingInputStream(
        input: InputStream,
        private val key: javax.crypto.SecretKey
    ) : InputStream() {
        private val data = java.io.DataInputStream(BufferedInputStream(input))
        private val noncePrefix: ByteArray
        private var chunkIndex = 0L
        private var chunk = ByteArray(0)
        private var chunkPosition = 0
        private var ended = false

        init {
            val magic = ByteArray(HEADER_MAGIC.size)
            data.readFully(magic)
            val version = data.readUnsignedByte()
            noncePrefix = ByteArray(NONCE_PREFIX_SIZE).also(data::readFully)
            val chunkSize = data.readInt()
            if (!magic.contentEquals(HEADER_MAGIC) || version != FORMAT_VERSION || chunkSize != CHUNK_SIZE) {
                throw IOException("Invalid encrypted quarantine file header")
            }
        }

        override fun read(): Int {
            val single = ByteArray(1)
            val count = read(single, 0, 1)
            return if (count < 0) -1 else single[0].toInt() and 0xff
        }

        override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
            if (length == 0) return 0
            while (chunkPosition == chunk.size && !ended) {
                loadChunk()
            }
            if (chunkPosition == chunk.size && ended) return -1
            val count = minOf(length, chunk.size - chunkPosition)
            chunk.copyInto(buffer, offset, chunkPosition, chunkPosition + count)
            chunkPosition += count
            return count
        }

        override fun close() = data.close()

        private fun loadChunk() {
            val plainLength = try {
                data.readInt()
            } catch (failure: java.io.EOFException) {
                throw IOException("Encrypted quarantine file is missing its end marker", failure)
            }
            if (plainLength == 0) {
                ended = true
                return
            }
            if (plainLength !in 1..CHUNK_SIZE) {
                throw IOException("Encrypted quarantine file contains an invalid chunk length")
            }
            val encrypted = ByteArray(plainLength + GCM_TAG_SIZE)
            data.readFully(encrypted)
            val nonce = noncePrefix + longToBytes(chunkIndex)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, nonce))
            cipher.updateAAD(chunkAad(chunkIndex, plainLength))
            chunk = try {
                cipher.doFinal(encrypted)
            } catch (failure: javax.crypto.AEADBadTagException) {
                throw IOException("Encrypted quarantine chunk authentication failed", failure)
            }
            chunkPosition = 0
            chunkIndex++
        }
    }

    companion object {
        private const val CHUNK_SIZE = 64 * 1024
        private const val NONCE_PREFIX_SIZE = 4
        private const val GCM_TAG_SIZE = 16
        private const val MAGIC_PREFIX_SIZE = 16
        private const val FORMAT_VERSION = 1
        private val HEADER_MAGIC = byteArrayOf('M'.code.toByte(), 'S'.code.toByte(), 'B'.code.toByte(), 'X'.code.toByte())

        private fun longToBytes(value: Long): ByteArray = ByteArray(8) { index ->
            (value ushr (56 - index * 8)).toByte()
        }

        private fun chunkAad(index: Long, length: Int): ByteArray =
            longToBytes(index) + byteArrayOf(
                (length ushr 24).toByte(),
                (length ushr 16).toByte(),
                (length ushr 8).toByte(),
                length.toByte()
            )
    }
}
