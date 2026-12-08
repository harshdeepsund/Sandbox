package com.opsec.mediasandbox.media

import android.net.Uri
import androidx.media3.common.C
import androidx.media3.datasource.BaseDataSource
import androidx.media3.datasource.DataSpec
import androidx.media3.datasource.DataSource
import com.opsec.mediasandbox.security.EncryptedMediaRepository
import java.io.IOException
import java.io.InputStream

class EncryptedDataSource(
    private val repository: EncryptedMediaRepository
) : BaseDataSource(false) {
    private var input: InputStream? = null
    private var opened = false
    private var uri: Uri? = null
    private var bytesRemaining = C.LENGTH_UNSET.toLong()

    override fun open(dataSpec: DataSpec): Long {
        transferInitializing(dataSpec)
        val id = dataSpec.uri.lastPathSegment ?: throw IOException("Missing quarantined video identifier")
        val stream = repository.openDecrypted(id)
        try {
            var toSkip = dataSpec.position
            val skipBuffer = ByteArray(DEFAULT_BUFFER_SIZE)
            while (toSkip > 0) {
                val count = stream.read(skipBuffer, 0, minOf(skipBuffer.size.toLong(), toSkip).toInt())
                if (count < 0) throw IOException("Requested playback position exceeds the video length")
                toSkip -= count
            }
            input = stream
            uri = dataSpec.uri
            bytesRemaining = dataSpec.length
            opened = true
            transferStarted(dataSpec)
            return bytesRemaining
        } catch (failure: Exception) {
            stream.close()
            throw failure
        }
    }

    override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
        if (length == 0) return 0
        if (bytesRemaining == 0L) return C.RESULT_END_OF_INPUT
        val requested = if (bytesRemaining == C.LENGTH_UNSET.toLong()) {
            length
        } else {
            minOf(length.toLong(), bytesRemaining).toInt()
        }
        val count = input?.read(buffer, offset, requested) ?: C.RESULT_END_OF_INPUT
        if (count == -1) return C.RESULT_END_OF_INPUT
        if (bytesRemaining != C.LENGTH_UNSET.toLong()) bytesRemaining -= count
        bytesTransferred(count)
        return count
    }

    override fun getUri(): Uri? = uri

    override fun getResponseHeaders(): Map<String, List<String>> = emptyMap()

    override fun close() {
        try {
            input?.close()
        } finally {
            input = null
            uri = null
            bytesRemaining = C.LENGTH_UNSET.toLong()
            if (opened) {
                opened = false
                transferEnded()
            }
        }
    }

    class Factory(private val repository: EncryptedMediaRepository) : DataSource.Factory {
        override fun createDataSource(): DataSource = EncryptedDataSource(repository)
    }
}
