package com.opsec.mediasandbox

import android.content.Intent
import android.os.Bundle
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.media3.common.MediaItem
import androidx.media3.exoplayer.DefaultRenderersFactory
import androidx.media3.exoplayer.ExoPlayer
import androidx.media3.exoplayer.source.DefaultMediaSourceFactory
import com.opsec.mediasandbox.databinding.ActivityMainBinding
import com.opsec.mediasandbox.media.EncryptedDataSource
import com.opsec.mediasandbox.security.EncryptedMediaRepository
import com.opsec.mediasandbox.security.QuarantinedVideo
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {
    private lateinit var binding: ActivityMainBinding
    private lateinit var repository: EncryptedMediaRepository
    private lateinit var ioExecutor: ExecutorService
    private var player: ExoPlayer? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)
        window.decorView.filterTouchesWhenObscured = true

        repository = EncryptedMediaRepository(applicationContext)
        ioExecutor = Executors.newSingleThreadExecutor()
        setupPlayer()

        binding.downloadButton.setOnClickListener { downloadVideo() }
        binding.nukeButton.setOnClickListener { confirmNuke() }
        handleIncomingIntent(intent)
        refreshLibrary()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingIntent(intent)
    }

    override fun onDestroy() {
        player?.release()
        player = null
        if (::ioExecutor.isInitialized) ioExecutor.shutdown()
        super.onDestroy()
    }

    private fun setupPlayer() {
        val renderersFactory = DefaultRenderersFactory(this)
            .setExtensionRendererMode(DefaultRenderersFactory.EXTENSION_RENDERER_MODE_PREFER)
            .setEnableDecoderFallback(true)
        val mediaSourceFactory = DefaultMediaSourceFactory(this)
            .setDataSourceFactory(EncryptedDataSource.Factory(repository))
        player = ExoPlayer.Builder(this, renderersFactory)
            .setMediaSourceFactory(mediaSourceFactory)
            .build()
            .also { binding.playerView.player = it }
    }

    private fun downloadVideo() {
        val url = binding.urlInput.text.toString().trim()
        if (url.isEmpty()) {
            binding.statusText.setText(R.string.url_hint)
            return
        }
        binding.downloadButton.isEnabled = false
        binding.statusText.text = getString(R.string.download) + "…"
        ioExecutor.execute {
            try {
                repository.downloadAndEncrypt(url)
                runOnUiThread {
                    binding.statusText.text = getString(R.string.download) + " complete"
                    binding.downloadButton.isEnabled = true
                    refreshLibrary()
                }
            } catch (failure: Exception) {
                runOnUiThread {
                    binding.statusText.text = failure.localizedMessage ?: "Download failed"
                    binding.downloadButton.isEnabled = true
                }
            }
        }
    }

    private fun confirmNuke() {
        AlertDialog.Builder(this)
            .setTitle(R.string.confirm_nuke_title)
            .setMessage(R.string.confirm_nuke_message)
            .setNegativeButton(R.string.cancel, null)
            .setPositiveButton(R.string.confirm) { _, _ -> nukeVideos() }
            .show()
    }

    private fun nukeVideos() {
        binding.nukeButton.isEnabled = false
        ioExecutor.execute {
            try {
                repository.nukeAll()
                runOnUiThread {
                    binding.nukeButton.isEnabled = true
                    binding.statusText.text = getString(R.string.empty_library)
                    player?.stop()
                    refreshLibrary()
                }
            } catch (failure: Exception) {
                runOnUiThread {
                    binding.nukeButton.isEnabled = true
                    binding.statusText.text = failure.localizedMessage ?: "Cryptographic erasure failed"
                    refreshLibrary()
                }
            }
        }
    }

    private fun refreshLibrary() {
        ioExecutor.execute {
            try {
                val videos = repository.listVideos()
                runOnUiThread { renderLibrary(videos) }
            } catch (failure: Exception) {
                runOnUiThread {
                    binding.statusText.text = failure.localizedMessage ?: "Unable to read quarantine"
                }
            }
        }
    }

    private fun renderLibrary(videos: List<QuarantinedVideo>) {
        binding.libraryContainer.removeAllViews()
        if (videos.isEmpty()) {
            binding.libraryContainer.addView(TextView(this).apply {
                setText(R.string.empty_library)
                setPadding(0, 12, 0, 12)
            })
            return
        }
        videos.forEachIndexed { index, video ->
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = android.view.Gravity.CENTER_VERTICAL
                filterTouchesWhenObscured = true
                setPadding(0, 8, 0, 8)
            }
            val label = TextView(this).apply {
                text = "Quarantined video ${index + 1}"
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }
            val play = Button(this).apply {
                text = "Play"
                setOnClickListener { playVideo(video.id) }
            }
            row.addView(label)
            row.addView(play)
            binding.libraryContainer.addView(row)
        }
    }

    private fun playVideo(id: String) {
        val itemUri = android.net.Uri.Builder()
            .scheme("encrypted-media")
            .authority("quarantine")
            .appendPath(id)
            .build()
        player?.apply {
            setMediaItem(MediaItem.fromUri(itemUri))
            prepare()
            play()
        }
    }

    private fun handleIncomingIntent(incoming: Intent?) {
        if (incoming?.action != Intent.ACTION_SEND || incoming.type != "text/plain") return
        val sharedText = incoming.getStringExtra(Intent.EXTRA_TEXT)?.trim().orEmpty()
        val matcher = android.util.Patterns.WEB_URL.matcher(sharedText)
        if (matcher.find()) {
            val sharedUrl = matcher.group().orEmpty()
            binding.urlInput.setText(
                if (sharedUrl.startsWith("http://", ignoreCase = true) ||
                    sharedUrl.startsWith("https://", ignoreCase = true)
                ) sharedUrl else "https://$sharedUrl"
            )
            binding.urlInput.setSelection(binding.urlInput.text.length)
            binding.statusText.text = "Shared link ready for secure download"
        } else if (sharedText.isNotEmpty()) {
            binding.statusText.text = "The shared text did not contain a web link"
        }
    }
}
