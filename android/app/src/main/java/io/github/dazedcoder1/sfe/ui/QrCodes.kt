package io.github.dazedcoder1.sfe.ui

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import io.github.dazedcoder1.sfe.core.Qr
import java.util.concurrent.Executors

/** Modules of light border around a QR code, as the QR standard asks. */
private const val QUIET = 4

/** [text] as a QR code: always black on white, so cameras read it in light and dark mode. */
@Composable
fun QrImage(text: String, description: String, size: Dp = 220.dp) {
    val rows = remember(text) { Qr.matrix(text) }
    Canvas(
        Modifier.size(size).clip(RoundedCornerShape(8.dp)).background(Color.White)
            .semantics { contentDescription = description },
    ) {
        val n = rows.size + 2 * QUIET
        val cell = this.size.minDimension / n
        for ((y, row) in rows.withIndex()) {
            for ((x, dark) in row.withIndex()) {
                if (dark) drawRect(Color.Black, Offset((x + QUIET) * cell, (y + QUIET) * cell), Size(cell + 0.5f, cell + 0.5f))
            }
        }
    }
}

/** A key's fingerprint as a QR code, for someone to scan and compare. */
@Composable
fun FingerprintQrDialog(name: String, fingerprint: String, onDismiss: () -> Unit) {
    val p = LocalPalette.current
    AlertDialog(
        onDismissRequest = onDismiss,
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close", color = p.accent) } },
        title = { Text(name) },
        text = {
            Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth()) {
                QrImage(Qr.fingerprintText(fingerprint), "Fingerprint $fingerprint as a QR code")
                Spacer(Modifier.height(10.dp))
                Text(fingerprint, fontFamily = FontFamily.Monospace, fontSize = 16.sp, color = p.text)
                Spacer(Modifier.height(8.dp))
                Text(
                    "On their phone or the website, they open Keys and choose Scan fingerprint. It checks this against the key they saved for you.",
                    color = p.muted, fontSize = 13.sp, lineHeight = 18.sp,
                )
            }
        },
        containerColor = p.surface,
        titleContentColor = p.text,
    )
}

/** What to scan: a room code or a key fingerprint. */
enum class ScanKind(val wrong: String) {
    ROOM("That QR code isn't a room code. Scan the code shown on the other device."),
    FINGERPRINT("That QR code isn't a key fingerprint. On the other device, open Keys and show the key's QR code."),
}

/**
 * Scans QR codes with the camera until one of the wanted [kind] turns up, then calls [onFound]
 * with it. Asks for the camera permission first; without it, says how to type the code instead.
 * Frames are read on the phone and never kept or sent anywhere.
 */
@Composable
fun ScanDialog(kind: ScanKind, title: String, onFound: (Qr.Scan) -> Unit, onDismiss: () -> Unit) {
    val p = LocalPalette.current
    val context = LocalContext.current
    var allowed by remember {
        mutableStateOf(ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED)
    }
    var note by remember { mutableStateOf("Point the camera at the QR code.") }
    var problem by remember { mutableStateOf(false) }
    var done by remember { mutableStateOf(false) }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { ok ->
        allowed = ok
        if (!ok) {
            note = "The app needs the camera to scan. Allow it in the phone's settings for this app, or type it in instead."
            problem = true
        }
    }
    LaunchedEffect(Unit) { if (!allowed) ask.launch(Manifest.permission.CAMERA) }
    val found by rememberUpdatedState(onFound)

    AlertDialog(
        onDismissRequest = onDismiss,
        confirmButton = { TextButton(onClick = onDismiss) { Text("Close", color = p.accent) } },
        title = { Text(title) },
        text = {
            Column(Modifier.fillMaxWidth()) {
                if (allowed) {
                    CameraScanner(
                        onText = { text ->
                            if (done) return@CameraScanner
                            val scan = Qr.read(text)
                            val wanted = when (kind) {
                                ScanKind.ROOM -> scan is Qr.Scan.Room
                                ScanKind.FINGERPRINT -> scan is Qr.Scan.Fingerprint
                            }
                            if (wanted) {
                                done = true
                                found(scan)
                            } else {
                                note = kind.wrong
                                problem = true
                            }
                        },
                        onFailed = {
                            note = "No camera could be opened. Type it in instead."
                            problem = true
                        },
                    )
                    Spacer(Modifier.height(10.dp))
                }
                Text(note, color = if (problem) p.danger else p.muted, fontSize = 13.sp, lineHeight = 18.sp)
            }
        },
        containerColor = p.surface,
        titleContentColor = p.text,
    )
}

/** The back camera's picture, with every frame checked for a QR code on a background thread. */
@Composable
private fun CameraScanner(onText: (String) -> Unit, onFailed: () -> Unit) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val latestText by rememberUpdatedState(onText)
    val latestFailed by rememberUpdatedState(onFailed)
    val previewView = remember { PreviewView(context).apply { scaleType = PreviewView.ScaleType.FILL_CENTER } }

    DisposableEffect(lifecycleOwner) {
        val analyzer = Executors.newSingleThreadExecutor()
        val main = ContextCompat.getMainExecutor(context)
        val future = ProcessCameraProvider.getInstance(context)
        var provider: ProcessCameraProvider? = null
        var disposed = false
        future.addListener({
            if (disposed) return@addListener
            try {
                val cameras = future.get()
                provider = cameras
                val preview = Preview.Builder().build()
                preview.setSurfaceProvider(previewView.surfaceProvider)
                val analysis = ImageAnalysis.Builder()
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .build()
                analysis.setAnalyzer(analyzer) { image ->
                    try {
                        val plane = image.planes[0] // brightness (Y) of the YUV frame
                        val buffer = plane.buffer
                        val bytes = ByteArray(buffer.remaining())
                        buffer.get(bytes)
                        val text = Qr.decode(bytes, image.width, image.height, plane.rowStride)
                        if (text != null) main.execute { if (!disposed) latestText(text) }
                    } catch (_: RuntimeException) {
                        // A frame that can't be read is skipped; the next one is tried.
                    } finally {
                        image.close()
                    }
                }
                cameras.unbindAll()
                cameras.bindToLifecycle(lifecycleOwner, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
            } catch (_: Exception) {
                latestFailed()
            }
        }, main)
        onDispose {
            disposed = true
            provider?.unbindAll()
            analyzer.shutdown()
        }
    }

    Box(Modifier.fillMaxWidth().aspectRatio(1f).clip(RoundedCornerShape(10.dp)).background(Color.Black)) {
        AndroidView(factory = { previewView }, modifier = Modifier.fillMaxWidth().aspectRatio(1f))
    }
}
