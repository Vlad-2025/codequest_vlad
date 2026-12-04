package dev.securetasks.app

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.mutableStateOf
import dev.securetasks.app.account.AccountRegistry
import dev.securetasks.app.notify.TaskCheckWorker
import dev.securetasks.app.ui.ConnectionScreen

class MainActivity : ComponentActivity() {

    /** Raw enrollment link from a QR code / adb intent, waiting for the user to confirm. */
    private val incomingLink = mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null) incomingLink.value = intent?.dataString
        addOnNewIntentListener { incomingLink.value = it.dataString }

        val registry = AccountRegistry(applicationContext)

        // Notifications: ask once (Android 13+), and schedule the background check.
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            registerForActivityResult(ActivityResultContracts.RequestPermission()) { }.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        TaskCheckWorker.schedule(applicationContext)

        setContent {
            MaterialTheme {
                Surface {
                    ConnectionScreen(
                        registry = registry,
                        incomingLink = incomingLink.value,
                        onLinkHandled = { incomingLink.value = null },
                    )
                }
            }
        }
    }
}
