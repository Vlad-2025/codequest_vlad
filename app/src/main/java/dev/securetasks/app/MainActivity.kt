package dev.securetasks.app

import android.Manifest
import android.app.KeyguardManager
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.mutableStateOf
import dev.securetasks.app.account.AccountRegistry
import dev.securetasks.app.account.AccountStore
import dev.securetasks.shared.OrgPolicy
import dev.securetasks.app.notify.TaskCheckWorker
import dev.securetasks.app.ui.ConnectionScreen
import dev.securetasks.app.ui.SecureTasksTheme

class MainActivity : ComponentActivity() {

    /** Bumped on every resume, so a screen that found the database locked can try again. */
    private val resumeTick = mutableStateOf(0)

    override fun onResume() {
        super.onResume()
        resumeTick.value++
    }

    /** Raw enrollment link from a QR code / adb intent, waiting for the user to confirm. */
    private val incomingLink = mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (savedInstanceState == null) incomingLink.value = intent?.dataString
        addOnNewIntentListener { incomingLink.value = it.dataString }

        // Tapjacking: hide other apps' overlays over ours and ignore touches that pass through one.
        if (Build.VERSION.SDK_INT >= 31) window.setHideOverlayWindows(true)
        window.decorView.filterTouchesWhenObscured = true

        val registry = AccountRegistry(applicationContext)
        wipeInactiveAccounts(registry)

        // Notifications: ask once (Android 13+), and schedule the background check.
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            registerForActivityResult(ActivityResultContracts.RequestPermission()) { }.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        TaskCheckWorker.schedule(applicationContext)

        setContent {
            SecureTasksTheme {
                Surface(color = MaterialTheme.colorScheme.background) {
                    ConnectionScreen(
                        registry = registry,
                        incomingLink = incomingLink.value,
                        onLinkHandled = { incomingLink.value = null },
                        resumeTick = resumeTick.value,
                    )
                }
            }
        }
    }

    /**
     * Destroys accounts not used for longer than their (admin-signed) policy allows, so a lost or
     * abandoned phone doesn't keep company keys forever. Runs before any account is opened.
     */
    private fun wipeInactiveAccounts(registry: AccountRegistry) {
        // Behind the lock screen (e.g. started from Android Studio) the databases can't be opened: skip.
        if (getSystemService(KeyguardManager::class.java)?.isDeviceLocked == true) return
        val now = System.currentTimeMillis()
        val wiped = registry.list().filter { e ->
            runCatching {
                val s = AccountStore(applicationContext, e.id)
                val days = (s.localPolicy() ?: OrgPolicy.DEFAULT).inactivityDays
                val last = s.lastUsed() ?: return@runCatching false
                if (now - last > days * 86_400_000L) {
                    s.destroy()
                    registry.remove(e.id)
                    true
                } else false
            }.getOrDefault(false)
        }
        if (wiped.isNotEmpty()) {
            Toast.makeText(this, "Removed unused account(s) per company policy: " + wiped.joinToString { it.label }, Toast.LENGTH_LONG).show()
        }
    }
}
