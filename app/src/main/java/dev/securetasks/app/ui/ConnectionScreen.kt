package dev.securetasks.app.ui

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import dev.securetasks.app.account.AccountStore
import dev.securetasks.app.identity.DeviceIdentity
import dev.securetasks.app.net.ApiClient
import dev.securetasks.shared.Compatibility
import dev.securetasks.shared.EnrollmentLink
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat

/** Milestone-1 developer screen: enroll, create key + CSR, import certificate, test the connection. */
@Composable
fun ConnectionScreen(store: AccountStore, incomingLink: String?, onLinkHandled: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var account by remember { mutableStateOf(store.load()) }
    var status by remember { mutableStateOf(DeviceStatus.read(context)) }
    var log by remember { mutableStateOf(listOf<String>()) }
    var busy by remember { mutableStateOf(false) }

    fun say(msg: String) { log = (listOf(msg) + log).take(30) }
    fun refresh() { account = store.load(); status = DeviceStatus.read(context) }

    /** Runs blocking Keystore / network work off the main thread and logs any failure. */
    fun task(label: String, block: suspend () -> String) {
        scope.launch {
            busy = true
            try {
                say("✓ " + withContext(Dispatchers.IO) { block() })
            } catch (e: Exception) {
                say("✗ $label: ${e.javaClass.simpleName}: ${e.message}" + (e.cause?.let { " ← ${it.message}" } ?: ""))
            } finally {
                busy = false
                refresh()
            }
        }
    }

    Column(
        Modifier.fillMaxSize().safeDrawingPadding().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text("SecureTasks · milestone 1", style = MaterialTheme.typography.titleLarge)

        if (incomingLink != null) {
            EnrollmentPrompt(
                raw = incomingLink,
                alreadyEnrolledWith = account?.serverUrl,
                onAccept = { link ->
                    store.saveEnrollment(link)
                    say("✓ Now trusting ${link.serverUrl} (CA ${link.fingerprintForHumans().take(19)}…)")
                    onLinkHandled()
                    refresh()
                },
                onDismiss = onLinkHandled,
            )
        }

        StatusCard(status, account)

        val acct = account
        if (acct == null) {
            Text(
                "Not enrolled. On the laptop run infra/scripts/install.sh and open the link it prints " +
                    "(adb command or QR code).",
            )
        } else {
            Button(
                enabled = !busy && !status.hasSignedCert,
                onClick = {
                    task("Create key") {
                        DeviceIdentity.createKeyIfMissing()
                        val f = DeviceIdentity.writeCsr(context)
                        "Key in ${DeviceIdentity.keyLocation()}. CSR written to ${f.absolutePath}. " +
                            "On the laptop run: infra/scripts/sign-client.sh"
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            ) { Text("1 · Create device key + CSR") }

            Button(
                enabled = !busy && status.hasKey && !status.hasSignedCert,
                onClick = {
                    task("Import") {
                        val ca = DeviceIdentity.importSignedCertificate(context, acct.caPinSha256)
                        store.saveCaCert(ca)
                        "Client certificate installed; company CA stored as the only trust anchor."
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            ) { Text("2 · Import signed certificate") }

            Button(
                enabled = !busy && status.hasSignedCert,
                onClick = {
                    task("Connection") {
                        val p = ApiClient(acct, store).probe()
                        val compat = when (p.compatibility) {
                            Compatibility.OK -> "compatible"
                            Compatibility.APP_TOO_OLD -> "APP TOO OLD: update the app"
                            Compatibility.SERVER_TOO_OLD -> "SERVER TOO OLD: ask your admin to update"
                        }
                        "${p.tlsVersion} ${p.cipherSuite} · API v${p.health.apiVersion} ($compat) · " +
                            "db ${p.health.database} · admin claimed: ${p.health.adminClaimed} · " +
                            "server sees cert ${p.whoAmI.clientCertSha256.take(16)}…"
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            ) { Text("3 · Test connection") }

            OutlinedButton(
                enabled = !busy,
                onClick = {
                    task("Forget") {
                        DeviceIdentity.deleteKey()
                        store.clear()
                        "Forgot the server and destroyed the device key."
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Forget server") }
        }

        HorizontalDivider()
        log.forEach { Text(it, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall) }
    }
}

@Composable
private fun EnrollmentPrompt(
    raw: String,
    alreadyEnrolledWith: String?,
    onAccept: (EnrollmentLink) -> Unit,
    onDismiss: () -> Unit,
) {
    val parsed = remember(raw) { runCatching { EnrollmentLink.parse(raw) } }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            val link = parsed.getOrNull()
            when {
                link == null -> Text("Rejected enrollment link: ${parsed.exceptionOrNull()?.message}")
                alreadyEnrolledWith != null -> Text(
                    "This phone is already enrolled with $alreadyEnrolledWith. " +
                        "Use \"Forget server\" first; links never silently replace a trusted server.",
                )
                else -> {
                    Text("Trust this company server?", style = MaterialTheme.typography.titleMedium)
                    Text("Server: ${link.serverUrl}")
                    Text("Company CA fingerprint (compare with the install output):")
                    Text(link.fingerprintForHumans(), fontFamily = FontFamily.Monospace)
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (link != null && alreadyEnrolledWith == null) {
                    Button(onClick = { onAccept(link) }) { Text("Trust") }
                }
                OutlinedButton(onClick = onDismiss) { Text("Dismiss") }
            }
        }
    }
}

@Composable
private fun StatusCard(s: DeviceStatus, account: AccountStore.Account?) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Server: ${account?.serverUrl ?: "—"}")
            Text("CA certificate stored: ${if (account?.caCert != null) "yes" else "no"}")
            Text("Device key: ${s.keyLocation ?: "none"}")
            Text("Client certificate: ${s.certSummary ?: "not installed"}")
            Text("StrongBox on this phone: ${if (s.strongBox) "available" else "not available"}")
            Text("USB debugging: ${if (s.adbEnabled) "ON (fine for development)" else "off"}")
            Text("Security patch: ${s.patch}")
        }
    }
}

private data class DeviceStatus(
    val hasKey: Boolean,
    val keyLocation: String?,
    val hasSignedCert: Boolean,
    val certSummary: String?,
    val strongBox: Boolean,
    val adbEnabled: Boolean,
    val patch: String,
) {
    companion object {
        fun read(context: Context): DeviceStatus {
            val chain = runCatching { DeviceIdentity.signedChain() }.getOrNull()
            val leaf = chain?.firstOrNull()
            return DeviceStatus(
                hasKey = runCatching { DeviceIdentity.hasKey() }.getOrDefault(false),
                keyLocation = runCatching { DeviceIdentity.keyLocation() }.getOrNull(),
                hasSignedCert = chain != null,
                certSummary = leaf?.let {
                    "${it.subjectX500Principal.name}, expires " +
                        DateFormat.getDateInstance(DateFormat.MEDIUM).format(it.notAfter)
                },
                strongBox = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE),
                adbEnabled = Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1,
                patch = Build.VERSION.SECURITY_PATCH,
            )
        }
    }
}
