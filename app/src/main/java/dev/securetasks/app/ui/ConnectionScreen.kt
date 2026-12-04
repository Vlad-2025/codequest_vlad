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
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import dev.securetasks.app.account.AccountStore
import dev.securetasks.app.account.Session
import dev.securetasks.app.identity.DeviceIdentity
import dev.securetasks.app.net.ApiClient
import dev.securetasks.app.storage.Vault
import dev.securetasks.shared.EnrollFinishRequest
import dev.securetasks.shared.EnrollStartRequest
import dev.securetasks.shared.EnrollmentLink
import dev.securetasks.shared.Protocol
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat

/**
 * Milestone 2 screen. Shows one step at a time:
 *   not connected -> create account (email code) -> sign in -> signed in
 */
@Composable
fun ConnectionScreen(store: AccountStore, incomingLink: String?, onLinkHandled: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var account by remember { mutableStateOf(store.load()) }
    var status by remember { mutableStateOf(DeviceStatus.read(context)) }
    var signedIn by remember { mutableStateOf(Session.isActive) }
    var log by remember { mutableStateOf(listOf<String>()) }
    var busy by remember { mutableStateOf(false) }

    fun say(msg: String) { log = (listOf(msg) + log).take(30) }
    fun refresh() {
        account = store.load()
        status = DeviceStatus.read(context)
        signedIn = Session.isActive
    }

    /** Runs Keystore / network work in the background; shows the result or the error. */
    fun task(label: String, block: suspend () -> String) {
        scope.launch {
            busy = true
            try {
                say("✓ " + withContext(Dispatchers.IO) { block() })
            } catch (e: ApiClient.ApiError) {
                say("✗ $label: ${e.message}")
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
        Text("SecureTasks", style = MaterialTheme.typography.titleLarge)

        if (incomingLink != null) {
            EnrollmentPrompt(
                raw = incomingLink,
                alreadyEnrolledWith = account?.serverUrl,
                onAccept = { link ->
                    store.saveEnrollment(link)
                    say("✓ Now trusting ${link.serverUrl}")
                    onLinkHandled()
                    refresh()
                },
                onDismiss = onLinkHandled,
            )
        }

        val acct = account
        when {
            acct == null -> Text(
                "Not connected to a company server. On the laptop run infra/scripts/install.sh " +
                    "and open the link it prints (adb command or QR code).",
            )

            acct.email == null -> RegisterCard(
                busy = busy,
                onSendCode = { email, password, setupCode, onSent ->
                    task("Send code") {
                        val api = ApiClient(acct, store)
                        val r = api.enrollStart(
                            EnrollStartRequest(
                                email = email,
                                password = password,
                                csrPem = DeviceIdentity.csrPem(),
                                setupCode = setupCode.ifBlank { null },
                            ),
                        )
                        onSent(r.enrollmentId)
                        val what = if (r.mode == "reenroll") "Moving your account to this phone." else "Creating your account."
                        "$what Code sent to $email (demo: open http://127.0.0.1:8025 on the laptop)."
                    }
                },
                onConfirm = { enrollmentId, code, password ->
                    task("Confirm") {
                        val r = ApiClient(acct, store).enrollFinish(EnrollFinishRequest(enrollmentId, code))
                        val ca = DeviceIdentity.installChainPem(r.certChainPem, acct.caPinSha256)
                        store.saveCaCert(ca)
                        store.saveUser(r.user)
                        // New client: the certificate must be presented from the first byte.
                        store.startSession(ApiClient(store.load()!!, store).login(password))
                        "Phone registered and signed in as ${r.user.email} (${r.user.role})."
                    }
                },
            )

            !signedIn -> LoginCard(
                email = acct.email ?: "",
                busy = busy,
                onLogin = { password ->
                    task("Sign in") {
                        val r = ApiClient(acct, store).login(password)
                        store.startSession(r)
                        "Signed in as ${r.user.email} (${r.user.role})."
                    }
                },
            )

            else -> {
                HomeCard(
                    email = Session.user?.email ?: acct.email ?: "",
                    role = Session.user?.role ?: acct.role ?: "?",
                    busy = busy,
                    onCheck = {
                        task("Check") {
                            val api = ApiClient(acct, store)
                            val me = try {
                                api.me(Session.token ?: error("Not signed in"))
                            } catch (e: ApiClient.ApiError) {
                                if (e.httpStatus == 401) store.endSession() // expired or ended on the server
                                throw e
                            }
                            val hs = api.lastHandshake
                            "Server confirms: ${me.email} (${me.role}) over ${hs?.tlsVersion?.javaName} " +
                                "${hs?.cipherSuite?.javaName}, session tied to this phone's certificate."
                        }
                    },
                    onSignOut = {
                        task("Sign out") {
                            Session.token?.let { runCatching { ApiClient(acct, store).logout(it) } }
                            store.endSession()
                            "Signed out."
                        }
                    },
                )
                OrgSection(
                    api = { ApiClient(store.load() ?: acct, store) },
                    token = Session.token ?: "",
                    busy = busy,
                    run = { label, block -> task(label, block) },
                )
            }
        }

        if (acct != null) {
            OutlinedButton(
                enabled = !busy,
                onClick = {
                    task("Forget") {
                        DeviceIdentity.deleteKey()
                        store.clear()
                        "Forgot the server, destroyed this phone's keys and its encrypted database."
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Forget server") }
        }

        StatusCard(status, account)

        HorizontalDivider()
        log.forEach { Text(it, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall) }
    }
}

// ------------------------------------------------------------------- cards

@Composable
private fun RegisterCard(
    busy: Boolean,
    onSendCode: (email: String, password: String, setupCode: String, onSent: (String) -> Unit) -> Unit,
    onConfirm: (enrollmentId: String, code: String, password: String) -> Unit,
) {
    var email by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var setupCode by remember { mutableStateOf("") }
    var enrollmentId by remember { mutableStateOf<String?>(null) }
    var code by remember { mutableStateOf("") }

    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Create account / use your account on this phone", style = MaterialTheme.typography.titleMedium)
            OutlinedTextField(
                value = email, onValueChange = { email = it }, label = { Text("Email") },
                singleLine = true, enabled = enrollmentId == null,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = password, onValueChange = { password = it },
                label = { Text("Password (min ${Protocol.MIN_PASSWORD_LENGTH} characters)") },
                singleLine = true, enabled = enrollmentId == null,
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = setupCode, onValueChange = { setupCode = it },
                label = { Text("Setup code (first admin only)") },
                singleLine = true, enabled = enrollmentId == null,
                modifier = Modifier.fillMaxWidth(),
            )
            if (enrollmentId == null) {
                Button(
                    enabled = !busy && email.isNotBlank() && password.length >= Protocol.MIN_PASSWORD_LENGTH,
                    onClick = { onSendCode(email.trim(), password, setupCode.trim()) { enrollmentId = it } },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Send verification code") }
            } else {
                OutlinedTextField(
                    value = code, onValueChange = { code = it.filter(Char::isDigit).take(6) },
                    label = { Text("6-digit code from the email") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        enabled = !busy && code.length == 6,
                        onClick = { onConfirm(enrollmentId!!, code, password) },
                    ) { Text("Confirm") }
                    OutlinedButton(enabled = !busy, onClick = { enrollmentId = null; code = "" }) { Text("Start over") }
                }
            }
        }
    }
}

@Composable
private fun LoginCard(email: String, busy: Boolean, onLogin: (String) -> Unit) {
    var password by remember { mutableStateOf("") }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Sign in", style = MaterialTheme.typography.titleMedium)
            Text(email)
            OutlinedTextField(
                value = password, onValueChange = { password = it }, label = { Text("Password") },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                modifier = Modifier.fillMaxWidth(),
            )
            Button(
                enabled = !busy && password.isNotEmpty(),
                onClick = { onLogin(password); password = "" },
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Sign in") }
        }
    }
}

@Composable
private fun HomeCard(email: String, role: String, busy: Boolean, onCheck: () -> Unit, onSignOut: () -> Unit) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Signed in", style = MaterialTheme.typography.titleMedium)
            Text("$email · $role")
            Text("Tasks arrive in milestone 4.", style = MaterialTheme.typography.bodySmall)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(enabled = !busy, onClick = onCheck) { Text("Check session") }
                OutlinedButton(enabled = !busy, onClick = onSignOut) { Text("Sign out") }
            }
        }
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
                link == null -> Text("Rejected link: ${parsed.exceptionOrNull()?.message}")
                alreadyEnrolledWith != null -> Text(
                    "This phone is already connected to $alreadyEnrolledWith. If the link is an invite for the " +
                        "account on this phone, just sign in: it's under \"Invites for you\". For another person's " +
                        "account, use \"Forget server\" first; links never silently replace a trusted server.",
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
            Text("Security status", style = MaterialTheme.typography.titleSmall)
            Text("Server: ${account?.serverUrl ?: "—"}")
            Text("Account: ${account?.email?.let { "$it (${account.role})" } ?: "—"}")
            Text("Phone key: ${s.keyLocation ?: "none yet"}")
            Text("Phone certificate: ${s.certSummary ?: "none yet"}")
            Text("Local database: encrypted (SQLCipher), key in ${Vault.keyLocation ?: "—"}, only while unlocked")
            Text("StrongBox on this phone: ${if (s.strongBox) "available" else "not available"}")
            Text("USB debugging: ${if (s.adbEnabled) "ON (fine for development)" else "off"}")
            Text("Security patch: ${s.patch}")
        }
    }
}

private data class DeviceStatus(
    val keyLocation: String?,
    val certSummary: String?,
    val strongBox: Boolean,
    val adbEnabled: Boolean,
    val patch: String,
) {
    companion object {
        fun read(context: Context): DeviceStatus {
            val leaf = runCatching { DeviceIdentity.signedChain() }.getOrNull()?.firstOrNull()
            return DeviceStatus(
                keyLocation = runCatching { DeviceIdentity.keyLocation() }.getOrNull(),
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
