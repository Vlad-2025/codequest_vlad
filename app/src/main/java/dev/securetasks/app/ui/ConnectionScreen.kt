package dev.securetasks.app.ui

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import dev.securetasks.app.account.AccountRegistry
import dev.securetasks.app.account.AccountStore
import dev.securetasks.app.account.Session
import dev.securetasks.app.net.ApiClient
import dev.securetasks.shared.EnrollFinishRequest
import dev.securetasks.shared.EnrollStartRequest
import dev.securetasks.shared.EnrollmentLink
import dev.securetasks.shared.Protocol
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat

/** One colour per account, so it's obvious on the screen mirror whose phone view this is. */
val AccountColors = listOf(
    Color(0xFF6A4C9C), // purple
    Color(0xFF1E6FD9), // blue
    Color(0xFF2E8B57), // green
    Color(0xFFE07B00), // orange
    Color(0xFFC62828), // red
)

fun accountColor(index: Int): Color = AccountColors[index.mod(AccountColors.size)]

/**
 * Main screen. Account bar on top, then one step at a time for the active account:
 *   not connected -> create account (email code) -> sign in -> signed in (+ organisation)
 */
@Composable
fun ConnectionScreen(registry: AccountRegistry, incomingLink: String?, onLinkHandled: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var entries by remember { mutableStateOf(registry.list()) }
    var activeId by remember { mutableStateOf(registry.activeId) }

    // The active account's store; switching accounts swaps keys, database and session.
    val store: AccountStore? = remember(activeId) {
        activeId?.let { id -> AccountStore(context, id).also { it.restoreSession() } }
    }

    var account by remember(store) { mutableStateOf(store?.load()) }
    var status by remember(store) { mutableStateOf(DeviceStatus.read(context, store)) }
    var signedIn by remember(store) { mutableStateOf(Session.isActive) }
    var log by remember { mutableStateOf(listOf<String>()) }
    // Live events bump these; each section reloads when its tick changes.
    var taskTick by remember { mutableStateOf(0) }
    var orgTick by remember { mutableStateOf(0) }
    var groupTick by remember { mutableStateOf(0) }
    var live by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }

    fun say(msg: String) { log = (listOf(msg) + log).take(30) }
    fun refresh() {
        entries = registry.list()
        // Never reopen an account that was just removed (that would recreate its database).
        val live = store?.takeIf { s -> entries.any { it.id == s.accountId } }
        account = live?.load()
        // Keep the account bar label in step with the account's email.
        val email = account?.email
        if (live != null && email != null && entries.firstOrNull { it.id == live.accountId }?.label != email) {
            registry.setLabel(live.accountId, email)
            entries = registry.list()
        }
        status = DeviceStatus.read(context, live)
        signedIn = Session.isActive
    }
    fun switchTo(id: String?) {
        registry.activeId = id
        activeId = id
        entries = registry.list()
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

    // Live, content-free events from the server while the app is open; reconnects after 5 s if dropped.
    LaunchedEffect(store, signedIn) {
        val s = store ?: return@LaunchedEffect
        val acct0 = s.load() ?: return@LaunchedEffect
        val token = Session.token ?: return@LaunchedEffect
        if (!signedIn) return@LaunchedEffect
        while (isActive) {
            val ended = CompletableDeferred<Unit>()
            val ws = ApiClient(acct0, s).openEvents(
                token,
                opened = { live = true },
                received = { e ->
                    when (e.type) {
                        "task" -> taskTick++
                        "org" -> orgTick++
                        "groups" -> groupTick++
                    }
                },
                ended = { ended.complete(Unit) },
            )
            try {
                ended.await()
            } finally {
                ws.cancel()
                live = false
            }
            delay(5_000)
        }
    }

    val activeEntry = entries.firstOrNull { it.id == activeId }
    val stripe = activeEntry?.let { accountColor(it.colorIndex) } ?: Color.Gray

    Column(Modifier.fillMaxSize().safeDrawingPadding()) {
        Box(Modifier.fillMaxWidth().height(6.dp).background(stripe))
        Column(
            Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("SecureTasks", style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f))
                if (signedIn) Text(if (live) "● live" else "○ offline", color = if (live) Color(0xFF2E7D32) else Color.Gray)
            }

            AccountBar(entries, activeId, busy) { id -> switchTo(id); say("Switched to ${registry.list().firstOrNull { it.id == id }?.label}") }

            if (incomingLink != null) {
                EnrollmentPrompt(
                    raw = incomingLink,
                    onAccept = { link ->
                        // A link always ADDS an account; it never replaces a trusted server.
                        val entry = registry.add(label = "new · ${link.serverHost}")
                        AccountStore(context, entry.id).saveEnrollment(link)
                        switchTo(entry.id)
                        say("✓ Added an account slot for ${link.serverUrl}. Create or move your account below.")
                        onLinkHandled()
                    },
                    onDismiss = onLinkHandled,
                )
            }

            val acct = account
            when {
                store == null || acct == null -> Text(
                    "No accounts on this phone yet. On the laptop run infra/scripts/install.sh and open the " +
                        "link it prints (adb command or QR code), or open an invite link from an email.",
                )

                acct.email == null -> RegisterCard(
                    busy = busy,
                    onSendCode = { email, password, setupCode, onSent ->
                        task("Send code") {
                            val r = ApiClient(acct, store).enrollStart(
                                EnrollStartRequest(
                                    email = email,
                                    password = password,
                                    csrPem = store.identity.csrPem(),
                                    setupCode = setupCode.ifBlank { null },
                                    inviteToken = acct.inviteToken,
                                ),
                            )
                            onSent(r.enrollmentId)
                            val what = when {
                                r.mode == "reenroll" -> "Moving your account to this phone."
                                acct.inviteToken != null -> "Creating your account (the invite is accepted automatically)."
                                else -> "Creating your account."
                            }
                            "$what Code sent to $email (demo: open http://127.0.0.1:8025 on the laptop)."
                        }
                    },
                    onConfirm = { enrollmentId, code, password ->
                        task("Confirm") {
                            val r = ApiClient(acct, store).enrollFinish(EnrollFinishRequest(enrollmentId, code))
                            val ca = store.identity.installChainPem(r.certChainPem, acct.caPinSha256)
                            store.saveCaCert(ca)
                            store.saveUser(r.user)
                            registry.setLabel(store.accountId, r.user.email)
                            // New client: the certificate must be presented from the first byte.
                            store.startSession(ApiClient(store.load()!!, store).login(password))
                            store.audit(if (r.user.role == "admin") "admin_created_with_setup_code" else "account_registered_on_this_phone", r.user.email)
                            store.audit("login", "this phone")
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
                            store.audit("login", "this phone")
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
                                    "${hs?.cipherSuite?.javaName}, session tied to this account's certificate."
                            }
                        },
                        onSignOut = {
                            task("Sign out") {
                                Session.token?.let { runCatching { ApiClient(acct, store).logout(it) } }
                                store.audit("logout", "this phone")
                                store.endSession()
                                "Signed out."
                            }
                        },
                    )
                    TasksSection(
                        store = store,
                        serverUrl = acct.serverUrl,
                        api = { ApiClient(store.load() ?: acct, store) },
                        token = Session.token ?: "",
                        refreshTick = taskTick,
                        accountLabel = activeEntry?.label ?: "",
                        busy = busy,
                        run = { label, block -> task(label, block) },
                    )
                    GroupsSection(
                        store = store,
                        serverUrl = acct.serverUrl,
                        api = { ApiClient(store.load() ?: acct, store) },
                        token = Session.token ?: "",
                        refreshTick = groupTick,
                        busy = busy,
                        run = { label, block -> task(label, block) },
                    )
                    AuditSection(
                        store = store,
                        api = { ApiClient(store.load() ?: acct, store) },
                        token = Session.token ?: "",
                        isAdmin = (Session.user?.role ?: acct.role) == "admin",
                        busy = busy,
                        run = { label, block -> task(label, block) },
                    )
                    OrgSection(
                        store = store,
                        serverUrl = acct.serverUrl,
                        api = { ApiClient(store.load() ?: acct, store) },
                        token = Session.token ?: "",
                        refreshTick = orgTick,
                        busy = busy,
                        run = { label, block -> task(label, block) },
                    )
                }
            }

            if (store != null) {
                OutlinedButton(
                    enabled = !busy,
                    onClick = {
                        val id = store.accountId
                        task("Remove") {
                            store.destroy()
                            registry.remove(id)
                            withContext(Dispatchers.Main) { switchTo(registry.activeId) }
                            "Removed the account from this phone: its keys and encrypted database are destroyed."
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Remove this account from the phone") }
            }

            StatusCard(status, account)

            HorizontalDivider()
            log.forEach { Text(it, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall) }
        }
    }
}

// ------------------------------------------------------------------- cards

@Composable
private fun AccountBar(entries: List<AccountRegistry.Entry>, activeId: String?, busy: Boolean, onSelect: (String) -> Unit) {
    if (entries.isEmpty()) return
    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        entries.forEach { e ->
            val color = accountColor(e.colorIndex)
            if (e.id == activeId) {
                Button(onClick = {}, colors = ButtonDefaults.buttonColors(containerColor = color)) { Text(e.label) }
            } else {
                OutlinedButton(enabled = !busy, onClick = { onSelect(e.id) }) { Text(e.label, color = color) }
            }
        }
    }
    Text(
        "To add an account, open an enrollment or invite link (QR code, email or adb).",
        style = MaterialTheme.typography.bodySmall,
    )
}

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
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(enabled = !busy, onClick = onCheck) { Text("Check session") }
                OutlinedButton(enabled = !busy, onClick = onSignOut) { Text("Sign out") }
            }
        }
    }
}

@Composable
private fun EnrollmentPrompt(raw: String, onAccept: (EnrollmentLink) -> Unit, onDismiss: () -> Unit) {
    val parsed = remember(raw) { runCatching { EnrollmentLink.parse(raw) } }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            val link = parsed.getOrNull()
            if (link == null) {
                Text("Rejected link: ${parsed.exceptionOrNull()?.message}")
            } else {
                Text("Add an account on this company server?", style = MaterialTheme.typography.titleMedium)
                Text("Server: ${link.serverUrl}")
                Text("Company CA fingerprint (compare with the install output):")
                Text(link.fingerprintForHumans(), fontFamily = FontFamily.Monospace)
                if (link.inviteToken != null) Text("This link comes with an invite.", style = MaterialTheme.typography.bodySmall)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (link != null) Button(onClick = { onAccept(link) }) { Text("Trust and add account") }
                OutlinedButton(onClick = onDismiss) { Text("Dismiss") }
            }
        }
    }
}

@Composable
private fun StatusCard(s: DeviceStatus, account: AccountStore.Account?) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Security status (this account)", style = MaterialTheme.typography.titleSmall)
            Text("Server: ${account?.serverUrl ?: "—"}")
            Text("Account: ${account?.email?.let { "$it (${account.role})" } ?: "—"}")
            Text("Account key: ${s.keyLocation ?: "none yet"}")
            Text("Account certificate: ${s.certSummary ?: "none yet"}")
            Text("Local database: encrypted (SQLCipher), key in ${s.dbKeyLocation ?: "—"}, only while unlocked")
            Text("StrongBox on this phone: ${if (s.strongBox) "available" else "not available"}")
            Text("USB debugging: ${if (s.adbEnabled) "ON (fine for development)" else "off"}")
            Text("Security patch: ${s.patch}")
        }
    }
}

private data class DeviceStatus(
    val keyLocation: String?,
    val certSummary: String?,
    val dbKeyLocation: String?,
    val strongBox: Boolean,
    val adbEnabled: Boolean,
    val patch: String,
) {
    companion object {
        fun read(context: Context, store: AccountStore?): DeviceStatus {
            val leaf = runCatching { store?.identity?.signedChain() }.getOrNull()?.firstOrNull()
            return DeviceStatus(
                keyLocation = runCatching { store?.identity?.keyLocation() }.getOrNull(),
                certSummary = leaf?.let {
                    "${it.subjectX500Principal.name}, expires " +
                        DateFormat.getDateInstance(DateFormat.MEDIUM).format(it.notAfter)
                },
                dbKeyLocation = store?.databaseKeyLocation,
                strongBox = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE),
                adbEnabled = Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1,
                patch = Build.VERSION.SECURITY_PATCH,
            )
        }
    }
}
