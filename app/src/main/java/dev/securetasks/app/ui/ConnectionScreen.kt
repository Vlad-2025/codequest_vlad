package dev.securetasks.app.ui

import android.app.Activity
import android.content.Context
import android.view.WindowManager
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
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import dev.securetasks.app.account.AccountRegistry
import dev.securetasks.app.account.AccountStore
import dev.securetasks.app.account.Session
import dev.securetasks.app.identity.DeviceAttestation
import dev.securetasks.app.identity.PolicyGate
import dev.securetasks.app.net.ApiClient
import dev.securetasks.shared.AttestationReportDto
import dev.securetasks.shared.Membership
import dev.securetasks.shared.OrgPolicy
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
    Color(0xFF274C77), // navy
    Color(0xFF6096BA), // steel blue
    Color(0xFF8B8C89), // warm grey
    Color(0xFF3E7CB1), // mid blue
    Color(0xFF1B3554), // deep navy
)

fun accountColor(index: Int): Color = AccountColors[index.mod(AccountColors.size)]

/**
 * Main screen. Account bar on top, then one step at a time for the active account:
 *   not connected -> create account (email code) -> sign in -> signed in (+ organisation)
 */
@Composable
fun ConnectionScreen(registry: AccountRegistry, incomingLink: String?, onLinkHandled: () -> Unit, resumeTick: Int = 0) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var entries by remember { mutableStateOf(registry.list()) }
    var activeId by remember { mutableStateOf(registry.activeId) }

    // The active account's store; switching accounts swaps keys, database and session.
    // If the phone is locked the database can't open yet: show that and try again on resume.
    var openAttempt by remember { mutableStateOf(0) }
    val opened: Pair<AccountStore?, String?> = remember(activeId, openAttempt) {
        val id = activeId
        if (id == null) null to null
        else try {
            AccountStore(context, id).also { it.restoreSession() } to null
        } catch (e: Exception) {
            null to (e.message ?: e.javaClass.simpleName)
        }
    }
    val store: AccountStore? = opened.first
    val lockedError: String? = opened.second
    LaunchedEffect(resumeTick) { if (lockedError != null) openAttempt++ }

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
    // Admin-signed policy in force for this account (last verified copy until the server answers).
    var policy by remember(store) { mutableStateOf(runCatching { store?.localPolicy() }.getOrNull() ?: OrgPolicy.DEFAULT) }
    var report by remember(store) { mutableStateOf<AttestationReportDto?>(null) }
    // From the server after sign-in: "pending" or "certified" (null = not known yet).
    var membership by remember(store) { mutableStateOf<String?>(null) }

    var snackCount by remember { mutableStateOf(0) }
    var snackText by remember { mutableStateOf<String?>(null) }
    fun say(msg: String, notify: Boolean = true) {
        log = (listOf(msg) + log).take(30)
        if (notify) { snackText = msg; snackCount++ }
    }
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
                say(withContext(Dispatchers.IO) { block() }, notify = label !in QuietLabels)
            } catch (e: ApiClient.ApiError) {
                say("$label failed: ${e.message}")
            } catch (e: Exception) {
                say("$label failed: ${e.javaClass.simpleName}: ${e.message}" + (e.cause?.let { " (${it.message})" } ?: ""))
            } finally {
                busy = false
                refresh()
            }
        }
    }

    /**
     * Fetches the policy and accepts it ONLY if the admin key this phone trusts signed it, it names
     * this server, and it isn't older than the copy we already have (no rollback to weaker settings).
     */
    suspend fun loadPolicy(s: AccountStore): String {
        val acct = s.load() ?: return "No account."
        val token = Session.token ?: return "Not signed in."
        val client = ApiClient(acct, s)
        val dto = client.policy(token)
        val statement = dto.statement
        val signature = dto.signature
        if (statement == null || signature == null) {
            policy = s.localPolicy() ?: OrgPolicy.DEFAULT
            return "No policy published yet: using the safe defaults."
        }
        val admin = client.org(token).people.firstOrNull { it.role == "admin" && it.identityKey != null }
            ?: error("Policy present but the admin has no signing key")
        val adminKey = admin.identityKey!!
        if (s.trustedAdminKey() == null) s.rememberAdminKey(Membership.keySha256(adminKey)) // trust on first use
        require(Membership.keySha256(adminKey) == s.trustedAdminKey()) { "Policy REJECTED: the admin key changed since this phone first saw it" }
        require(Membership.verify(adminKey, statement, signature)) { "Policy REJECTED: the admin's signature doesn't match" }
        val (p, server) = OrgPolicy.parse(statement)
        require(server == acct.serverUrl) { "Policy REJECTED: it is for another server" }
        val local = s.localPolicy()
        require(local == null || p.version >= local.version) { "Policy REJECTED: v${p.version} is older than v${local?.version} already on this phone" }
        val changed = local?.version != p.version
        s.saveLocalPolicy(statement)
        policy = p
        return if (changed) "Policy v${p.version} verified (signed by the admin) and applied." else "Policy v${p.version} unchanged."
    }

    fun runDeviceCheck(s: AccountStore) = task("Device check") {
        val acct = s.load() ?: error("No account")
        val r = DeviceAttestation.run(ApiClient(acct, s), Session.token ?: error("Not signed in"))
        report = r
        s.audit(if (r.ok) "device_check_passed" else "device_check_failed", r.checks.filter { !it.ok }.joinToString { it.name }.ifEmpty { "all checks" })
        if (r.ok) "Device check passed (verified by the server against Google's attestation roots)."
        else "Device check FAILED: " + r.checks.filter { !it.ok }.joinToString { "${it.name}: ${it.detail}" }
    }

    // Policy: reported events go to this account's audit log; the gate uses the verified policy.
    LaunchedEffect(store) {
        val s = store
        PolicyGate.reporter = if (s == null) null else { what: String -> runCatching { s.audit(what, "this phone") }; Unit }
    }
    LaunchedEffect(policy) { PolicyGate.policy = policy }

    // Screen capture: enforce = FLAG_SECURE (screenshots and mirroring show black); report = allowed but logged.
    val activity = context as? Activity
    // Only while signed in: the sign-in / setup screens show no company data.
    DisposableEffect(policy.screenCapture, store, signedIn) {
        val window = activity?.window
        if (signedIn && policy.screenCapture == OrgPolicy.ENFORCE) window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        else window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        var callback: Any? = null
        if (Build.VERSION.SDK_INT >= 34 && activity != null && store != null && signedIn && policy.screenCapture == OrgPolicy.REPORT) {
            val cb = Activity.ScreenCaptureCallback { runCatching { store.audit("would_have_blocked_screenshot", "this phone") } }
            activity.registerScreenCaptureCallback(activity.mainExecutor, cb)
            callback = cb
        }
        onDispose {
            if (Build.VERSION.SDK_INT >= 34 && callback != null) activity?.unregisterScreenCaptureCallback(callback as Activity.ScreenCaptureCallback)
        }
    }

    // After sign-in (and whenever the organisation changes): load + verify the policy.
    LaunchedEffect(store, signedIn, orgTick) {
        val s = store ?: return@LaunchedEffect
        if (!signedIn) return@LaunchedEffect
        try {
            // Whatever tab is open: make sure this account's signing key exists and the server knows it
            // (needed before the admin can approve you), and learn the approval state.
            withContext(Dispatchers.IO) {
                val acct = s.load() ?: return@withContext
                val client = ApiClient(acct, s)
                val me = client.me(Session.token ?: return@withContext)
                val local = s.signingKey.createIfMissing()
                if (me.identityKey == null) client.registerIdentity(Session.token ?: return@withContext, local)
                membership = me.membership
            }
            val msg = withContext(Dispatchers.IO) { loadPolicy(s) }
            if (!msg.endsWith("unchanged.")) say(msg)
        } catch (e: Exception) {
            say("Policy failed: ${e.message}")
        }
    }
    // Once per sign-in: prove to the server what this phone is.
    LaunchedEffect(store, signedIn) {
        val s = store ?: return@LaunchedEffect
        if (signedIn) runDeviceCheck(s)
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

    fun removeAccount(s: AccountStore) {
        val id = s.accountId
        task("Remove") {
            s.destroy()
            registry.remove(id)
            withContext(Dispatchers.Main) { switchTo(registry.activeId) }
            "Removed the account from this phone: its keys and encrypted database are destroyed."
        }
    }

    val activeEntry = entries.firstOrNull { it.id == activeId }
    val stripe = activeEntry?.let { accountColor(it.colorIndex) } ?: Color.Gray

    val acctNow = account
    val home = store != null && acctNow != null && acctNow.email != null && signedIn && lockedError == null && incomingLink == null
    if (home) {
        val s = store!!
        val acct = acctNow!!
        val isAdmin = (Session.user?.role ?: acct.role) == "admin"
        val api = { ApiClient(s.load() ?: acct, s) }
        val token = Session.token ?: ""
        val run: (String, suspend () -> String) -> Unit = { label, block -> task(label, block) }
        MainShell(
            entries = entries,
            activeId = activeId,
            busy = busy,
            live = live,
            latestMessage = snackText,
            messageCount = snackCount,
            onSwitchAccount = { id -> switchTo(id); say("Switched to ${registry.list().firstOrNull { it.id == id }?.label}") },
        ) { tab ->
            when (tab) {
                Tab.TASKS -> TasksSection(
                    store = s, serverUrl = acct.serverUrl, api = api, token = token, refreshTick = taskTick,
                    accountLabel = activeEntry?.label ?: "", busy = busy, run = run,
                )
                Tab.GROUPS -> GroupsSection(
                    store = s, serverUrl = acct.serverUrl, api = api, token = token, refreshTick = groupTick, busy = busy, run = run,
                )
                Tab.TEAM -> OrgSection(
                    store = s, serverUrl = acct.serverUrl, api = api, token = token, refreshTick = orgTick, busy = busy, run = run,
                )
                Tab.ASSISTANT -> AssistantScreen(api = api, token = token)
                Tab.ACCOUNT -> AccountScreen(
                    email = Session.user?.email ?: acct.email ?: "",
                    role = Session.user?.role ?: acct.role ?: "?",
                    membership = membership,
                    serverUrl = acct.serverUrl,
                    accountColor = stripe,
                    device = status,
                    policy = policy,
                    report = report,
                    entries = entries,
                    activeId = activeId,
                    activity = log,
                    busy = busy,
                    onCheckSession = {
                        task("Check") {
                            val client = ApiClient(acct, s)
                            val me = try {
                                client.me(Session.token ?: error("Not signed in"))
                            } catch (e: ApiClient.ApiError) {
                                if (e.httpStatus == 401) s.endSession() // expired or ended on the server
                                throw e
                            }
                            val hs = client.lastHandshake
                            "Server confirms: ${me.email} (${me.role}) over ${hs?.tlsVersion?.javaName} " +
                                "${hs?.cipherSuite?.javaName}, session tied to this account's certificate."
                        }
                    },
                    onSignOut = {
                        task("Sign out") {
                            Session.token?.let { runCatching { ApiClient(acct, s).logout(it) } }
                            s.audit("logout", "this phone")
                            s.endSession()
                            "Signed out."
                        }
                    },
                    onDeviceCheck = { runDeviceCheck(s) },
                    onSwitchAccount = { id -> switchTo(id) },
                    onRemoveAccount = { removeAccount(s) },
                    admin = if (!isAdmin) null else {
                        {
                            AdminSection(
                                store = s, serverUrl = acct.serverUrl, api = api, token = token, current = policy,
                                lastReport = report, busy = busy, run = run, onPublished = { loadPolicy(s) },
                            )
                        }
                    },
                    availability = { AvailabilitySection(api = api, token = token, busy = busy, run = run) },
                    audit = { AuditSection(store = s, api = api, token = token, isAdmin = isAdmin, busy = busy, run = run) },
                )
            }
        }
        return
    }

    Column(Modifier.fillMaxSize().safeDrawingPadding()) {
        Box(Modifier.fillMaxWidth().height(6.dp).background(stripe))
        Column(
            Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Column(Modifier.padding(top = 12.dp, bottom = 4.dp)) {
                Text("SecureTasks", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold)
                Text("End-to-end encrypted tasks on your company's own server", style = MaterialTheme.typography.bodyMedium,
                    color = tone.muted)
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
                        say("Added an account slot for ${link.serverUrl}. Create or move your account below.")
                        onLinkHandled()
                    },
                    onDismiss = onLinkHandled,
                )
            }

            val acct = account
            when {
                lockedError != null -> Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Account locked", style = MaterialTheme.typography.titleMedium)
                        Text(lockedError ?: "")
                        AppButton(onClick = { openAttempt++ }) { Text("Try again") }
                    }
                }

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

                else -> {} // signed in: shown by MainShell below
            }

            if (store != null) {
                SoftButton(
                    enabled = !busy,
                    onClick = { removeAccount(store) },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Remove this account from the phone") }
            }

            if (log.isNotEmpty()) {
                HorizontalDivider()
                log.take(8).forEach { Text(it, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall) }
            }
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
                AppButton(onClick = {}, colors = ButtonDefaults.buttonColors(containerColor = color)) { Text(e.label) }
            } else {
                SoftButton(enabled = !busy, onClick = { onSelect(e.id) }) { Text(e.label, color = color) }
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
                AppButton(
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
                    AppButton(
                        enabled = !busy && code.length == 6,
                        onClick = { onConfirm(enrollmentId!!, code, password) },
                    ) { Text("Confirm") }
                    SoftButton(enabled = !busy, onClick = { enrollmentId = null; code = "" }) { Text("Start over") }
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
            AppButton(
                enabled = !busy && password.isNotEmpty(),
                onClick = { onLogin(password); password = "" },
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Sign in") }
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
                if (link != null) AppButton(onClick = { onAccept(link) }) { Text("Trust and add account") }
                SoftButton(onClick = onDismiss) { Text("Dismiss") }
            }
        }
    }
}

data class DeviceStatus(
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

/** Automatic refreshes: written to the activity list, but no pop-up message. */
private val QuietLabels = setOf("Live update", "Refresh tasks", "Refresh groups", "Refresh", "Admin: users", "Policy")
