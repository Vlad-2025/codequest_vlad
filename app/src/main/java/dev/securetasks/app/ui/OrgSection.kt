package dev.securetasks.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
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
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import dev.securetasks.app.account.AccountStore
import dev.securetasks.app.account.Session
import dev.securetasks.app.net.ApiClient
import dev.securetasks.shared.ApprovalRequestDto
import dev.securetasks.shared.CertifyRequest
import dev.securetasks.shared.EncryptionKeys
import dev.securetasks.shared.InvitesResponse
import dev.securetasks.shared.Membership
import dev.securetasks.shared.PersonDto
import dev.securetasks.shared.Relationship
import dev.securetasks.shared.TaskActions
import java.text.DateFormat
import java.util.Base64
import java.util.Date

private val Good = Color(0xFF2E7D32)
private val Wait = Color(0xFF8D6E00)
private val Bad = Color(0xFFC62828)

/**
 * Organisation screen parts: my membership, approvals waiting for me, invites, and people.
 *
 * Every membership shown here is checked ON THIS PHONE: approval signatures are verified all the
 * way up to the admin's signing key, which this phone remembered the first time it saw it.
 * "Certified" in the server's database is not enough.
 */
@Composable
fun OrgSection(
    store: AccountStore,
    serverUrl: String,
    api: () -> ApiClient,
    token: String,
    refreshTick: Int,
    busy: Boolean,
    run: (label: String, block: suspend () -> String) -> Unit,
) {
    val context = LocalContext.current // the Activity: the fingerprint prompt appears on top of it
    var invites by remember { mutableStateOf<InvitesResponse?>(null) }
    var people by remember { mutableStateOf<List<PersonDto>>(emptyList()) }
    var waiting by remember { mutableStateOf<List<ApprovalRequestDto>>(emptyList()) }
    var verdicts by remember { mutableStateOf<Map<String, Membership.Verdict>>(emptyMap()) }
    var myKey by remember { mutableStateOf<String?>(null) }
    var keyWarning by remember { mutableStateOf<String?>(null) }
    var encKeyMissing by remember { mutableStateOf(false) }

    fun reload(label: String = "Refresh", before: suspend (ApiClient) -> String? = { null }) = run(label) {
        val client = api()
        val message = before(client)

        // 1. Make sure this account has a signing key, and that the server knows it.
        val me = client.me(token)
        val local = store.signingKey.createIfMissing()
        myKey = local
        keyWarning = null
        if (me.identityKey == null) {
            client.registerIdentity(token, local)
        } else if (me.identityKey != local) {
            keyWarning = "The server holds a DIFFERENT signing key for this account than this phone has."
        }

        // 2. Load the organisation and check every membership here, on the phone.
        invites = client.invites(token)
        val list = client.org(token).people
        val admin = list.firstOrNull { it.role == "admin" && it.identityKey != null }
        if (admin != null && store.trustedAdminKey() == null) {
            store.rememberAdminKey(Membership.keySha256(admin.identityKey!!)) // trust on first use
        }
        val byId = list.associateBy { it.id }
        val trusted = store.trustedAdminKey()
        verdicts = list.associate { it.id to Membership.check(it.id, byId, serverUrl, trusted) }
        people = list
        waiting = client.approvals(token).waiting

        // 3. Is my encryption key published (signed by me) and is it the one on this phone?
        val myBundle = Base64.getEncoder().encodeToString(store.encryptionKeys().publicBundle)
        val meListed = list.firstOrNull { it.id == me.id }
        encKeyMissing = meListed?.encryptionKey == null
        if (meListed != null && meListed.encryptionKey != null && (meListed.encryptionKey != myBundle || !EncryptionKeys.isAuthentic(meListed, serverUrl))) {
            keyWarning = "The server shows a different or unsigned encryption key for you."
        }

        message ?: "Up to date: ${list.size} people, ${waiting.size} waiting for your approval."
    }

    LaunchedEffect(token, refreshTick) { reload() }

    // ---------------------------------------------------------------- my membership
    val myId = Session.user?.id
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Your membership", style = MaterialTheme.typography.titleMedium)
            when (val v = myId?.let { verdicts[it] }) {
                is Membership.Verdict.Verified -> Text(
                    if (v.chain.isEmpty()) "✓ Admin: the root of trust" else "✓ Approved: ${v.chain.joinToString(" ← ")}",
                    color = Good,
                )
                Membership.Verdict.Pending -> Text("⏳ Waiting for the person who invited you to approve you.", color = Wait)
                is Membership.Verdict.Unproven -> Text("⚠ ${v.reason}", color = Bad)
                null -> Text("…")
            }
            myKey?.let {
                Text("Signing key: ${store.signingKey.location() ?: "?"} · fingerprint needed for every signature")
                Text("Your safety code: ${Membership.safetyCode(it)}", fontFamily = FontFamily.Monospace)
            }
            keyWarning?.let { Text("⚠ $it", color = Bad) }
            if (encKeyMissing && myId != null && verdicts[myId] is Membership.Verdict.Verified) {
                Text(
                    "To receive tasks from others, publish your encryption key. It's signed with your fingerprint, " +
                        "so the server can't swap it for one of its own.",
                    style = MaterialTheme.typography.bodySmall,
                )
                Button(enabled = !busy, onClick = {
                    reload("Publish key") { client ->
                        val bundle = Base64.getEncoder().encodeToString(store.encryptionKeys().publicBundle)
                        val statement = EncryptionKeys.statement(serverUrl, myId, bundle)
                        val sig = store.signingKey.signWithFingerprint(context, statement, "Publish your encryption key",
                            "So others can share tasks with you")
                        client.registerEncryptionKey(token, bundle, sig)
                        store.audit("encryption_key_published", Membership.keySha256(bundle).take(16))
                        "Encryption key published (post-quantum hybrid, signed by you)."
                    }
                }, modifier = Modifier.fillMaxWidth()) { Text("Publish encryption key (fingerprint)") }
            }
        }
    }

    // ---------------------------------------------------------------- approvals for me
    if (waiting.isNotEmpty()) {
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Waiting for your approval", style = MaterialTheme.typography.titleMedium)
                Text(
                    "Ask them to read their safety code to you. If it matches, approve with your fingerprint.",
                    style = MaterialTheme.typography.bodySmall,
                )
                waiting.forEach { w ->
                    val code = Membership.safetyCode(w.identityKey)
                    val rel = if (w.relationship == Relationship.SUBORDINATE) "reports to you" else if (w.relationship == Relationship.EQUAL) "your equal" else "member"
                    Text("${w.email} · $rel")
                    Text("Safety code: $code", fontFamily = FontFamily.Monospace)
                    Button(
                        enabled = !busy && myId != null,
                        onClick = {
                            reload("Approve") { client ->
                                val statement = Membership.Statement(
                                    server = serverUrl,
                                    subjectId = w.subjectId,
                                    subjectEmail = w.email,
                                    subjectKeySha256 = Membership.keySha256(w.identityKey),
                                    issuerId = myId!!,
                                    issuedAtMillis = System.currentTimeMillis(),
                                ).encode()
                                val signature = store.signingKey.signWithFingerprint(
                                    context, statement,
                                    title = "Approve ${w.email}",
                                    subtitle = "Safety code $code",
                                )
                                client.approve(token, CertifyRequest(w.subjectId, statement, signature))
                                store.audit("member_approved", w.subjectId, TaskActions.hash(statement))
                                "Approved ${w.email} with your fingerprint."
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) { Text("Approve with fingerprint") }
                    HorizontalDivider()
                }
            }
        }
    }

    // ---------------------------------------------------------------- invite someone
    var email by remember { mutableStateOf("") }
    var relationship by remember { mutableStateOf(Relationship.SUBORDINATE) }

    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Invite someone", style = MaterialTheme.typography.titleMedium)
            OutlinedTextField(
                value = email, onValueChange = { email = it }, label = { Text("Their email") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
                modifier = Modifier.fillMaxWidth(),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Choice("Reports to me", relationship == Relationship.SUBORDINATE) { relationship = Relationship.SUBORDINATE }
                Choice("Equal", relationship == Relationship.EQUAL) { relationship = Relationship.EQUAL }
            }
            Button(
                enabled = !busy && email.isNotBlank(),
                onClick = {
                    val target = email.trim()
                    val rel = relationship
                    reload("Invite") { client ->
                        client.createInvite(token, target, rel)
                        store.audit("invite_sent_$rel", target)
                        email = ""
                        "Invite sent to $target (demo inbox: http://127.0.0.1:8025)."
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Send invite") }
        }
    }

    // ---------------------------------------------------------------- invites for me
    val received = invites?.received.orEmpty()
    if (received.isNotEmpty()) {
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Invites for you", style = MaterialTheme.typography.titleMedium)
                received.forEach { inv ->
                    val what = if (inv.relationship == Relationship.SUBORDINATE) "on their team (they'd be your manager)" else "as an equal"
                    Text("${inv.inviterEmail} invited you $what · expires ${date(inv.expiresAtMillis)}")
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(enabled = !busy, onClick = {
                            reload("Accept") {
                                it.respondInvite(token, inv.id, accept = true)
                                store.audit("invite_accepted_${inv.relationship}", inv.id)
                                "Accepted ${inv.inviterEmail}'s invite."
                            }
                        }) { Text("Accept") }
                        OutlinedButton(enabled = !busy, onClick = {
                            reload("Decline") {
                                it.respondInvite(token, inv.id, accept = false)
                                store.audit("invite_declined", inv.id)
                                "Declined ${inv.inviterEmail}'s invite."
                            }
                        }) { Text("Decline") }
                    }
                    HorizontalDivider()
                }
            }
        }
    }

    // ---------------------------------------------------------------- people
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("People", style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                OutlinedButton(enabled = !busy, onClick = { reload() }) { Text("Refresh") }
            }
            people.forEach { p ->
                val relation = when (p.relation) {
                    "you" -> "you"
                    "manages_you" -> "your manager"
                    "you_manage" -> "reports to you"
                    "equal" -> "your equal"
                    else -> "—"
                }
                Text("${p.email} · ${p.role} · $relation")
                when (val v = verdicts[p.id]) {
                    is Membership.Verdict.Verified -> Text(
                        if (v.chain.isEmpty()) "   ✓ root of trust" else "   ✓ verified · approved by ${v.chain.first()}",
                        color = Good, style = MaterialTheme.typography.bodySmall,
                    )
                    Membership.Verdict.Pending -> Text("   ⏳ waiting for approval", color = Wait, style = MaterialTheme.typography.bodySmall)
                    is Membership.Verdict.Unproven -> Text("   ⚠ not proven: ${v.reason}", color = Bad, style = MaterialTheme.typography.bodySmall)
                    null -> {}
                }
            }
            val sent = invites?.sent.orEmpty()
            if (sent.isNotEmpty()) {
                HorizontalDivider()
                Text("Invites you sent", style = MaterialTheme.typography.titleSmall)
                sent.forEach { inv ->
                    val rel = if (inv.relationship == Relationship.SUBORDINATE) "reports to you" else "equal"
                    Text("${inv.email} · $rel · ${inv.status}", style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

@Composable
private fun Choice(label: String, selected: Boolean, onClick: () -> Unit) {
    if (selected) Button(onClick = onClick) { Text(label) } else OutlinedButton(onClick = onClick) { Text(label) }
}

private fun date(millis: Long): String = DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(millis))
