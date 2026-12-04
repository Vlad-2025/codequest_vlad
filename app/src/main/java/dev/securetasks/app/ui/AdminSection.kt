package dev.securetasks.app.ui

import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.width
import androidx.compose.material3.FilterChip
import androidx.compose.ui.Alignment
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import dev.securetasks.app.account.AccountStore
import dev.securetasks.app.net.ApiClient
import dev.securetasks.shared.AdminUserDto
import dev.securetasks.shared.AttestationReportDto
import dev.securetasks.shared.OrgPolicy

/**
 * Admin panel (admin only): the organisation's policy (published with the admin's fingerprint
 * signature) and an overview of everyone's membership and device check.
 */
@Composable
fun AdminSection(
    store: AccountStore,
    serverUrl: String,
    api: () -> ApiClient,
    token: String,
    current: OrgPolicy,
    lastReport: AttestationReportDto?,
    busy: Boolean,
    run: (label: String, block: suspend () -> String) -> Unit,
    onPublished: suspend () -> Unit,
) {
    val context = LocalContext.current
    var users by remember { mutableStateOf<List<AdminUserDto>>(emptyList()) }

    // Editable copy of the policy.
    var screen by remember(current) { mutableStateOf(current.screenCapture) }
    var usb by remember(current) { mutableStateOf(current.usbDebugging) }
    var attest by remember(current) { mutableStateOf(current.attestation) }
    var minPatch by remember(current) { mutableStateOf(current.minPatch) }
    var inviteDays by remember(current) { mutableStateOf(current.inviteDays.toString()) }
    var inactivityDays by remember(current) { mutableStateOf(current.inactivityDays.toString()) }
    var appDigest by remember(current) { mutableStateOf(current.appDigest) }

    fun loadUsers() = run("Admin: users") {
        users = api().adminUsers(token).users
        "Admin overview: ${users.size} people."
    }
    LaunchedEffect(token) { loadUsers() }

    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLowest)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Admin panel", style = MaterialTheme.typography.titleMedium)
            Text("Policy v${current.version} in force. Changes are signed with your fingerprint; phones reject unsigned ones.",
                style = MaterialTheme.typography.bodySmall)

            ModeRow("Screen capture (screenshots, screen mirroring)", screen) { screen = it }
            ModeRow("USB debugging", usb) { usb = it }
            ModeRow("Device attestation", attest) { attest = it }

            OutlinedTextField(minPatch, { minPatch = it.trim() }, label = { Text("Minimum security patch (YYYY-MM)") },
                singleLine = true, modifier = Modifier.fillMaxWidth())
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(inviteDays, { inviteDays = it.filter(Char::isDigit) }, label = { Text("Invite expiry (days)") },
                    singleLine = true, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number), modifier = Modifier.weight(1f))
                OutlinedTextField(inactivityDays, { inactivityDays = it.filter(Char::isDigit) }, label = { Text("Wipe after unused (days)") },
                    singleLine = true, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number), modifier = Modifier.weight(1f))
            }
            Text("App signing key: " + if (appDigest == "-") "not pinned" else appDigest.take(16) + "…", style = MaterialTheme.typography.bodySmall)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SoftButton(enabled = lastReport?.appDigest != null, onClick = { appDigest = lastReport?.appDigest ?: "-" }) {
                    Text("Pin this build's key")
                }
                SoftButton(onClick = { appDigest = "-" }) { Text("Unpin") }
            }

            AppButton(enabled = !busy, onClick = {
                run("Publish policy") {
                    val onServer = api().policy(token).statement
                        ?.let { runCatching { OrgPolicy.parse(it).first.version }.getOrNull() } ?: 0
                    val next = OrgPolicy(
                        version = maxOf(current.version, onServer) + 1,
                        screenCapture = screen, usbDebugging = usb, attestation = attest,
                        minPatch = minPatch, inviteDays = inviteDays.toIntOrNull() ?: 7,
                        inactivityDays = inactivityDays.toIntOrNull() ?: 30, appDigest = appDigest,
                        timeMillis = System.currentTimeMillis(),
                    )
                    next.validate()
                    val statement = next.encode(serverUrl)
                    val sig = store.signingKey.signWithFingerprint(context, statement, "Publish policy v${next.version}",
                        "Applies to every phone in the company")
                    api().publishPolicy(token, statement, sig)
                    store.audit("policy_published_v${next.version}", "screen=$screen,usb=$usb,attest=$attest")
                    onPublished()
                    "Policy v${next.version} published and signed."
                }
            }, modifier = Modifier.fillMaxWidth()) { Text("Publish policy (fingerprint)") }

            HorizontalDivider()
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("People and their devices", style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
                SoftButton(enabled = !busy, onClick = { loadUsers() }) { Text("Refresh") }
            }
            users.forEach { u ->
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                    Avatar(u.email, if (u.role == "admin") Palette.Navy else Palette.Steel, size = 32)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(u.email, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
                        Text("${u.role} · ${if (u.membership == "certified") "approved" else "waiting for approval"}",
                            style = MaterialTheme.typography.bodySmall, color = tone.muted)
                        when (u.attestationOk) {
                            true -> StatusLine("Device check passed", Kind.OK)
                            false -> StatusLine("Device check failed: ${u.attestationSummary}", Kind.BAD)
                            null -> StatusLine("Device not checked yet", Kind.INFO)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ModeRow(label: String, value: String, onChange: (String) -> Unit) {
    Text(label, style = MaterialTheme.typography.bodyMedium)
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        listOf(OrgPolicy.ENFORCE to "Enforce", OrgPolicy.REPORT to "Report only").forEach { (v, l) ->
            FilterChip(selected = value == v, onClick = { onChange(v) }, label = { Text(l) })
        }
    }
}
