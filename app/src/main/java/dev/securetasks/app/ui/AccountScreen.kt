package dev.securetasks.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.securetasks.app.account.AccountRegistry
import dev.securetasks.app.account.AccountStore
import dev.securetasks.shared.AttestationReportDto
import dev.securetasks.shared.OrgPolicy

@Composable
private fun ModeLine(label: String, m: String) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text(label, color = tone.muted, modifier = Modifier.weight(1f))
        if (m == OrgPolicy.ENFORCE) StatusChip("enforce", Kind.OK) else StatusChip("report only", Kind.WAIT)
    }
}

@Composable
private fun InfoRow(label: String, value: String, valueColor: Color? = null) {
    Row(Modifier.fillMaxWidth()) {
        Text(label, color = tone.muted, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(0.45f))
        Text(value, style = MaterialTheme.typography.bodyMedium, color = valueColor ?: MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.weight(0.55f))
    }
}

/** Account tab: who you are, this phone's security, the company policy, admin tools, audit log, accounts. */
@Composable
fun AccountScreen(
    email: String,
    role: String,
    membership: String?,
    serverUrl: String,
    accountColor: Color,
    device: DeviceStatus,
    policy: OrgPolicy,
    report: AttestationReportDto?,
    entries: List<AccountRegistry.Entry>,
    activeId: String?,
    activity: List<String>,
    busy: Boolean,
    onCheckSession: () -> Unit,
    onSignOut: () -> Unit,
    onDeviceCheck: () -> Unit,
    onSwitchAccount: (String) -> Unit,
    onRemoveAccount: () -> Unit,
    admin: (@Composable () -> Unit)?,
    availability: @Composable () -> Unit,
    audit: @Composable () -> Unit,
) {
    // ---------------------------------------------------------------- profile
    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer)) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            Avatar(email, accountColor, size = 52)
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(email, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onPrimaryContainer)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Chip(role, MaterialTheme.colorScheme.onPrimary, MaterialTheme.colorScheme.primary)
                    when (membership) {
                        "certified" -> StatusChip("approved", Kind.OK)
                        "pending" -> StatusChip("waiting for approval", Kind.WAIT)
                        else -> {}
                    }
                }
                Text(serverUrl, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onPrimaryContainer)
            }
        }
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        AppButton(enabled = !busy, onClick = onCheckSession, modifier = Modifier.weight(1f)) { Text("Check session") }
        SoftButton(enabled = !busy, onClick = onSignOut, modifier = Modifier.weight(1f)) { Text("Sign out") }
    }

    availability()

    // ---------------------------------------------------------------- this phone
    SectionCard(
        "This phone",
        "Keys never leave the secure hardware",
        action = { SoftButton(enabled = !busy, onClick = onDeviceCheck) { Text("Device check") } },
    ) {
        when {
            report == null -> StatusChip("Device check not run yet", Kind.INFO)
            report.ok -> StatusChip("Device check passed (verified by the server)", Kind.OK)
            else -> StatusChip("Device check failed", Kind.BAD)
        }
        report?.checks?.forEach { c ->
            StatusLine("${c.name}: ${c.detail}", if (c.ok) Kind.OK else Kind.BAD)
        }
        HorizontalDivider()
        InfoRow("Account key", device.keyLocation ?: "none yet")
        InfoRow("Certificate", device.certSummary ?: "none yet")
        InfoRow("Local database", "encrypted (SQLCipher), key in ${device.dbKeyLocation ?: "—"}")
        InfoRow("StrongBox", if (device.strongBox) "available" else "not available")
        InfoRow("USB debugging", if (device.adbEnabled) "ON" else "off", if (device.adbEnabled) tone.warn else null)
        InfoRow("Security patch", device.patch)
    }

    // ---------------------------------------------------------------- policy (read-only here)
    SectionCard(
        "Company policy",
        if (policy.version == 0) "No policy published yet: safe defaults" else "v${policy.version} · signed by the admin, checked on this phone",
    ) {
        ModeLine("Screen capture", policy.screenCapture)
        ModeLine("USB debugging", policy.usbDebugging)
        ModeLine("Device check", policy.attestation)
        InfoRow("Minimum patch", policy.minPatch)
        InfoRow("Invites expire", "${policy.inviteDays} days")
        InfoRow("Wipe if unused", "${policy.inactivityDays} days")
    }

    admin?.invoke()
    audit()

    // ---------------------------------------------------------------- accounts + settings
    var confirmRemove by remember { mutableStateOf(false) }
    SectionCard("Accounts on this phone", "Each has its own keys, database and session") {
        entries.forEach { e ->
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                Avatar(e.label, accountColor(e.colorIndex), size = 28)
                Spacer(Modifier.width(12.dp))
                Text(e.label, modifier = Modifier.weight(1f), fontWeight = if (e.id == activeId) FontWeight.SemiBold else FontWeight.Normal)
                if (e.id == activeId) Text("active", color = tone.muted, style = MaterialTheme.typography.labelMedium)
                else TextButton(enabled = !busy, onClick = { onSwitchAccount(e.id) }) { Text("Switch") }
            }
        }
        Text("To add one, open an enrollment or invite link (QR code, email or adb).", style = MaterialTheme.typography.bodySmall, color = tone.muted)
        HorizontalDivider()
        SoftButton(
            enabled = !busy, onClick = { confirmRemove = true }, modifier = Modifier.fillMaxWidth(),
            colors = dangerColors(),
        ) { Text("Remove this account from the phone") }
    }
    if (confirmRemove) {
        AlertDialog(
            onDismissRequest = { confirmRemove = false },
            title = { Text("Remove $email from this phone?") },
            text = { Text("Its keys and encrypted database are destroyed. Tasks shared with it can't be read on this phone again. The account itself stays on the server.") },
            confirmButton = { TextButton(onClick = { confirmRemove = false; onRemoveAccount() }) { Text("Remove", color = tone.bad) } },
            dismissButton = { TextButton(onClick = { confirmRemove = false }) { Text("Cancel") } },
        )
    }

    // ---------------------------------------------------------------- recent activity on this phone
    var showActivity by remember { mutableStateOf(false) }
    SectionCard("Recent activity", "Results of what you did in this session",
        action = { TextButton(onClick = { showActivity = !showActivity }) { Text(if (showActivity) "Hide" else "Show") } }) {
        if (showActivity) {
            if (activity.isEmpty()) Text("Nothing yet.", color = tone.muted)
            activity.forEach { Text(it, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall) }
        }
    }
}
