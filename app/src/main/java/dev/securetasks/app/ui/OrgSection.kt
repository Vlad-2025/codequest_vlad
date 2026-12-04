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
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import dev.securetasks.app.net.ApiClient
import dev.securetasks.shared.InvitesResponse
import dev.securetasks.shared.PersonDto
import dev.securetasks.shared.Relationship
import java.text.DateFormat
import java.util.Date

/**
 * Organisation screen parts: invite someone, answer invites, see who manages whom.
 *
 * @param api   makes a fresh ApiClient for the current account
 * @param token the current session token
 * @param run   the screen's background-task runner (shows ✓ / ✗ in the log)
 */
@Composable
fun OrgSection(
    api: () -> ApiClient,
    token: String,
    busy: Boolean,
    run: (label: String, block: suspend () -> String) -> Unit,
) {
    var invites by remember { mutableStateOf<InvitesResponse?>(null) }
    var people by remember { mutableStateOf<List<PersonDto>>(emptyList()) }

    fun reload(label: String = "Refresh", before: suspend (ApiClient) -> String? = { null }) = run(label) {
        val client = api()
        val message = before(client)
        invites = client.invites(token)
        people = client.org(token).people
        message ?: "Up to date: ${people.size} people, ${invites?.received?.size ?: 0} invites for you."
    }

    LaunchedEffect(token) { reload() }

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
                            reload("Accept") { it.respondInvite(token, inv.id, accept = true); "Accepted ${inv.inviterEmail}'s invite." }
                        }) { Text("Accept") }
                        OutlinedButton(enabled = !busy, onClick = {
                            reload("Decline") { it.respondInvite(token, inv.id, accept = false); "Declined ${inv.inviterEmail}'s invite." }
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
