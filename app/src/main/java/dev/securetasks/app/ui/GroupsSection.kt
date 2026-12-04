package dev.securetasks.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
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
import androidx.compose.ui.unit.dp
import dev.securetasks.app.account.AccountStore
import dev.securetasks.app.account.Session
import dev.securetasks.app.net.ApiClient
import dev.securetasks.shared.EncryptionKeys
import dev.securetasks.shared.GroupDto
import dev.securetasks.shared.Groups
import dev.securetasks.shared.Membership
import dev.securetasks.shared.PersonDto
import dev.securetasks.shared.TaskActions
import java.util.UUID

private val GOk = Color(0xFF2E7D32)
private val GBad = Color(0xFFC62828)

/**
 * Groups: create one (you become its leader); as leader add people, set roles (sub-leader /
 * member) and remove people. Every change is signed with the leader's fingerprint, and every phone
 * checks each member's record before trusting it (and before wrapping task keys for them).
 */
@Composable
fun GroupsSection(
    store: AccountStore,
    serverUrl: String,
    api: () -> ApiClient,
    token: String,
    refreshTick: Int,
    busy: Boolean,
    run: (label: String, block: suspend () -> String) -> Unit,
) {
    val context = LocalContext.current
    val myId = Session.user?.id
    var groups by remember { mutableStateOf<List<GroupDto>>(emptyList()) }
    var people by remember { mutableStateOf<Map<String, PersonDto>>(emptyMap()) }
    var verified by remember { mutableStateOf<Set<String>>(emptySet()) }
    var managing by remember { mutableStateOf<String?>(null) }

    fun reload(label: String = "Refresh groups", action: suspend (ApiClient) -> String? = { null }) = run(label) {
        val client = api()
        val message = action(client)
        val byId = client.org(token).people.associateBy { it.id }
        val trusted = store.trustedAdminKey()
        verified = byId.keys.filter { Membership.check(it, byId, serverUrl, trusted) is Membership.Verdict.Verified }.toSet()
        people = byId
        groups = client.groups(token).groups
        message ?: "Groups up to date: ${groups.size}."
    }

    LaunchedEffect(token, refreshTick) { reload() }

    suspend fun sign(client: ApiClient, groupId: String, action: String, userId: String, role: String, name: String, prompt: String) {
        val statement = Groups.Statement(
            server = serverUrl, groupId = groupId, actorId = myId ?: error("Not signed in"), action = action,
            userId = userId, role = role, name = name, seq = store.nextSeq(), timeMillis = System.currentTimeMillis(),
        ).encode()
        val signature = store.signingKey.signWithFingerprint(context, statement, prompt, "Your fingerprint signs this group change")
        client.groupChange(token, statement, signature)
        store.audit("group_$action", "$groupId:$userId", TaskActions.hash(statement))
    }

    fun email(id: String) = if (id == myId) "you" else people[id]?.email ?: "?"
    fun roleLabel(r: String) = when (r) { Groups.LEADER -> "leader"; Groups.SUB_LEADER -> "sub-leader"; else -> "member" }

    var newName by remember { mutableStateOf("") }

    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Groups", style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                OutlinedButton(enabled = !busy, onClick = { reload() }) { Text("Refresh") }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(newName, { newName = it.replace("\n", "") }, label = { Text("New group name") },
                    singleLine = true, modifier = Modifier.weight(1f))
                Button(enabled = !busy && newName.isNotBlank() && myId != null, onClick = {
                    val name = newName.trim()
                    reload("Create group") { client ->
                        sign(client, UUID.randomUUID().toString(), Groups.CREATE, myId!!, Groups.LEADER, name, "Create group \"$name\"")
                        newName = ""
                        "Created group \"$name\": you're its leader."
                    }
                }) { Text("Create") }
            }

            groups.forEach { g ->
                HorizontalDivider()
                val iAmLeader = g.leaderId == myId
                val problems = g.members.mapNotNull { m -> Groups.checkMember(g, m, people, serverUrl)?.let { m.userId to it } }.toMap()
                Text("${g.name} · led by ${email(g.leaderId)} · ${g.members.size} people", style = MaterialTheme.typography.titleSmall)
                g.members.sortedBy { listOf(Groups.LEADER, Groups.SUB_LEADER, Groups.MEMBER).indexOf(it.role) }.forEach { m ->
                    val p = problems[m.userId]
                    Text(
                        "   ${email(m.userId)} · ${roleLabel(m.role)} · " + (if (p == null) "🔒 ✓ signed by leader" else "⚠ $p"),
                        color = if (p == null) GOk else GBad, style = MaterialTheme.typography.bodySmall,
                    )
                    if (iAmLeader && managing == g.id && m.userId != g.leaderId) {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            val newRole = if (m.role == Groups.SUB_LEADER) Groups.MEMBER else Groups.SUB_LEADER
                            OutlinedButton(enabled = !busy, onClick = {
                                reload("Role") { client ->
                                    sign(client, g.id, Groups.ROLE, m.userId, newRole, "-", "Make ${email(m.userId)} ${roleLabel(newRole)}")
                                    "${email(m.userId)} is now ${roleLabel(newRole)} in ${g.name}."
                                }
                            }) { Text("Make ${roleLabel(newRole)}") }
                            OutlinedButton(enabled = !busy, onClick = {
                                reload("Remove") { client ->
                                    sign(client, g.id, Groups.REMOVE, m.userId, m.role, "-", "Remove ${email(m.userId)} from ${g.name}")
                                    "Removed ${email(m.userId)}: they lost the keys of tasks they had through ${g.name}."
                                }
                            }) { Text("Remove") }
                        }
                    }
                }
                if (iAmLeader) {
                    if (managing != g.id) {
                        OutlinedButton(enabled = !busy, onClick = { managing = g.id }) { Text("Manage members") }
                    } else {
                        val inGroup = g.members.map { it.userId }.toSet()
                        val candidates = people.values.filter {
                            it.id !in inGroup && it.id in verified && EncryptionKeys.isAuthentic(it, serverUrl)
                        }
                        if (candidates.isEmpty()) {
                            Text("Nobody to add: people must be approved and have published their encryption key.",
                                style = MaterialTheme.typography.bodySmall)
                        }
                        candidates.forEach { c ->
                            OutlinedButton(enabled = !busy, onClick = {
                                reload("Add member") { client ->
                                    sign(client, g.id, Groups.ADD, c.id, Groups.MEMBER, "-", "Add ${c.email} to ${g.name}")
                                    "Added ${c.email} to ${g.name}."
                                }
                            }, modifier = Modifier.fillMaxWidth()) { Text("Add ${c.email}") }
                        }
                        OutlinedButton(onClick = { managing = null }) { Text("Done") }
                    }
                }
            }
        }
    }
}
