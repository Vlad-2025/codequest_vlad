package dev.securetasks.app.ui

import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.width
import androidx.compose.material3.TextButton
import androidx.compose.ui.Alignment
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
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

    SectionCard("New group", "You become its leader; every membership is signed by you",
        action = { TextButton(enabled = !busy, onClick = { reload() }) { Text("Refresh") } }) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(newName, { newName = it.replace("\n", "") }, label = { Text("Group name") },
                singleLine = true, modifier = Modifier.weight(1f))
            AppButton(enabled = !busy && newName.isNotBlank() && myId != null, onClick = {
                val name = newName.trim()
                reload("Create group") { client ->
                    sign(client, UUID.randomUUID().toString(), Groups.CREATE, myId!!, Groups.LEADER, name, "Create group \"$name\"")
                    newName = ""
                    "Created group \"$name\": you're its leader."
                }
            }) { Text("Create") }
        }
    }

    if (groups.isEmpty()) Text("No groups yet.", color = tone.muted, modifier = Modifier.padding(8.dp))

    groups.forEach { g ->
        val iAmLeader = g.leaderId == myId
        val problems = g.members.mapNotNull { m -> Groups.checkMember(g, m, people, serverUrl)?.let { m.userId to it } }.toMap()
        SectionCard(g.name, "Led by ${email(g.leaderId)} · ${g.members.size} ${if (g.members.size == 1) "person" else "people"}") {
            g.members.sortedBy { listOf(Groups.LEADER, Groups.SUB_LEADER, Groups.MEMBER).indexOf(it.role) }.forEach { m ->
                val p = problems[m.userId]
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp)) {
                    Avatar(email(m.userId), if (m.role == Groups.LEADER) Palette.Navy else Palette.Steel, size = 36)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(email(m.userId), style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium,
                            maxLines = 1, overflow = TextOverflow.Ellipsis)
                        if (p == null) StatusLine("Membership signed by the leader", Kind.LOCKED) else StatusLine(p, Kind.BAD)
                    }
                    Spacer(Modifier.width(8.dp))
                    when (m.role) {
                        Groups.LEADER -> Chip("Leader", MaterialTheme.colorScheme.onPrimary, MaterialTheme.colorScheme.primary)
                        Groups.SUB_LEADER -> Chip("Sub-leader", MaterialTheme.colorScheme.onSecondaryContainer, MaterialTheme.colorScheme.secondaryContainer)
                        else -> Chip("Member", tone.muted, MaterialTheme.colorScheme.surfaceContainer)
                    }
                }
                if (iAmLeader && managing == g.id && m.userId != g.leaderId) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(start = 48.dp, bottom = 6.dp)) {
                        val newRole = if (m.role == Groups.SUB_LEADER) Groups.MEMBER else Groups.SUB_LEADER
                        SoftButton(enabled = !busy, onClick = {
                            reload("Role") { client ->
                                sign(client, g.id, Groups.ROLE, m.userId, newRole, "-", "Make ${email(m.userId)} ${roleLabel(newRole)}")
                                "${email(m.userId)} is now ${roleLabel(newRole)} in ${g.name}."
                            }
                        }) { Text("Make ${roleLabel(newRole)}") }
                        SoftButton(enabled = !busy, colors = dangerColors(), onClick = {
                            reload("Remove") { client ->
                                sign(client, g.id, Groups.REMOVE, m.userId, m.role, "-", "Remove ${email(m.userId)} from ${g.name}")
                                "Removed ${email(m.userId)}: they lost the keys of tasks they had through ${g.name}."
                            }
                        }) { Text("Remove") }
                    }
                }
            }
            if (iAmLeader) {
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                if (managing != g.id) {
                    SoftButton(enabled = !busy, onClick = { managing = g.id }, modifier = Modifier.fillMaxWidth()) { Text("Manage members") }
                } else {
                    val inGroup = g.members.map { it.userId }.toSet()
                    val candidates = people.values.filter {
                        it.id !in inGroup && it.id in verified && EncryptionKeys.isAuthentic(it, serverUrl)
                    }
                    Text("Add people", style = MaterialTheme.typography.labelLarge)
                    if (candidates.isEmpty()) {
                        Text("Nobody to add: people must be approved and have published their encryption key.",
                            style = MaterialTheme.typography.bodySmall, color = tone.muted)
                    }
                    candidates.forEach { c ->
                        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                            Avatar(c.email, Palette.Stone, size = 28)
                            Spacer(Modifier.width(12.dp))
                            Text(c.email, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                            TextButton(enabled = !busy, onClick = {
                                reload("Add member") { client ->
                                    sign(client, g.id, Groups.ADD, c.id, Groups.MEMBER, "-", "Add ${c.email} to ${g.name}")
                                    "Added ${c.email} to ${g.name}."
                                }
                            }) { Text("Add") }
                        }
                    }
                    AppButton(onClick = { managing = null }, modifier = Modifier.fillMaxWidth()) { Text("Done") }
                }
            }
        }
    }
}
