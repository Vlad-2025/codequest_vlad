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
import androidx.compose.ui.unit.dp
import dev.securetasks.app.account.AccountStore
import dev.securetasks.app.account.Session
import dev.securetasks.app.net.ApiClient
import dev.securetasks.app.notify.TaskWatch
import dev.securetasks.shared.EncryptionKeys
import dev.securetasks.shared.GroupDto
import dev.securetasks.shared.Groups
import dev.securetasks.shared.Membership
import dev.securetasks.shared.PersonDto
import dev.securetasks.shared.Policy
import dev.securetasks.shared.TaskActionRequest
import dev.securetasks.shared.TaskActions
import dev.securetasks.shared.TaskCrypto
import dev.securetasks.shared.TaskDto
import dev.securetasks.shared.TaskPayload
import dev.securetasks.shared.TaskStatus
import kotlinx.serialization.json.Json
import java.util.Base64
import java.util.UUID

private val Ok = Color(0xFF2E7D32)
private val Warn = Color(0xFFC62828)
private val Muted = Color(0xFF757575)

/** A task as shown on screen: decrypted here, with the result of checking its signatures. */
private class ShownTask(
    val dto: TaskDto,
    val payload: TaskPayload?,
    /** null = everything checks out; otherwise what's wrong. */
    val problem: String?,
    val signedBy: String?,
)

/**
 * Tasks, end-to-end encrypted, with delegation.
 *
 * On this phone: content is encrypted with a per-task key; that key is wrapped with each reader's
 * hybrid (X25519 + ML-KEM-768) key; every change, including every delegation, is a statement signed
 * with a fingerprint. When showing tasks the phone re-checks the latest change and every delegation
 * record, and decrypts; anything that doesn't add up is shown as ⚠ instead of being trusted.
 */
@Composable
fun TasksSection(
    store: AccountStore,
    serverUrl: String,
    api: () -> ApiClient,
    token: String,
    refreshTick: Int,
    accountLabel: String,
    busy: Boolean,
    run: (label: String, block: suspend () -> String) -> Unit,
) {
    val context = LocalContext.current
    val json = remember { Json { ignoreUnknownKeys = true } }
    var tasks by remember { mutableStateOf<List<ShownTask>>(emptyList()) }
    var people by remember { mutableStateOf<Map<String, PersonDto>>(emptyMap()) }
    var verified by remember { mutableStateOf<Set<String>>(emptySet()) }
    var groups by remember { mutableStateOf<Map<String, GroupDto>>(emptyMap()) }
    val myId = Session.user?.id

    fun reload(label: String = "Refresh tasks", action: suspend (ApiClient) -> String? = { null }) = run(label) {
        val client = api()
        val message = action(client)
        val byId = client.org(token).people.associateBy { it.id }
        val trusted = store.trustedAdminKey()
        val mine = store.encryptionKeys()
        verified = byId.keys.filter { Membership.check(it, byId, serverUrl, trusted) is Membership.Verdict.Verified }.toSet()
        people = byId
        val gs = client.groups(token).groups.associateBy { it.id }
        groups = gs
        val fetched = client.tasks(token).tasks
        tasks = fetched.map { verifyAndDecrypt(it, byId, gs, verified, serverUrl, store, mine, myId, json) }
        myId?.let { TaskWatch.process(context, store, fetched, byId, serverUrl, it, accountLabel) }
        message ?: "Tasks up to date: ${tasks.count { !it.dto.deleted }}."
    }

    LaunchedEffect(token, refreshTick) { reload(if (refreshTick > 0) "Live update" else "Refresh tasks") }

    /** Signs one change with the fingerprint and sends it. */
    suspend fun send(
        client: ApiClient,
        action: String,
        d: TaskDto?,
        taskId: String,
        status: String,
        content: String,
        ciphertext: String? = null,
        wrappedKeys: Map<String, String>? = null,
        target: String = "-",
        depth: Int = 0,
        prompt: String,
    ) {
        val statement = TaskActions.Statement(
            server = serverUrl,
            actorId = myId ?: error("Not signed in"),
            action = action,
            taskId = taskId,
            version = (d?.version ?: 0) + 1,
            status = status,
            contentSha256 = content,
            keysSha256 = wrappedKeys?.let { TaskActions.keysDigest(it) } ?: "-",
            prevHash = d?.let { TaskActions.hash(it.lastStatement) } ?: TaskActions.GENESIS,
            seq = store.nextSeq(),
            timeMillis = System.currentTimeMillis(),
            target = target,
            depth = depth,
        ).encode()
        val signature = store.signingKey.signWithFingerprint(context, statement, prompt, "Your fingerprint signs this change")
        client.taskAction(token, TaskActionRequest(statement, signature, ciphertext, wrappedKeys))
        store.audit("task_$action", if (target != "-") "$taskId>$target" else taskId, TaskActions.hash(statement))
    }

    fun encryptPayload(taskId: String, key: ByteArray, p: TaskPayload): String =
        Base64.getEncoder().encodeToString(
            TaskCrypto.encrypt(key, json.encodeToString(TaskPayload.serializer(), p).toByteArray(), TaskActions.contentAad(taskId)),
        )

    fun taskKey(d: TaskDto): ByteArray = store.cachedTaskKey(d.id) ?: error("Task key missing on this phone")

    fun name(id: String) = when {
        id == myId -> "you"
        id.startsWith(Groups.TARGET_PREFIX) -> "[" + (groups[id.removePrefix(Groups.TARGET_PREFIX)]?.name ?: "group") + "]"
        else -> people[id]?.email?.substringBefore('@') ?: "?"
    }

    // ---------------------------------------------------------------- new task
    var title by remember { mutableStateOf("") }
    var description by remember { mutableStateOf("") }
    var deadline by remember { mutableStateOf("") }

    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("New task", style = MaterialTheme.typography.titleMedium)
            OutlinedTextField(title, { title = it }, label = { Text("Title") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(description, { description = it }, label = { Text("Description") }, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(
                deadline, { deadline = it }, label = { Text("Deadline (optional, e.g. 2026-12-20)") }, singleLine = true,
                keyboardOptions = KeyboardOptions.Default, modifier = Modifier.fillMaxWidth(),
            )
            Button(
                enabled = !busy && title.isNotBlank() && myId != null,
                onClick = {
                    val p = TaskPayload(title.trim(), description.trim(), deadline.trim().ifBlank { null })
                    reload("Create task") { client ->
                        val id = UUID.randomUUID().toString()
                        val key = TaskCrypto.newTaskKey()
                        val ct = encryptPayload(id, key, p)
                        val wrapped = mapOf(
                            myId!! to Base64.getEncoder().encodeToString(
                                TaskCrypto.wrap(key, store.encryptionKeys().publicBundle, TaskActions.keyAad(id, myId)),
                            ),
                        )
                        send(client, TaskActions.CREATE, null, id, TaskStatus.OPEN, TaskActions.contentDigest(ct), ct, wrapped,
                            prompt = "Create \"${p.title}\"")
                        store.cacheTaskKey(id, key)
                        title = ""; description = ""; deadline = ""
                        "Created \"${p.title}\": encrypted on this phone, signed with your fingerprint."
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Create (fingerprint)") }
        }
    }

    // ---------------------------------------------------------------- list
    var editingId by remember { mutableStateOf<String?>(null) }
    var delegatingId by remember { mutableStateOf<String?>(null) }
    var graphId by remember { mutableStateOf<String?>(null) }
    var editTitle by remember { mutableStateOf("") }
    var editDescription by remember { mutableStateOf("") }
    var editDeadline by remember { mutableStateOf("") }

    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Tasks", style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
                OutlinedButton(enabled = !busy, onClick = { reload() }) { Text("Refresh") }
            }
            if (tasks.isEmpty()) Text("No tasks yet.", style = MaterialTheme.typography.bodySmall)

            tasks.forEach { t ->
                val d = t.dto
                if (d.deleted) {
                    Text("🗑 Deleted task · content and keys destroyed · ${if (t.problem == null) "✓ deletion signed by ${t.signedBy}" else "⚠ ${t.problem}"}",
                        style = MaterialTheme.typography.bodySmall)
                    return@forEach
                }
                HorizontalDivider()

                // Allocation chain above the card: "ceo → ana → you", plus "+N" for other branches.
                val isCreator = d.creatorId == myId
                val myDepth = if (isCreator) 0 else d.edges.firstOrNull { e ->
                    e.toId == myId || (e.toId.startsWith(Groups.TARGET_PREFIX) &&
                        groups[e.toId.removePrefix(Groups.TARGET_PREFIX)]?.members?.any { it.userId == myId } == true)
                }?.depth
                val chain = chainText(d, myId) { name(it) }
                val maxDepth = d.edges.maxOfOrNull { it.depth } ?: 0
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("$chain · ${maxDepth} of ${Policy.MAX_DELEGATION_DEPTH} levels used", color = Muted,
                        style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
                    OutlinedButton(onClick = { graphId = if (graphId == d.id) null else d.id }) {
                        Text(if (graphId == d.id) "Hide graph" else "Graph")
                    }
                }
                if (graphId == d.id) TaskGraph(d, people, groups) { name(it) }

                val p = t.payload
                Text(p?.title ?: "🔒 (can't decrypt)", style = MaterialTheme.typography.titleSmall)
                if (!p?.description.isNullOrBlank()) Text(p!!.description)
                Text(
                    "Status: ${label(d.status)}" + (p?.deadline?.let { " · deadline $it" } ?: "") + " · v${d.version}",
                    style = MaterialTheme.typography.bodySmall,
                )
                if (t.problem == null) {
                    Text("🔒 ✓ end-to-end encrypted · last change signed by ${t.signedBy} · every hand-off signed",
                        color = Ok, style = MaterialTheme.typography.bodySmall)
                } else {
                    Text("⚠ ${t.problem}", color = Warn, style = MaterialTheme.typography.bodySmall)
                }

                val usable = t.problem == null && p != null && myDepth != null
                when {
                    editingId == d.id && p != null -> {
                        OutlinedTextField(editTitle, { editTitle = it }, label = { Text("Title") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                        OutlinedTextField(editDescription, { editDescription = it }, label = { Text("Description") }, modifier = Modifier.fillMaxWidth())
                        OutlinedTextField(editDeadline, { editDeadline = it }, label = { Text("Deadline") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(enabled = !busy && editTitle.isNotBlank(), onClick = {
                                val np = TaskPayload(editTitle.trim(), editDescription.trim(), editDeadline.trim().ifBlank { null })
                                reload("Edit task") { client ->
                                    val ct = encryptPayload(d.id, taskKey(d), np)
                                    send(client, TaskActions.UPDATE, d, d.id, d.status, TaskActions.contentDigest(ct), ciphertext = ct,
                                        prompt = "Save \"${np.title}\"")
                                    editingId = null
                                    "Saved \"${np.title}\" (re-encrypted and signed)."
                                }
                            }) { Text("Save (fingerprint)") }
                            OutlinedButton(onClick = { editingId = null }) { Text("Cancel") }
                        }
                    }

                    delegatingId == d.id && usable -> {
                        // Only valid recipients are offered (the server and the signatures enforce the same rules).
                        val already = holdersOf(d, groups)
                        val candidates = people.values.filter { person ->
                            person.id != myId && person.id !in already &&
                                (person.relation == "you_manage" || person.relation == "equal") &&
                                person.id in verified && EncryptionKeys.isAuthentic(person, serverUrl)
                        }
                        Text("Delegate to (level ${myDepth!! + 1} of ${Policy.MAX_DELEGATION_DEPTH}):", style = MaterialTheme.typography.bodySmall)
                        if (candidates.isEmpty()) {
                            Text(
                                "Nobody can receive it from you: only people who report to you or your equals, who are approved, " +
                                    "have published an encryption key and don't have this task yet.",
                                color = Muted, style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        candidates.forEach { r ->
                            OutlinedButton(enabled = !busy, onClick = {
                                reload("Delegate") { client ->
                                    val wrapped = Base64.getEncoder().encodeToString(
                                        TaskCrypto.wrap(taskKey(d), Base64.getDecoder().decode(r.encryptionKey!!), TaskActions.keyAad(d.id, r.id)),
                                    )
                                    send(client, TaskActions.DELEGATE, d, d.id, d.status, TaskActions.contentDigest(d.ciphertext),
                                        wrappedKeys = mapOf(r.id to wrapped), target = r.id, depth = myDepth!! + 1,
                                        prompt = "Give \"${p!!.title}\" to ${r.email}")
                                    delegatingId = null
                                    "Delegated \"${p!!.title}\" to ${r.email} (level ${myDepth!! + 1}): key wrapped for them only, signed by you."
                                }
                            }, modifier = Modifier.fillMaxWidth()) {
                                Text("${r.email} · ${if (r.relation == "equal") "your equal" else "reports to you"}")
                            }
                        }
                        // Groups: my own groups, or groups led by someone I may delegate to.
                        val holders = holdersOf(d, groups)
                        val groupCandidates = groups.values.filter { g ->
                            val members = g.members.map { it.userId }
                            "${Groups.TARGET_PREFIX}${g.id}" !in d.edges.map { it.toId } &&
                                (myId in members || g.leaderId == myId ||
                                    people[g.leaderId]?.relation.let { it == "you_manage" || it == "equal" })
                        }
                        groupCandidates.forEach { g ->
                            val newOnes = g.members.map { it.userId }.filter { it !in holders }
                            val recipients = newOnes.mapNotNull { people[it] }
                            val ready = newOnes.isNotEmpty() && recipients.size == newOnes.size &&
                                recipients.all { it.id in verified && EncryptionKeys.isAuthentic(it, serverUrl) } &&
                                g.members.all { Groups.checkMember(g, it, people, serverUrl) == null }
                            OutlinedButton(enabled = !busy && ready, onClick = {
                                reload("Delegate to group") { client ->
                                    val key = taskKey(d)
                                    val wrapped = recipients.associate { r ->
                                        r.id to Base64.getEncoder().encodeToString(
                                            TaskCrypto.wrap(key, Base64.getDecoder().decode(r.encryptionKey!!), TaskActions.keyAad(d.id, r.id)),
                                        )
                                    }
                                    send(client, TaskActions.DELEGATE, d, d.id, d.status, TaskActions.contentDigest(d.ciphertext),
                                        wrappedKeys = wrapped, target = Groups.TARGET_PREFIX + g.id, depth = myDepth!! + 1,
                                        prompt = "Give \"${p!!.title}\" to group ${g.name}")
                                    delegatingId = null
                                    "Gave \"${p!!.title}\" to ${g.name}: key wrapped for each of its ${wrapped.size} new member(s)."
                                }
                            }, modifier = Modifier.fillMaxWidth()) {
                                Text("Group ${g.name} · " + if (ready) "${newOnes.size} new member(s)" else "not possible (nobody new, or a member isn't ready)")
                            }
                        }
                        OutlinedButton(onClick = { delegatingId = null }) { Text("Cancel") }
                    }

                    usable -> Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        val next = when (d.status) {
                            TaskStatus.OPEN -> TaskStatus.IN_PROGRESS
                            TaskStatus.IN_PROGRESS -> TaskStatus.DONE
                            else -> TaskStatus.OPEN
                        }
                        Button(enabled = !busy, onClick = {
                            reload("Status") { client ->
                                send(client, TaskActions.STATUS, d, d.id, next, TaskActions.contentDigest(d.ciphertext),
                                    prompt = "Mark \"${p!!.title}\" ${label(next)}")
                                "\"${p!!.title}\" is now ${label(next)}."
                            }
                        }) { Text(if (next == TaskStatus.OPEN) "Reopen" else label(next)) }
                        if (myDepth!! < Policy.MAX_DELEGATION_DEPTH) {
                            OutlinedButton(enabled = !busy, onClick = { delegatingId = d.id; editingId = null }) { Text("Delegate") }
                        }
                        if (isCreator) {
                            OutlinedButton(enabled = !busy, onClick = {
                                editTitle = p!!.title; editDescription = p.description; editDeadline = p.deadline.orEmpty()
                                editingId = d.id; delegatingId = null
                            }) { Text("Edit") }
                            OutlinedButton(enabled = !busy, onClick = {
                                reload("Delete") { client ->
                                    send(client, TaskActions.DELETE, d, d.id, d.status, "-", prompt = "Delete \"${p!!.title}\"")
                                    store.forgetTaskKey(d.id)
                                    "Deleted \"${p!!.title}\": its keys are destroyed on the server and here."
                                }
                            }) { Text("Delete") }
                        }
                    }
                }
                if (usable && myDepth == Policy.MAX_DELEGATION_DEPTH) {
                    Text("You're at level ${Policy.MAX_DELEGATION_DEPTH} of ${Policy.MAX_DELEGATION_DEPTH}: this task can't be delegated further.",
                        color = Muted, style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

/** Everyone who has the task: creator, direct recipients, and members of groups it was given to. */
private fun holdersOf(d: TaskDto, groups: Map<String, GroupDto>): Set<String> {
    val out = mutableSetOf(d.creatorId)
    d.edges.forEach { e ->
        if (e.toId.startsWith(Groups.TARGET_PREFIX)) {
            groups[e.toId.removePrefix(Groups.TARGET_PREFIX)]?.members?.forEach { out += it.userId }
        } else out += e.toId
    }
    return out
}

private fun label(status: String) = when (status) {
    TaskStatus.OPEN -> "open"
    TaskStatus.IN_PROGRESS -> "in progress"
    TaskStatus.DONE -> "done"
    else -> status
}

/**
 * "creator → … → you" if the task reached me through delegation; "you → ana, bob" if I created it.
 * "+N" counts hand-offs not shown in that line (other branches).
 */
private fun chainText(d: TaskDto, myId: String?, name: (String) -> String): String {
    val byRecipient = d.edges.associateBy { it.toId }
    val line = if (d.creatorId == myId || myId !in byRecipient) {
        val first = d.edges.filter { it.fromId == d.creatorId }.map { name(it.toId) }
        listOf(name(d.creatorId)) + (if (first.isEmpty()) emptyList() else listOf(first.joinToString(", ")))
    } else {
        val path = ArrayList<String>()
        var cur: String? = myId
        var guard = 0
        while (cur != null && guard++ < 10) {
            path += cur
            cur = byRecipient[cur]?.fromId
        }
        path.reversed().map(name)
    }
    val shown = if (d.creatorId == myId || myId !in byRecipient) d.edges.count { it.fromId == d.creatorId } else line.size - 1
    val extra = d.edges.size - shown
    return line.joinToString(" → ") + if (extra > 0) "  +$extra" else ""
}

/** Checks the latest signed change and every delegation record, then decrypts. Never throws. */
private fun verifyAndDecrypt(
    d: TaskDto,
    people: Map<String, PersonDto>,
    groups: Map<String, GroupDto>,
    verified: Set<String>,
    serverUrl: String,
    store: AccountStore,
    mine: TaskCrypto.KeyPair,
    myId: String?,
    json: Json,
): ShownTask {
    val actor = people[d.lastActorId]
    val signedBy = actor?.email ?: "unknown"

    val problem: String? = run {
        // 1. The latest change: really signed by an approved person, and describing THIS row?
        val st = runCatching { TaskActions.parse(d.lastStatement) }.getOrNull() ?: return@run "malformed signed statement"
        if (st.server != serverUrl || st.taskId != d.id || st.actorId != d.lastActorId) return@run "statement is for something else"
        if (st.version != d.version || st.status != d.status) return@run "server shows a different version/status than was signed"
        if (!d.deleted && st.contentSha256 != "-" && st.contentSha256 != TaskActions.contentDigest(d.ciphertext)) {
            return@run "content was changed after it was signed (tampered)"
        }
        if (actor == null) return@run "signer unknown"
        val key = actor.identityKey ?: return@run "signer has no signing key"
        if (!Membership.verify(key, d.lastStatement, d.lastSignature)) return@run "signature INVALID"
        if (actor.id !in verified) return@run "signer's membership isn't proven"

        // 2. Every hand-off: signed by the giver, within the level limit, nobody twice, linked from a holder.
        val seen = mutableSetOf(d.creatorId)
        for (e in d.edges.sortedBy { it.depth }) {
            val es = runCatching { TaskActions.parse(e.statement) }.getOrNull() ?: return@run "malformed delegation record"
            val giver = people[e.fromId]?.identityKey ?: return@run "delegation by an unknown person"
            if (es.action != TaskActions.DELEGATE || es.taskId != d.id || es.actorId != e.fromId || es.target != e.toId || es.depth != e.depth) {
                return@run "a delegation record doesn't match what was signed"
            }
            if (!Membership.verify(giver, e.statement, e.signature)) return@run "a delegation signature is INVALID"
            if (e.depth > Policy.MAX_DELEGATION_DEPTH) return@run "delegated deeper than ${Policy.MAX_DELEGATION_DEPTH} levels"
            if (e.fromId !in seen) return@run "delegated by someone who never had the task"
            if (e.toId.startsWith(Groups.TARGET_PREFIX)) {
                val g = groups[e.toId.removePrefix(Groups.TARGET_PREFIX)] ?: return@run "given to an unknown group"
                if (g.members.any { Groups.checkMember(g, it, people, serverUrl) != null }) return@run "group ${g.name} has an unproven member record"
                seen += g.members.map { it.userId }
            } else if (!seen.add(e.toId)) {
                return@run "someone received the task twice"
            }
        }
        null
    }
    if (d.deleted) return ShownTask(d, null, problem, signedBy)

    // 3. Decrypt with the task key (cached, or unwrapped with my hybrid key the first time).
    val payload = runCatching {
        val taskKey = store.cachedTaskKey(d.id) ?: run {
            val wrapped = d.wrappedKey ?: error("no key for me")
            TaskCrypto.unwrap(Base64.getDecoder().decode(wrapped), mine, TaskActions.keyAad(d.id, myId ?: error("not signed in")))
                .also { store.cacheTaskKey(d.id, it) }
        }
        val plain = TaskCrypto.decrypt(taskKey, Base64.getDecoder().decode(d.ciphertext), TaskActions.contentAad(d.id))
        json.decodeFromString(TaskPayload.serializer(), String(plain))
    }.getOrNull()

    return ShownTask(d, payload, problem ?: if (payload == null) "can't decrypt: content or key was tampered with" else null, signedBy)
}
