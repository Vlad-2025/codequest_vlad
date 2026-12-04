package dev.securetasks.app.ui

import android.content.Context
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
import dev.securetasks.shared.Membership
import dev.securetasks.shared.PersonDto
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

/** A task as shown on screen: decrypted here, with the result of checking its signature. */
private class ShownTask(
    val dto: TaskDto,
    val payload: TaskPayload?,
    /** null = everything checks out; otherwise what's wrong. */
    val problem: String?,
    val signedBy: String?,
)

/**
 * Your tasks, end-to-end encrypted.
 *
 * On this phone: content is encrypted with a per-task key, which is wrapped with your hybrid
 * (X25519 + ML-KEM-768) key; every change is a statement you sign with your fingerprint.
 * When showing tasks, the phone checks the latest signed statement against the ciphertext
 * and decrypts; anything that doesn't add up is shown as ⚠ instead of being trusted.
 */
@Composable
fun TasksSection(
    store: AccountStore,
    serverUrl: String,
    api: () -> ApiClient,
    token: String,
    busy: Boolean,
    run: (label: String, block: suspend () -> String) -> Unit,
) {
    val context = LocalContext.current
    val json = remember { Json { ignoreUnknownKeys = true } }
    var tasks by remember { mutableStateOf<List<ShownTask>>(emptyList()) }
    val myId = Session.user?.id

    fun reload(label: String = "Refresh tasks", action: suspend (ApiClient) -> String? = { null }) = run(label) {
        val client = api()
        val message = action(client)
        val people = client.org(token).people.associateBy { it.id }
        val trusted = store.trustedAdminKey()
        val mine = store.encryptionKeys()
        tasks = client.tasks(token).tasks.map { verifyAndDecrypt(it, people, trusted, serverUrl, store, mine, myId, json) }
        message ?: "Tasks up to date: ${tasks.count { !it.dto.deleted }}."
    }

    LaunchedEffect(token) { reload() }

    /** Signs one change with the fingerprint and sends it. */
    suspend fun send(
        client: ApiClient,
        action: String,
        taskId: String,
        version: Int,
        status: String,
        content: String,
        prevHash: String,
        ciphertext: String? = null,
        wrappedKeys: Map<String, String>? = null,
        prompt: String,
    ) {
        val statement = TaskActions.Statement(
            server = serverUrl,
            actorId = myId ?: error("Not signed in"),
            action = action,
            taskId = taskId,
            version = version,
            status = status,
            contentSha256 = content,
            keysSha256 = wrappedKeys?.let { TaskActions.keysDigest(it) } ?: "-",
            prevHash = prevHash,
            seq = store.nextSeq(),
            timeMillis = System.currentTimeMillis(),
        ).encode()
        val signature = store.signingKey.signWithFingerprint(context, statement, prompt, "Your fingerprint signs this change")
        client.taskAction(token, TaskActionRequest(statement, signature, ciphertext, wrappedKeys))
        store.audit("task_$action", taskId, TaskActions.hash(statement))
    }

    fun encryptPayload(taskId: String, key: ByteArray, p: TaskPayload): String =
        Base64.getEncoder().encodeToString(
            TaskCrypto.encrypt(key, json.encodeToString(TaskPayload.serializer(), p).toByteArray(), TaskActions.contentAad(taskId)),
        )

    // ---------------------------------------------------------------- new task
    var title by remember { mutableStateOf("") }
    var description by remember { mutableStateOf("") }
    var deadline by remember { mutableStateOf("") }

    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("New task", style = MaterialTheme.typography.titleMedium)
            OutlinedTextField(title, { title = it }, label = { Text("Title") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(description, { description = it }, label = { Text("Description") }, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(deadline, { deadline = it }, label = { Text("Deadline (optional, e.g. 2026-12-20)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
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
                        send(client, TaskActions.CREATE, id, 1, TaskStatus.OPEN, TaskActions.contentDigest(ct), TaskActions.GENESIS,
                            ct, wrapped, prompt = "Create \"${p.title}\"")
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
    var editTitle by remember { mutableStateOf("") }
    var editDescription by remember { mutableStateOf("") }
    var editDeadline by remember { mutableStateOf("") }

    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Your tasks", style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f))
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
                val p = t.payload
                Text(p?.title ?: "🔒 (can't decrypt)", style = MaterialTheme.typography.titleSmall)
                if (!p?.description.isNullOrBlank()) Text(p!!.description)
                Text(
                    "Status: ${label(d.status)}" + (p?.deadline?.let { " · deadline $it" } ?: "") + " · v${d.version}",
                    style = MaterialTheme.typography.bodySmall,
                )
                if (t.problem == null) {
                    Text("🔒 ✓ end-to-end encrypted · last change signed by ${t.signedBy}", color = Ok, style = MaterialTheme.typography.bodySmall)
                } else {
                    Text("⚠ ${t.problem}", color = Warn, style = MaterialTheme.typography.bodySmall)
                }

                val canAct = t.problem == null && p != null && d.creatorId == myId
                if (editingId == d.id && p != null) {
                    OutlinedTextField(editTitle, { editTitle = it }, label = { Text("Title") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(editDescription, { editDescription = it }, label = { Text("Description") }, modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(editDeadline, { editDeadline = it }, label = { Text("Deadline") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(enabled = !busy && editTitle.isNotBlank(), onClick = {
                            val np = TaskPayload(editTitle.trim(), editDescription.trim(), editDeadline.trim().ifBlank { null })
                            reload("Edit task") { client ->
                                val key = store.cachedTaskKey(d.id) ?: error("Task key missing on this phone")
                                val ct = encryptPayload(d.id, key, np)
                                send(client, TaskActions.UPDATE, d.id, d.version + 1, d.status, TaskActions.contentDigest(ct),
                                    TaskActions.hash(d.lastStatement), ciphertext = ct, prompt = "Save \"${np.title}\"")
                                editingId = null
                                "Saved \"${np.title}\" (re-encrypted and signed)."
                            }
                        }) { Text("Save (fingerprint)") }
                        OutlinedButton(onClick = { editingId = null }) { Text("Cancel") }
                    }
                } else if (canAct) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        val next = when (d.status) {
                            TaskStatus.OPEN -> TaskStatus.IN_PROGRESS
                            TaskStatus.IN_PROGRESS -> TaskStatus.DONE
                            else -> TaskStatus.OPEN
                        }
                        Button(enabled = !busy, onClick = {
                            reload("Status") { client ->
                                send(client, TaskActions.STATUS, d.id, d.version + 1, next, TaskActions.contentDigest(d.ciphertext),
                                    TaskActions.hash(d.lastStatement), prompt = "Mark \"${p!!.title}\" ${label(next)}")
                                "\"${p!!.title}\" is now ${label(next)}."
                            }
                        }) { Text(if (next == TaskStatus.OPEN) "Reopen" else label(next)) }
                        OutlinedButton(enabled = !busy, onClick = {
                            editTitle = p!!.title; editDescription = p.description; editDeadline = p.deadline.orEmpty()
                            editingId = d.id
                        }) { Text("Edit") }
                        OutlinedButton(enabled = !busy, onClick = {
                            reload("Delete") { client ->
                                send(client, TaskActions.DELETE, d.id, d.version + 1, d.status, "-",
                                    TaskActions.hash(d.lastStatement), prompt = "Delete \"${p!!.title}\"")
                                store.forgetTaskKey(d.id)
                                "Deleted \"${p!!.title}\": its key is destroyed on this phone and on the server."
                            }
                        }) { Text("Delete") }
                    }
                }
            }
        }
    }
}

private fun label(status: String) = when (status) {
    TaskStatus.OPEN -> "open"
    TaskStatus.IN_PROGRESS -> "in progress"
    TaskStatus.DONE -> "done"
    else -> status
}

/** Checks a task's latest signed statement and decrypts its content. Never throws. */
private fun verifyAndDecrypt(
    d: TaskDto,
    people: Map<String, PersonDto>,
    trustedAdminKey: String?,
    serverUrl: String,
    store: AccountStore,
    mine: TaskCrypto.KeyPair,
    myId: String?,
    json: Json,
): ShownTask {
    val actor = people[d.lastActorId]
    val signedBy = actor?.email ?: "unknown"

    // 1. Is the latest change really signed by an approved person, and does it describe THIS row?
    val problem: String? = run {
        val st = runCatching { TaskActions.parse(d.lastStatement) }.getOrNull() ?: return@run "malformed signed statement"
        if (st.server != serverUrl || st.taskId != d.id || st.actorId != d.lastActorId) return@run "statement is for something else"
        if (st.version != d.version || st.status != d.status) return@run "server shows a different version/status than was signed"
        if (!d.deleted && st.contentSha256 != TaskActions.contentDigest(d.ciphertext)) return@run "content was changed after it was signed (tampered)"
        if (actor == null) return@run "signer unknown"
        val key = actor.identityKey ?: return@run "signer has no signing key"
        if (!Membership.verify(key, d.lastStatement, d.lastSignature)) return@run "signature INVALID"
        if (Membership.check(actor.id, people, serverUrl, trustedAdminKey) !is Membership.Verdict.Verified) return@run "signer's membership isn't proven"
        null
    }
    if (d.deleted) return ShownTask(d, null, problem, signedBy)

    // 2. Decrypt with the task key (cached, or unwrapped with my hybrid key the first time).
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
