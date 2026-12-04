package dev.securetasks.shared

import kotlinx.serialization.Serializable
import java.security.MessageDigest
import java.util.Base64

/** What's inside a task's ciphertext. Only phones ever see this. */
@Serializable
data class TaskPayload(val title: String, val description: String = "", val deadline: String? = null)

object TaskStatus {
    const val OPEN = "open"
    const val IN_PROGRESS = "in_progress"
    const val DONE = "done"
    val all = setOf(OPEN, IN_PROGRESS, DONE)
}

/**
 * Every change to a task is a statement signed on the phone with the person's signing key
 * (fingerprint each time). Each statement names the previous one by hash, so a task's history is
 * a chain: the server can't drop, reorder or alter a step without breaking it.
 */
object TaskActions {
    const val CREATE = "create"
    const val UPDATE = "update"
    const val STATUS = "status"
    const val DELETE = "delete"
    const val DELEGATE = "delegate"
    /** Group leader creates a subtask of a group task, for one member (signed split record). */
    const val SUBTASK = "subtask"
    val all = setOf(CREATE, UPDATE, STATUS, DELETE, DELEGATE, SUBTASK)

    /** "No previous action" (first statement of a task). */
    const val GENESIS = "0"
    private const val HEADER_V1 = "securetasks-action-v1"
    private const val HEADER_V2 = "securetasks-action-v2"
    private const val HEADER = "securetasks-action-v3"

    data class Statement(
        val server: String,
        val actorId: String,
        val action: String,
        val taskId: String,
        val version: Int,
        val status: String,
        /** SHA-256 hex of the task's ciphertext after this action ("-" once deleted). */
        val contentSha256: String,
        /** SHA-256 hex of the wrapped keys given with a create ("-" otherwise). */
        val keysSha256: String,
        /** Hash of the previous statement of this task, or GENESIS. */
        val prevHash: String,
        /** Per-person counter that only goes up: an old statement can't be replayed. */
        val seq: Long,
        val timeMillis: Long,
        /** delegate: who receives the task (user id); otherwise "-". */
        val target: String = "-",
        /** delegate: the recipient's level (1..MAX_DELEGATION_DEPTH); otherwise 0. */
        val depth: Int = 0,
        /** subtask: the main task it was split from; otherwise "-". */
        val parent: String = "-",
    ) {
        fun encode(): String = listOf(
            HEADER,
            "server=$server",
            "actor=$actorId",
            "action=$action",
            "task=$taskId",
            "version=$version",
            "status=$status",
            "content=$contentSha256",
            "keys=$keysSha256",
            "prev=$prevHash",
            "seq=$seq",
            "time=$timeMillis",
            "target=$target",
            "depth=$depth",
            "parent=$parent",
        ).joinToString("\n")

        /** Older formats, still readable for tasks created before delegation (v1) or splitting (v2). */
        fun encodeV1(): String = encode().split("\n").take(12).joinToString("\n").replaceFirst(HEADER, HEADER_V1)
        fun encodeV2(): String = encode().split("\n").take(14).joinToString("\n").replaceFirst(HEADER, HEADER_V2)
    }

    fun parse(text: String): Statement {
        val lines = text.split("\n")
        val v1 = lines.size == 12 && lines[0] == HEADER_V1
        val v2 = lines.size == 14 && lines[0] == HEADER_V2
        require(v1 || v2 || (lines.size == 15 && lines[0] == HEADER)) { "Not a task action statement" }
        fun f(i: Int, name: String): String {
            require(lines[i].startsWith("$name=")) { "Field $name missing" }
            return lines[i].removePrefix("$name=")
        }
        val s = Statement(
            server = f(1, "server"), actorId = f(2, "actor"), action = f(3, "action"), taskId = f(4, "task"),
            version = f(5, "version").toInt(), status = f(6, "status"), contentSha256 = f(7, "content"),
            keysSha256 = f(8, "keys"), prevHash = f(9, "prev"), seq = f(10, "seq").toLong(), timeMillis = f(11, "time").toLong(),
            target = if (v1) "-" else f(12, "target"),
            depth = if (v1) 0 else f(13, "depth").toInt(),
            parent = if (v1 || v2) "-" else f(14, "parent"),
        )
        val canonical = when { v1 -> s.encodeV1(); v2 -> s.encodeV2(); else -> s.encode() }
        require(canonical == text) { "Statement is not in canonical form" }
        return s
    }

    fun hash(statementText: String): String = sha256Hex(statementText.toByteArray(Charsets.UTF_8))

    fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    /** Digest of a set of wrapped keys (userId -> base64), independent of map order. */
    fun keysDigest(wrappedKeys: Map<String, String>): String =
        sha256Hex(wrappedKeys.toSortedMap().entries.joinToString("\n") { "${it.key}=${it.value}" }.toByteArray(Charsets.UTF_8))

    fun contentDigest(ciphertextBase64: String): String = sha256Hex(Base64.getDecoder().decode(ciphertextBase64))

    /** Associated data that binds content to its task, and a wrapped key to its task and reader. */
    fun contentAad(taskId: String) = "task:$taskId".toByteArray(Charsets.UTF_8)
    fun keyAad(taskId: String, userId: String) = "task:$taskId:reader:$userId".toByteArray(Charsets.UTF_8)
}

// ---------------------------------------------------------------- wire

@Serializable
data class TaskActionRequest(
    val statement: String,
    val signature: String,
    /** New ciphertext (base64) for create / update. */
    val ciphertext: String? = null,
    /** userId -> wrapped task key (base64), for create. */
    val wrappedKeys: Map<String, String>? = null,
)

@Serializable
data class TaskDto(
    val id: String,
    val creatorId: String,
    val status: String,
    val version: Int,
    val deleted: Boolean,
    /** base64, empty once deleted */
    val ciphertext: String,
    /** My wrapped copy of the task key (base64), if I'm allowed to read it. */
    val wrappedKey: String? = null,
    val lastStatement: String,
    val lastSignature: String,
    val lastActorId: String,
    val updatedAtMillis: Long,
    /** Every delegation of this task: who passed it to whom, at which level, signed by the giver. */
    val edges: List<EdgeDto> = emptyList(),
    /** Set for a subtask: the main task it was split from, and the group it stays inside. */
    val parentId: String? = null,
    val splitGroupId: String? = null,
    /** For a main task: how many subtasks exist / are done (server-visible metadata). */
    val subtasksTotal: Int = 0,
    val subtasksDone: Int = 0,
    /** Server's automatic mark: every subtask is done. The leader confirms with a signed status. */
    val autoDone: Boolean = false,
)

@Serializable
data class EdgeDto(val fromId: String, val toId: String, val depth: Int, val statement: String, val signature: String)

@Serializable
data class TasksResponse(val tasks: List<TaskDto>)
