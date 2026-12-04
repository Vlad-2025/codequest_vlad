package dev.securetasks.server

import dev.securetasks.shared.Membership
import dev.securetasks.shared.OkResponse
import dev.securetasks.shared.TaskActionRequest
import dev.securetasks.shared.TaskActions
import dev.securetasks.shared.TaskDto
import dev.securetasks.shared.TaskStatus
import dev.securetasks.shared.TasksResponse
import dev.securetasks.shared.UserDto
import io.ktor.http.HttpStatusCode
import org.slf4j.LoggerFactory
import java.sql.Connection
import java.util.Base64
import java.util.UUID
import javax.sql.DataSource
import kotlin.math.abs

/**
 * Tasks. The server never sees task content: it stores ciphertext and wrapped keys, and it
 * checks every signed change before accepting it:
 *  - signed by the actor's registered signing key, actor approved (certified),
 *  - names this server, the right task, the next version and the latest previous statement,
 *  - matches the ciphertext / keys actually sent, and its counter is higher than any before.
 * Milestone 4a: only the creator can change a task (assignment comes next).
 */
class Tasks(private val ds: DataSource, private val serverUrl: String) {

    private val log = LoggerFactory.getLogger(Tasks::class.java)
    private val b64 = Base64.getEncoder()
    private val b64d = Base64.getDecoder()

    fun list(me: UserDto): TasksResponse = ds.connection.use { c ->
        c.prepareStatement(
            """
            SELECT t.id, t.creator_id, t.status, t.version, t.deleted, t.ciphertext, k.wrapped,
                   a.statement, a.signature, a.actor_id, t.updated_at
            FROM tasks t
            LEFT JOIN task_keys k ON k.task_id = t.id AND k.user_id = ?
            JOIN task_actions a ON a.hash = t.last_action_hash
            WHERE k.user_id IS NOT NULL OR t.creator_id = ?
            ORDER BY t.deleted, t.updated_at DESC
            """.trimIndent(),
        ).use { ps ->
            val myId = UUID.fromString(me.id)
            ps.setObject(1, myId); ps.setObject(2, myId)
            ps.executeQuery().use { rs ->
                val out = ArrayList<TaskDto>()
                while (rs.next()) {
                    out += TaskDto(
                        id = rs.getObject(1, UUID::class.java).toString(),
                        creatorId = rs.getObject(2, UUID::class.java).toString(),
                        status = rs.getString(3),
                        version = rs.getInt(4),
                        deleted = rs.getBoolean(5),
                        ciphertext = b64.encodeToString(rs.getBytes(6)),
                        wrappedKey = rs.getBytes(7)?.let { b64.encodeToString(it) },
                        lastStatement = rs.getString(8),
                        lastSignature = b64.encodeToString(rs.getBytes(9)),
                        lastActorId = rs.getObject(10, UUID::class.java).toString(),
                        updatedAtMillis = rs.getTimestamp(11).time,
                    )
                }
                TasksResponse(out)
            }
        }
    }

    fun apply(me: UserDto, req: TaskActionRequest): OkResponse {
        if (me.membership != Membership.CERTIFIED) throw ApiException.forbidden("not_approved", "Tasks unlock once your membership is approved.")
        val myKey = me.identityKey ?: throw ApiException.forbidden("no_key", "Your signing key isn't set up yet.")

        val st = runCatching { TaskActions.parse(req.statement) }.getOrNull()
            ?: throw ApiException.badRequest("bad_statement", "Malformed task statement.")
        fun reject(why: String): Nothing = throw ApiException.badRequest("rejected", "Change refused: $why.")

        if (st.server != serverUrl) reject("it's for another server")
        if (st.actorId != me.id) reject("it's signed for someone else")
        if (st.action !in TaskActions.all) reject("unknown action")
        if (st.status !in TaskStatus.all) reject("unknown status")
        if (abs(System.currentTimeMillis() - st.timeMillis) > 10 * 60_000L) reject("the phone's clock is off by more than 10 minutes")
        if (!Membership.verify(myKey, req.statement, req.signature)) reject("the signature is invalid")
        val taskId = runCatching { UUID.fromString(st.taskId) }.getOrNull() ?: reject("bad task id")
        val myId = UUID.fromString(me.id)
        val hash = TaskActions.hash(req.statement)

        ds.tx { c ->
            checkAndBumpSeq(c, myId, st.seq)

            data class Current(val creator: UUID, val version: Int, val deleted: Boolean, val ciphertext: ByteArray, val lastHash: String)
            val cur = c.prepareStatement("SELECT creator_id, version, deleted, ciphertext, last_action_hash FROM tasks WHERE id = ? FOR UPDATE").use { ps ->
                ps.setObject(1, taskId)
                ps.executeQuery().use { rs ->
                    if (rs.next()) Current(rs.getObject(1, UUID::class.java), rs.getInt(2), rs.getBoolean(3), rs.getBytes(4), rs.getString(5)) else null
                }
            }

            if (st.action == TaskActions.CREATE) {
                if (cur != null) reject("this task already exists")
                if (st.version != 1 || st.prevHash != TaskActions.GENESIS || st.status != TaskStatus.OPEN) reject("a new task starts at version 1, open")
                val ct = req.ciphertext ?: reject("no content")
                val keys = req.wrappedKeys ?: reject("no keys")
                if (TaskActions.contentDigest(ct) != st.contentSha256) reject("the content doesn't match the signature")
                if (TaskActions.keysDigest(keys) != st.keysSha256) reject("the keys don't match the signature")
                if (me.id !in keys) reject("the creator must be able to read their own task")
                if (keys.size != 1) reject("sharing with others comes with assignment (next milestone)")

                c.prepareStatement("INSERT INTO tasks (id, creator_id, status, version, ciphertext, last_action_hash) VALUES (?, ?, 'open', 1, ?, ?)").use { ps ->
                    ps.setObject(1, taskId); ps.setObject(2, myId); ps.setBytes(3, b64d.decode(ct)); ps.setString(4, hash); ps.executeUpdate()
                }
                keys.forEach { (uid, w) ->
                    c.prepareStatement("INSERT INTO task_keys (task_id, user_id, wrapped) VALUES (?, ?, ?)").use { ps ->
                        ps.setObject(1, taskId); ps.setObject(2, UUID.fromString(uid)); ps.setBytes(3, b64d.decode(w)); ps.executeUpdate()
                    }
                }
            } else {
                if (cur == null) reject("unknown task")
                if (cur.deleted) reject("the task was deleted")
                if (cur.creator != myId) throw ApiException.forbidden("not_allowed", "Only the task's creator can change it (for now).")
                if (st.version != cur.version + 1) reject("version must be ${cur.version + 1}")
                if (st.prevHash != cur.lastHash) reject("it doesn't follow the latest change (someone changed the task meanwhile)")
                if (st.keysSha256 != "-" || req.wrappedKeys != null) reject("keys only travel with a new task")

                when (st.action) {
                    TaskActions.UPDATE -> {
                        val ct = req.ciphertext ?: reject("no content")
                        if (TaskActions.contentDigest(ct) != st.contentSha256) reject("the content doesn't match the signature")
                        c.prepareStatement("UPDATE tasks SET ciphertext = ?, status = ?, version = ?, last_action_hash = ?, updated_at = now() WHERE id = ?").use { ps ->
                            ps.setBytes(1, b64d.decode(ct)); ps.setString(2, st.status); ps.setInt(3, st.version); ps.setString(4, hash); ps.setObject(5, taskId)
                            ps.executeUpdate()
                        }
                    }
                    TaskActions.STATUS -> {
                        if (req.ciphertext != null) reject("a status change doesn't carry content")
                        if (TaskActions.sha256Hex(cur.ciphertext) != st.contentSha256) reject("it refers to different content")
                        c.prepareStatement("UPDATE tasks SET status = ?, version = ?, last_action_hash = ?, updated_at = now() WHERE id = ?").use { ps ->
                            ps.setString(1, st.status); ps.setInt(2, st.version); ps.setString(3, hash); ps.setObject(4, taskId); ps.executeUpdate()
                        }
                    }
                    TaskActions.DELETE -> {
                        if (st.contentSha256 != "-") reject("a deletion carries no content")
                        // Crypto-shredding on the server too: ciphertext and every wrapped key are destroyed.
                        c.prepareStatement("DELETE FROM task_keys WHERE task_id = ?").use { it.setObject(1, taskId); it.executeUpdate() }
                        c.prepareStatement("UPDATE tasks SET deleted = true, ciphertext = ''::bytea, version = ?, last_action_hash = ?, updated_at = now() WHERE id = ?").use { ps ->
                            ps.setInt(1, st.version); ps.setString(2, hash); ps.setObject(3, taskId); ps.executeUpdate()
                        }
                    }
                }
            }

            c.prepareStatement("INSERT INTO task_actions (task_id, actor_id, action, statement, signature, hash) VALUES (?, ?, ?, ?, ?, ?)").use { ps ->
                ps.setObject(1, taskId); ps.setObject(2, myId); ps.setString(3, st.action); ps.setString(4, req.statement)
                ps.setBytes(5, b64d.decode(req.signature)); ps.setString(6, hash)
                ps.executeUpdate()
            }
            AuditLog.append(c, myId, "task_${st.action}", st.taskId, hash)
            log.info("Task {} {} v{} by {}", st.taskId.take(8), st.action, st.version, me.email)
        }
        return OkResponse()
    }

    private fun checkAndBumpSeq(c: Connection, userId: UUID, seq: Long) {
        val last = c.prepareStatement("SELECT last_seq FROM action_seq WHERE user_id = ? FOR UPDATE").use { ps ->
            ps.setObject(1, userId); ps.executeQuery().use { rs -> if (rs.next()) rs.getLong(1) else null }
        }
        if (last != null && seq <= last) {
            throw ApiException(HttpStatusCode.Conflict, "replay", "Change refused: this signed statement is old (possible replay).")
        }
        c.prepareStatement(
            "INSERT INTO action_seq (user_id, last_seq) VALUES (?, ?) ON CONFLICT (user_id) DO UPDATE SET last_seq = EXCLUDED.last_seq",
        ).use { ps -> ps.setObject(1, userId); ps.setLong(2, seq); ps.executeUpdate() }
    }
}
