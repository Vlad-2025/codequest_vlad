package dev.securetasks.server

import dev.securetasks.shared.EdgeDto
import dev.securetasks.shared.EventDto
import dev.securetasks.shared.Groups
import dev.securetasks.shared.Membership
import dev.securetasks.shared.OkResponse
import dev.securetasks.shared.Policy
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
 * Tasks. The server never sees task content: it stores ciphertext and wrapped keys, and checks
 * every signed change before accepting it:
 *  - signed by the actor's registered signing key, actor approved (certified),
 *  - names this server, the right task, the next version and the latest previous statement,
 *  - matches the ciphertext / keys actually sent, and its counter is higher than any before.
 *
 * Who may do what:
 *  - creator: edit content, delete, change status, delegate
 *  - recipients (anyone the task was delegated to): change status, delegate further
 * Delegation rules (also checked by the app and provable from the signatures):
 *  - at most Policy.MAX_DELEGATION_DEPTH levels (creator's first hand-off is level 1),
 *  - nobody receives the same task twice, and the creator counts as having received it,
 *  - only downward (someone you manage, at any distance) or sideways (your equal), never upward.
 */
class Tasks(private val ds: DataSource, private val serverUrl: String) {

    private val log = LoggerFactory.getLogger(Tasks::class.java)
    private val b64 = Base64.getEncoder()
    private val b64d = Base64.getDecoder()

    fun list(me: UserDto): TasksResponse = ds.connection.use { c ->
        val myId = UUID.fromString(me.id)
        val tasks = c.prepareStatement(
            """
            SELECT t.id, t.creator_id, t.status, t.version, t.deleted, t.ciphertext, k.wrapped,
                   a.statement, a.signature, a.actor_id, t.updated_at,
                   t.parent_id, t.split_group, t.auto_done,
                   (SELECT count(*) FROM tasks s WHERE s.parent_id = t.id AND NOT s.deleted),
                   (SELECT count(*) FROM tasks s WHERE s.parent_id = t.id AND NOT s.deleted AND s.status = 'done')
            FROM tasks t
            LEFT JOIN task_keys k ON k.task_id = t.id AND k.user_id = ?
            JOIN task_actions a ON a.hash = t.last_action_hash
            WHERE k.user_id IS NOT NULL OR t.creator_id = ?
               OR EXISTS (SELECT 1 FROM task_edges e WHERE e.task_id = t.id AND e.to_user = ?)
            ORDER BY t.deleted, t.updated_at DESC
            """.trimIndent(),
        ).use { ps ->
            ps.setObject(1, myId); ps.setObject(2, myId); ps.setObject(3, myId)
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
                        parentId = rs.getObject(12, UUID::class.java)?.toString(),
                        splitGroupId = rs.getObject(13, UUID::class.java)?.toString(),
                        autoDone = rs.getBoolean(14),
                        subtasksTotal = rs.getInt(15),
                        subtasksDone = rs.getInt(16),
                    )
                }
                out
            }
        }
        TasksResponse(tasks.map { it.copy(edges = edges(c, UUID.fromString(it.id))) })
    }

    private fun edges(c: Connection, taskId: UUID): List<EdgeDto> =
        c.prepareStatement(
            "SELECT from_user, coalesce(to_user::text, 'group:' || to_group::text), depth, statement, signature FROM task_edges WHERE task_id = ? ORDER BY depth, id",
        ).use { ps ->
            ps.setObject(1, taskId)
            ps.executeQuery().use { rs ->
                val out = ArrayList<EdgeDto>()
                while (rs.next()) out += EdgeDto(rs.getObject(1, UUID::class.java).toString(), rs.getString(2),
                    rs.getInt(3), rs.getString(4), b64.encodeToString(rs.getBytes(5)))
                out
            }
        }

    fun apply(me: UserDto, req: TaskActionRequest, certSha256: String?): OkResponse {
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
            PolicyService.requireAttestedDevice(c, certSha256, me, "task_${st.action}")
            checkAndBumpSeq(c, myId, st.seq)

            data class Current(val creator: UUID, val version: Int, val deleted: Boolean, val ciphertext: ByteArray, val lastHash: String,
                               val parent: UUID?, val splitGroup: UUID?)
            val cur = c.prepareStatement(
                "SELECT creator_id, version, deleted, ciphertext, last_action_hash, parent_id, split_group FROM tasks WHERE id = ? FOR UPDATE",
            ).use { ps ->
                ps.setObject(1, taskId)
                ps.executeQuery().use { rs ->
                    if (rs.next()) Current(rs.getObject(1, UUID::class.java), rs.getInt(2), rs.getBoolean(3), rs.getBytes(4), rs.getString(5),
                        rs.getObject(6, UUID::class.java), rs.getObject(7, UUID::class.java)) else null
                }
            }

            if (st.action == TaskActions.SUBTASK) {
                if (cur != null) reject("this subtask already exists")
                createSubtask(c, st, req, taskId, myId, hash, ::reject)
                insertActionAndAudit(c, taskId, myId, st, req, hash, me)
                return@tx
            }
            if (st.action == TaskActions.CREATE) {
                if (cur != null) reject("this task already exists")
                if (st.version != 1 || st.prevHash != TaskActions.GENESIS || st.status != TaskStatus.OPEN) reject("a new task starts at version 1, open")
                val ct = req.ciphertext ?: reject("no content")
                val keys = req.wrappedKeys ?: reject("no keys")
                if (TaskActions.contentDigest(ct) != st.contentSha256) reject("the content doesn't match the signature")
                if (TaskActions.keysDigest(keys) != st.keysSha256) reject("the keys don't match the signature")
                if (keys.keys != setOf(me.id)) reject("a new task is readable by its creator only; delegate to share it")

                c.prepareStatement("INSERT INTO tasks (id, creator_id, status, version, ciphertext, last_action_hash) VALUES (?, ?, 'open', 1, ?, ?)").use { ps ->
                    ps.setObject(1, taskId); ps.setObject(2, myId); ps.setBytes(3, b64d.decode(ct)); ps.setString(4, hash); ps.executeUpdate()
                }
                insertKey(c, taskId, myId, keys.getValue(me.id))
            } else {
                if (cur == null) reject("unknown task")
                if (cur.deleted) reject("the task was deleted")
                if (st.version != cur.version + 1) reject("version must be ${cur.version + 1}")
                if (st.prevHash != cur.lastHash) reject("it doesn't follow the latest change (someone changed the task meanwhile)")
                val isCreator = cur.creator == myId
                val myDepth = if (isCreator) 0 else depthOf(c, taskId, myId)
                    ?: throw ApiException.forbidden("not_allowed", "This task wasn't given to you.")

                when (st.action) {
                    TaskActions.UPDATE -> {
                        if (!isCreator) throw ApiException.forbidden("not_allowed", "Only the task's creator can edit it.")
                        noKeys(st, req)
                        val ct = req.ciphertext ?: reject("no content")
                        if (TaskActions.contentDigest(ct) != st.contentSha256) reject("the content doesn't match the signature")
                        c.prepareStatement("UPDATE tasks SET ciphertext = ?, status = ?, version = ?, last_action_hash = ?, updated_at = now() WHERE id = ?").use { ps ->
                            ps.setBytes(1, b64d.decode(ct)); ps.setString(2, st.status); ps.setInt(3, st.version); ps.setString(4, hash); ps.setObject(5, taskId)
                            ps.executeUpdate()
                        }
                    }
                    TaskActions.STATUS -> {
                        noKeys(st, req)
                        // A split task is completed by its owner, or by finishing every subtask: nobody else.
                        if (!isCreator && hasSubtasks(c, taskId)) {
                            throw ApiException.forbidden(
                                "owner_only",
                                "This task is split into subtasks: only its owner can change its status. It also completes by itself when every subtask is done.",
                            )
                        }
                        if (req.ciphertext != null) reject("a status change doesn't carry content")
                        if (TaskActions.sha256Hex(cur.ciphertext) != st.contentSha256) reject("it refers to different content")
                        bump(c, taskId, st.status, st.version, hash)
                        cur.parent?.let { updateAutoDone(c, it) }
                    }
                    TaskActions.DELETE -> {
                        if (!isCreator) throw ApiException.forbidden("not_allowed", "Only the task's creator can delete it.")
                        noKeys(st, req)
                        if (st.contentSha256 != "-") reject("a deletion carries no content")
                        // Crypto-shredding on the server too: ciphertext and every wrapped key are destroyed.
                        c.prepareStatement("DELETE FROM task_keys WHERE task_id = ?").use { it.setObject(1, taskId); it.executeUpdate() }
                        c.prepareStatement("UPDATE tasks SET deleted = true, ciphertext = ''::bytea, version = ?, last_action_hash = ?, updated_at = now() WHERE id = ?").use { ps ->
                            ps.setInt(1, st.version); ps.setString(2, hash); ps.setObject(3, taskId); ps.executeUpdate()
                        }
                        cur.parent?.let { updateAutoDone(c, it) }
                    }
                    TaskActions.DELEGATE -> {
                        val newDepth = myDepth + 1
                        if (cur.parent != null && st.target.startsWith(Groups.TARGET_PREFIX)) {
                            reject("a subtask goes to one person at a time")
                        }
                        if (st.target.startsWith(Groups.TARGET_PREFIX)) {
                            delegateToGroup(c, st, req, taskId, myId, cur.creator, cur.ciphertext, newDepth, ::reject)
                            bump(c, taskId, st.status, st.version, hash)
                            insertActionAndAudit(c, taskId, myId, st, req, hash, me)
                            return@tx
                        }
                        val to = runCatching { UUID.fromString(st.target) }.getOrNull() ?: reject("no recipient")
                        if (st.depth != newDepth) reject("the level must be $newDepth")
                        if (newDepth > Policy.MAX_DELEGATION_DEPTH) {
                            throw ApiException.forbidden("too_deep", "This task is already at level $myDepth of ${Policy.MAX_DELEGATION_DEPTH}: it can't be delegated further.")
                        }
                        if (to == cur.creator || depthOf(c, taskId, to) != null) {
                            throw ApiException.forbidden("already_received", "That person already has this task (nobody receives a task twice).")
                        }
                        if (cur.splitGroup != null && to !in GroupService.members(c, cur.splitGroup)) {
                            throw ApiException.forbidden("outside_group", "A subtask stays inside its group: pick a member of that group.")
                        }
                        if (cur.splitGroup == null && !(Org.manages(c, myId, to) || isEqual(c, myId, to))) {
                            throw ApiException.forbidden("not_downward", "You can delegate only to people you manage or to your equals, never upward.")
                        }
                        val recipientOk = c.prepareStatement("SELECT membership = 'certified' AND enc_key IS NOT NULL FROM users WHERE id = ?").use { ps ->
                            ps.setObject(1, to); ps.executeQuery().use { rs -> rs.next() && rs.getBoolean(1) }
                        }
                        if (!recipientOk) throw ApiException.forbidden("recipient_not_ready", "That person isn't approved or hasn't published an encryption key yet.")
                        if (req.ciphertext != null) reject("a delegation doesn't carry content")
                        if (TaskActions.sha256Hex(cur.ciphertext) != st.contentSha256) reject("it refers to different content")
                        val keys = req.wrappedKeys ?: reject("no key for the recipient")
                        if (keys.keys != setOf(to.toString())) reject("the key must be for the recipient only")
                        if (TaskActions.keysDigest(keys) != st.keysSha256) reject("the key doesn't match the signature")

                        insertKey(c, taskId, to, keys.getValue(to.toString()))
                        insertRecipient(c, taskId, to, newDepth, null)
                        c.prepareStatement("INSERT INTO task_edges (task_id, from_user, to_user, depth, statement, signature) VALUES (?, ?, ?, ?, ?, ?)").use { ps ->
                            ps.setObject(1, taskId); ps.setObject(2, myId); ps.setObject(3, to); ps.setInt(4, newDepth)
                            ps.setString(5, req.statement); ps.setBytes(6, b64d.decode(req.signature))
                            ps.executeUpdate()
                        }
                        bump(c, taskId, st.status, st.version, hash)
                    }
                }
            }

            insertActionAndAudit(c, taskId, myId, st, req, hash, me)
        }
        // Tell everyone involved (content-free) so their apps sync and decrypt the change themselves.
        Events.send(Events.taskParticipants(ds, taskId), EventDto("task", st.taskId))
        parentOf(taskId)?.let { Events.send(Events.taskParticipants(ds, it), EventDto("task", it.toString())) }
        return OkResponse()
    }

    private fun insertActionAndAudit(c: Connection, taskId: UUID, myId: UUID, st: TaskActions.Statement, req: TaskActionRequest, hash: String, me: UserDto) {
        c.prepareStatement("INSERT INTO task_actions (task_id, actor_id, action, statement, signature, hash) VALUES (?, ?, ?, ?, ?, ?)").use { ps ->
            ps.setObject(1, taskId); ps.setObject(2, myId); ps.setString(3, st.action); ps.setString(4, req.statement)
            ps.setBytes(5, b64d.decode(req.signature)); ps.setString(6, hash)
            ps.executeUpdate()
        }
        AuditLog.append(c, myId, "task_${st.action}", if (st.action == TaskActions.DELEGATE) "${st.taskId}>${st.target}" else st.taskId, hash)
        log.info("Task {} {} v{} by {}", st.taskId.take(8), st.action, st.version, me.email)
    }

    /**
     * Gives the task to a whole group: one hand-off record, the key wrapped for every member who
     * doesn't have the task yet. Allowed for members of the group, or if its leader is someone you
     * manage or your equal.
     */
    private fun delegateToGroup(
        c: Connection, st: TaskActions.Statement, req: TaskActionRequest, taskId: UUID, myId: UUID,
        creator: UUID, ciphertext: ByteArray, newDepth: Int, reject: (String) -> Nothing,
    ) {
        val groupId = runCatching { UUID.fromString(st.target.removePrefix(Groups.TARGET_PREFIX)) }.getOrNull() ?: reject("bad group")
        val leader = GroupService.leaderOf(c, groupId) ?: reject("unknown group")
        if (st.depth != newDepth) reject("the level must be $newDepth")
        if (newDepth > Policy.MAX_DELEGATION_DEPTH) {
            throw ApiException.forbidden("too_deep", "This task is already at level ${newDepth - 1} of ${Policy.MAX_DELEGATION_DEPTH}: it can't be delegated further.")
        }
        val members = GroupService.members(c, groupId)
        if (myId !in members && !(leader == myId || Org.manages(c, myId, leader) || isEqual(c, myId, leader))) {
            throw ApiException.forbidden("not_downward", "You can give tasks to your own groups, or to groups led by someone you manage or your equal.")
        }
        val alreadyHave = c.prepareStatement("SELECT user_id FROM task_recipients WHERE task_id = ?").use { ps ->
            ps.setObject(1, taskId); ps.executeQuery().use { rs -> buildSet { while (rs.next()) add(rs.getObject(1, UUID::class.java)) } }
        } + creator
        val newRecipients = members - alreadyHave
        if (newRecipients.isEmpty()) throw ApiException.forbidden("already_received", "Everyone in that group already has this task.")
        if (req.ciphertext != null) reject("a delegation doesn't carry content")
        if (TaskActions.sha256Hex(ciphertext) != st.contentSha256) reject("it refers to different content")
        val keys = req.wrappedKeys ?: reject("no keys")
        if (keys.keys != newRecipients.map { it.toString() }.toSet()) reject("the keys must be for exactly the members who don't have the task yet (refresh: the group may have changed)")
        if (TaskActions.keysDigest(keys) != st.keysSha256) reject("the keys don't match the signature")

        newRecipients.forEach { u ->
            insertKey(c, taskId, u, keys.getValue(u.toString()))
            insertRecipient(c, taskId, u, newDepth, groupId)
        }
        c.prepareStatement("INSERT INTO task_edges (task_id, from_user, to_group, depth, statement, signature) VALUES (?, ?, ?, ?, ?, ?)").use { ps ->
            ps.setObject(1, taskId); ps.setObject(2, myId); ps.setObject(3, groupId); ps.setInt(4, newDepth)
            ps.setString(5, req.statement); ps.setBytes(6, b64d.decode(req.signature))
            ps.executeUpdate()
        }
    }

    /**
     * Split: only the leader of the group the main task was given to; each subtask goes to one member
     * of that group (level 1 of the subtask's own chain), readable by the leader and that member only.
     */
    private fun createSubtask(
        c: Connection, st: TaskActions.Statement, req: TaskActionRequest, taskId: UUID, myId: UUID, hash: String,
        reject: (String) -> Nothing,
    ) {
        val parentId = runCatching { UUID.fromString(st.parent) }.getOrNull() ?: reject("no main task")
        data class Parent(val deleted: Boolean, val parent: UUID?)
        val parent = c.prepareStatement("SELECT deleted, parent_id FROM tasks WHERE id = ? FOR UPDATE").use { ps ->
            ps.setObject(1, parentId)
            ps.executeQuery().use { rs -> if (rs.next()) Parent(rs.getBoolean(1), rs.getObject(2, UUID::class.java)) else null }
        } ?: reject("unknown main task")
        if (parent.deleted) reject("the main task was deleted")
        if (parent.parent != null) throw ApiException.forbidden("no_nested_split", "A subtask can't be split further.")

        // The group this main task was given to, led by me.
        val group = c.prepareStatement(
            "SELECT e.to_group FROM task_edges e JOIN groups g ON g.id = e.to_group WHERE e.task_id = ? AND g.leader_id = ? LIMIT 1",
        ).use { ps ->
            ps.setObject(1, parentId); ps.setObject(2, myId)
            ps.executeQuery().use { rs -> if (rs.next()) rs.getObject(1, UUID::class.java) else null }
        } ?: throw ApiException.forbidden("not_leader", "Only the leader of the group this task was given to can split it.")

        if (st.version != 1 || st.prevHash != TaskActions.GENESIS || st.status != TaskStatus.OPEN || st.depth != 1) {
            reject("a subtask starts at version 1, open, assigned at level 1")
        }
        val member = runCatching { UUID.fromString(st.target) }.getOrNull() ?: reject("no member")
        if (member == myId || member !in GroupService.members(c, group)) reject("the subtask must go to another member of the group")
        val ready = c.prepareStatement("SELECT membership = 'certified' AND enc_key IS NOT NULL FROM users WHERE id = ?").use { ps ->
            ps.setObject(1, member); ps.executeQuery().use { rs -> rs.next() && rs.getBoolean(1) }
        }
        if (!ready) throw ApiException.forbidden("not_ready", "That member isn't approved or hasn't published an encryption key yet.")
        val ct = req.ciphertext ?: reject("no content")
        val keys = req.wrappedKeys ?: reject("no keys")
        if (TaskActions.contentDigest(ct) != st.contentSha256) reject("the content doesn't match the signature")
        if (keys.keys != setOf(myId.toString(), member.toString())) reject("a subtask is readable by the leader and its member only")
        if (TaskActions.keysDigest(keys) != st.keysSha256) reject("the keys don't match the signature")

        c.prepareStatement(
            "INSERT INTO tasks (id, creator_id, status, version, ciphertext, last_action_hash, parent_id, split_group) VALUES (?, ?, 'open', 1, ?, ?, ?, ?)",
        ).use { ps ->
            ps.setObject(1, taskId); ps.setObject(2, myId); ps.setBytes(3, b64d.decode(ct)); ps.setString(4, hash)
            ps.setObject(5, parentId); ps.setObject(6, group); ps.executeUpdate()
        }
        insertKey(c, taskId, myId, keys.getValue(myId.toString()))
        insertKey(c, taskId, member, keys.getValue(member.toString()))
        insertRecipient(c, taskId, member, 1, group)
        c.prepareStatement("INSERT INTO task_edges (task_id, from_user, to_user, depth, statement, signature) VALUES (?, ?, ?, 1, ?, ?)").use { ps ->
            ps.setObject(1, taskId); ps.setObject(2, myId); ps.setObject(3, member)
            ps.setString(4, req.statement); ps.setBytes(5, b64d.decode(req.signature)); ps.executeUpdate()
        }
        updateAutoDone(c, parentId) // a new open subtask clears the automatic mark
    }

    /** Main task's automatic mark: true when it has subtasks and every one of them is done. */
    private fun updateAutoDone(c: Connection, parentId: UUID) {
        val (total, done) = c.prepareStatement(
            "SELECT count(*), count(*) FILTER (WHERE status = 'done') FROM tasks WHERE parent_id = ? AND NOT deleted",
        ).use { ps -> ps.setObject(1, parentId); ps.executeQuery().use { rs -> rs.next(); rs.getInt(1) to rs.getInt(2) } }
        val auto = total > 0 && done == total
        val changed = c.prepareStatement("UPDATE tasks SET auto_done = ? WHERE id = ? AND auto_done <> ?").use { ps ->
            ps.setBoolean(1, auto); ps.setObject(2, parentId); ps.setBoolean(3, auto); ps.executeUpdate() == 1
        }
        if (changed && auto) AuditLog.append(c, null, "task_auto_completed", parentId.toString())
    }

    private fun hasSubtasks(c: Connection, taskId: UUID): Boolean =
        c.prepareStatement("SELECT 1 FROM tasks WHERE parent_id = ? AND NOT deleted LIMIT 1").use { ps ->
            ps.setObject(1, taskId); ps.executeQuery().use { it.next() }
        }

    private fun parentOf(taskId: UUID): UUID? = ds.connection.use { c ->
        c.prepareStatement("SELECT parent_id FROM tasks WHERE id = ?").use { ps ->
            ps.setObject(1, taskId); ps.executeQuery().use { rs -> if (rs.next()) rs.getObject(1, UUID::class.java) else null }
        }
    }

    private fun insertRecipient(c: Connection, taskId: UUID, user: UUID, depth: Int, viaGroup: UUID?) {
        c.prepareStatement("INSERT INTO task_recipients (task_id, user_id, depth, via_group) VALUES (?, ?, ?, ?)").use { ps ->
            ps.setObject(1, taskId); ps.setObject(2, user); ps.setInt(3, depth); ps.setObject(4, viaGroup); ps.executeUpdate()
        }
    }

    // ------------------------------------------------------------------ helpers

    private fun noKeys(st: TaskActions.Statement, req: TaskActionRequest) {
        if (st.keysSha256 != "-" || req.wrappedKeys != null || st.target != "-") {
            throw ApiException.badRequest("rejected", "Change refused: keys only travel with a new task or a delegation.")
        }
    }

    /** The level at which [user] received the task, or null if they never did. */
    private fun depthOf(c: Connection, taskId: UUID, user: UUID): Int? =
        c.prepareStatement("SELECT depth FROM task_recipients WHERE task_id = ? AND user_id = ?").use { ps ->
            ps.setObject(1, taskId); ps.setObject(2, user)
            ps.executeQuery().use { rs -> if (rs.next()) rs.getInt(1) else null }
        }

    private fun isEqual(c: Connection, a: UUID, b: UUID): Boolean =
        c.prepareStatement("SELECT 1 FROM relationships WHERE from_user = ? AND to_user = ? AND kind = 'equal'").use { ps ->
            ps.setObject(1, a); ps.setObject(2, b); ps.executeQuery().use { it.next() }
        }

    private fun insertKey(c: Connection, taskId: UUID, user: UUID, wrappedB64: String) {
        c.prepareStatement("INSERT INTO task_keys (task_id, user_id, wrapped) VALUES (?, ?, ?)").use { ps ->
            ps.setObject(1, taskId); ps.setObject(2, user); ps.setBytes(3, b64d.decode(wrappedB64)); ps.executeUpdate()
        }
    }

    private fun bump(c: Connection, taskId: UUID, status: String, version: Int, hash: String) {
        c.prepareStatement("UPDATE tasks SET status = ?, version = ?, last_action_hash = ?, updated_at = now() WHERE id = ?").use { ps ->
            ps.setString(1, status); ps.setInt(2, version); ps.setString(3, hash); ps.setObject(4, taskId); ps.executeUpdate()
        }
    }

    companion object {
    /** Per-person counter shared by task and group statements: an old statement can't be replayed. */
    fun checkAndBumpSeq(c: Connection, userId: UUID, seq: Long) {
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
}
