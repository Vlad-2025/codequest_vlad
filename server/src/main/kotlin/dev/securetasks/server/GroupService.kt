package dev.securetasks.server

import dev.securetasks.shared.EventDto
import dev.securetasks.shared.GroupChangeRequest
import dev.securetasks.shared.GroupDto
import dev.securetasks.shared.GroupMemberDto
import dev.securetasks.shared.Groups
import dev.securetasks.shared.GroupsResponse
import dev.securetasks.shared.Membership
import dev.securetasks.shared.OkResponse
import dev.securetasks.shared.TaskActions
import dev.securetasks.shared.UserDto
import io.ktor.http.HttpStatusCode
import org.slf4j.LoggerFactory
import java.sql.Connection
import java.util.Base64
import java.util.UUID
import javax.sql.DataSource
import kotlin.math.abs

/**
 * Groups: created by anyone approved (who becomes leader); the leader adds, removes and sets roles,
 * each change signed with their fingerprint. Removing someone deletes their wrapped keys for the
 * tasks they received through this group, so the server stops handing them those tasks.
 */
class GroupService(private val ds: DataSource, private val serverUrl: String) {

    private val log = LoggerFactory.getLogger(GroupService::class.java)
    private val b64 = Base64.getEncoder()

    fun list(): GroupsResponse = ds.connection.use { c ->
        val groups = c.prepareStatement("SELECT id, name, leader_id FROM groups ORDER BY name").use { ps ->
            ps.executeQuery().use { rs ->
                val out = ArrayList<Triple<UUID, String, UUID>>()
                while (rs.next()) out += Triple(rs.getObject(1, UUID::class.java), rs.getString(2), rs.getObject(3, UUID::class.java))
                out
            }
        }
        GroupsResponse(groups.map { (id, name, leader) ->
            val members = c.prepareStatement("SELECT user_id, role, statement, signature FROM group_members WHERE group_id = ? ORDER BY role, user_id").use { ps ->
                ps.setObject(1, id)
                ps.executeQuery().use { rs ->
                    val out = ArrayList<GroupMemberDto>()
                    while (rs.next()) out += GroupMemberDto(rs.getObject(1, UUID::class.java).toString(), rs.getString(2), rs.getString(3),
                        b64.encodeToString(rs.getBytes(4)))
                    out
                }
            }
            GroupDto(id.toString(), name, leader.toString(), members)
        })
    }

    fun change(me: UserDto, req: GroupChangeRequest, certSha256: String?): OkResponse {
        if (me.membership != Membership.CERTIFIED) throw ApiException.forbidden("not_approved", "Groups unlock once your membership is approved.")
        val myKey = me.identityKey ?: throw ApiException.forbidden("no_key", "Your signing key isn't set up yet.")
        val st = runCatching { Groups.parse(req.statement) }.getOrNull() ?: throw ApiException.badRequest("bad_statement", "Malformed group change.")
        fun reject(why: String): Nothing = throw ApiException.badRequest("rejected", "Group change refused: $why.")

        if (st.server != serverUrl || st.actorId != me.id) reject("it isn't signed for you on this server")
        if (st.action !in Groups.actions || st.role !in Groups.roles) reject("unknown action or role")
        if (abs(System.currentTimeMillis() - st.timeMillis) > 10 * 60_000L) reject("the phone's clock is off")
        if (!Membership.verify(myKey, req.statement, req.signature)) reject("the signature is invalid")
        val groupId = runCatching { UUID.fromString(st.groupId) }.getOrNull() ?: reject("bad group id")
        val userId = runCatching { UUID.fromString(st.userId) }.getOrNull() ?: reject("bad user id")
        val myId = UUID.fromString(me.id)
        val sig = Base64.getDecoder().decode(req.signature)

        ds.tx { c ->
            PolicyService.requireAttestedDevice(c, certSha256, me, "group_${st.action}")
            Tasks.checkAndBumpSeq(c, myId, st.seq)
            val leader = c.prepareStatement("SELECT leader_id FROM groups WHERE id = ? FOR UPDATE").use { ps ->
                ps.setObject(1, groupId); ps.executeQuery().use { rs -> if (rs.next()) rs.getObject(1, UUID::class.java) else null }
            }
            when (st.action) {
                Groups.CREATE -> {
                    if (leader != null) reject("the group already exists")
                    if (userId != myId || st.role != Groups.LEADER) reject("the creator becomes the leader")
                    val name = st.name.trim()
                    if (name.isEmpty() || name.length > 60 || name == "-") reject("the name must be 1-60 characters")
                    c.prepareStatement("INSERT INTO groups (id, name, leader_id) VALUES (?, ?, ?)").use { ps ->
                        ps.setObject(1, groupId); ps.setString(2, name); ps.setObject(3, myId); ps.executeUpdate()
                    }
                    insertMember(c, groupId, myId, Groups.LEADER, req.statement, sig)
                }
                else -> {
                    if (leader == null) reject("unknown group")
                    if (leader != myId) throw ApiException.forbidden("not_leader", "Only the group's leader can change its members.")
                    if (userId == leader) reject("the leader's own membership can't be changed")
                    val current = roleOf(c, groupId, userId)
                    when (st.action) {
                        Groups.ADD -> {
                            if (current != null) reject("they're already in the group")
                            if (st.role == Groups.LEADER) reject("a group has one leader")
                            val ready = c.prepareStatement("SELECT membership = 'certified' AND enc_key IS NOT NULL FROM users WHERE id = ?").use { ps ->
                                ps.setObject(1, userId); ps.executeQuery().use { rs -> rs.next() && rs.getBoolean(1) }
                            }
                            if (!ready) throw ApiException.forbidden("not_ready", "That person isn't approved or hasn't published an encryption key yet.")
                            insertMember(c, groupId, userId, st.role, req.statement, sig)
                        }
                        Groups.ROLE -> {
                            if (current == null) reject("they aren't in the group")
                            if (st.role == Groups.LEADER) reject("a group has one leader")
                            c.prepareStatement("UPDATE group_members SET role = ?, statement = ?, signature = ? WHERE group_id = ? AND user_id = ?").use { ps ->
                                ps.setString(1, st.role); ps.setString(2, req.statement); ps.setBytes(3, sig); ps.setObject(4, groupId); ps.setObject(5, userId)
                                ps.executeUpdate()
                            }
                        }
                        Groups.REMOVE -> {
                            if (current == null) reject("they aren't in the group")
                            c.prepareStatement("DELETE FROM group_members WHERE group_id = ? AND user_id = ?").use { ps ->
                                ps.setObject(1, groupId); ps.setObject(2, userId); ps.executeUpdate()
                            }
                            // They lose the keys of every task they only had through this group.
                            c.prepareStatement(
                                """
                                DELETE FROM task_keys k USING task_recipients r
                                WHERE k.task_id = r.task_id AND k.user_id = r.user_id AND r.user_id = ? AND r.via_group = ?
                                """.trimIndent(),
                            ).use { ps -> ps.setObject(1, userId); ps.setObject(2, groupId); ps.executeUpdate() }
                            c.prepareStatement("DELETE FROM task_recipients WHERE user_id = ? AND via_group = ?").use { ps ->
                                ps.setObject(1, userId); ps.setObject(2, groupId); ps.executeUpdate()
                            }
                        }
                    }
                }
            }
            AuditLog.append(c, myId, "group_${st.action}", "${st.groupId}:${st.userId}", TaskActions.hash(req.statement))
            log.info("Group {} {} {} by {}", st.groupId.take(8), st.action, st.userId.take(8), me.email)
        }
        Events.send(listOf(st.userId, me.id), EventDto("groups"))
        return OkResponse()
    }

    private fun roleOf(c: Connection, groupId: UUID, userId: UUID): String? =
        c.prepareStatement("SELECT role FROM group_members WHERE group_id = ? AND user_id = ?").use { ps ->
            ps.setObject(1, groupId); ps.setObject(2, userId); ps.executeQuery().use { rs -> if (rs.next()) rs.getString(1) else null }
        }

    private fun insertMember(c: Connection, groupId: UUID, userId: UUID, role: String, statement: String, sig: ByteArray) {
        c.prepareStatement("INSERT INTO group_members (group_id, user_id, role, statement, signature) VALUES (?, ?, ?, ?, ?)").use { ps ->
            ps.setObject(1, groupId); ps.setObject(2, userId); ps.setString(3, role); ps.setString(4, statement); ps.setBytes(5, sig)
            ps.executeUpdate()
        }
    }

    companion object {
        fun members(c: Connection, groupId: UUID): Set<UUID> =
            c.prepareStatement("SELECT user_id FROM group_members WHERE group_id = ?").use { ps ->
                ps.setObject(1, groupId)
                ps.executeQuery().use { rs -> buildSet { while (rs.next()) add(rs.getObject(1, UUID::class.java)) } }
            }

        fun leaderOf(c: Connection, groupId: UUID): UUID? =
            c.prepareStatement("SELECT leader_id FROM groups WHERE id = ?").use { ps ->
                ps.setObject(1, groupId); ps.executeQuery().use { rs -> if (rs.next()) rs.getObject(1, UUID::class.java) else null }
            }
    }
}
