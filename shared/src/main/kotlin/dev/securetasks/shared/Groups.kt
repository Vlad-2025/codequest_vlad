package dev.securetasks.shared

import kotlinx.serialization.Serializable

/**
 * Groups. Membership changes are statements signed by the group's leader (fingerprint each time),
 * so the server can't secretly add someone to a group and have tasks' keys wrapped for them.
 *
 * Encryption: a task given to a group has its key wrapped separately for every current member
 * (same hybrid X25519 + ML-KEM-768 as for people). Production path: MLS (RFC 9420) group keys.
 */
object Groups {
    const val LEADER = "leader"
    const val SUB_LEADER = "sub_leader"
    const val MEMBER = "member"
    val roles = setOf(LEADER, SUB_LEADER, MEMBER)

    const val CREATE = "create"
    const val ADD = "add"
    const val ROLE = "role"
    const val REMOVE = "remove"
    val actions = setOf(CREATE, ADD, ROLE, REMOVE)

    /** Delegation target for a group, e.g. "group:3f2a…". */
    const val TARGET_PREFIX = "group:"

    private const val HEADER = "securetasks-group-v1"

    data class Statement(
        val server: String,
        val groupId: String,
        val actorId: String,
        val action: String,
        val userId: String,
        val role: String,
        /** Only for create; "-" otherwise. No line breaks. */
        val name: String,
        val seq: Long,
        val timeMillis: Long,
    ) {
        fun encode(): String = listOf(
            HEADER, "server=$server", "group=$groupId", "actor=$actorId", "action=$action",
            "user=$userId", "role=$role", "name=$name", "seq=$seq", "time=$timeMillis",
        ).joinToString("\n")
    }

    fun parse(text: String): Statement {
        val lines = text.split("\n")
        require(lines.size == 10 && lines[0] == HEADER) { "Not a group statement" }
        fun f(i: Int, n: String): String {
            require(lines[i].startsWith("$n=")) { "Field $n missing" }
            return lines[i].removePrefix("$n=")
        }
        val s = Statement(f(1, "server"), f(2, "group"), f(3, "actor"), f(4, "action"), f(5, "user"), f(6, "role"),
            f(7, "name"), f(8, "seq").toLong(), f(9, "time").toLong())
        require(s.encode() == text) { "Statement is not in canonical form" }
        return s
    }

    /**
     * Checks a member record: signed by the group's leader (the creator signs their own "create"),
     * for this group, this person and this role. Returns null if fine, otherwise why not.
     */
    fun checkMember(group: GroupDto, m: GroupMemberDto, people: Map<String, PersonDto>, server: String): String? {
        val st = runCatching { parse(m.statement) }.getOrNull() ?: return "malformed record"
        if (st.server != server || st.groupId != group.id || st.userId != m.userId || st.role != m.role) return "record doesn't match"
        if (st.actorId != group.leaderId) return "not signed by the group's leader"
        val actionOk = if (m.userId == group.leaderId) st.action == CREATE else st.action == ADD || st.action == ROLE
        if (!actionOk) return "unexpected record"
        val key = people[group.leaderId]?.identityKey ?: return "leader unknown"
        return if (Membership.verify(key, m.statement, m.signature)) null else "signature INVALID"
    }
}

@Serializable
data class GroupMemberDto(val userId: String, val role: String, val statement: String, val signature: String)

@Serializable
data class GroupDto(val id: String, val name: String, val leaderId: String, val members: List<GroupMemberDto>)

@Serializable
data class GroupsResponse(val groups: List<GroupDto>)

@Serializable
data class GroupChangeRequest(val statement: String, val signature: String)
