package dev.securetasks.server

import dev.securetasks.shared.CreateInviteRequest
import dev.securetasks.shared.EnrollmentLink
import dev.securetasks.shared.InviteDto
import dev.securetasks.shared.InvitesResponse
import dev.securetasks.shared.Membership
import dev.securetasks.shared.MembershipCertDto
import dev.securetasks.shared.OkResponse
import dev.securetasks.shared.OrgResponse
import dev.securetasks.shared.PersonDto
import dev.securetasks.shared.Relationship
import dev.securetasks.shared.UserDto
import io.ktor.http.HttpStatusCode
import org.slf4j.LoggerFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.sql.Connection
import java.util.Base64
import java.util.UUID
import javax.sql.DataSource

/**
 * The organisation: invites and who manages whom.
 *
 * - Anyone signed in can invite an email address as their subordinate or their equal.
 * - Invites expire after 7 days; expired ones are deleted.
 * - Once an admin exists, only invited email addresses can create an account (see Accounts.start).
 * - Accepting creates the relation. The hierarchy can never loop: you can't become the manager
 *   of someone who (directly or further up) already manages you.
 */
class Org(
    private val ds: DataSource,
    private val mailer: Mailer,
    private val serverUrl: String,
    private val caSpkiSha256: ByteArray,
) {
    private val log = LoggerFactory.getLogger(Org::class.java)
    private val random = SecureRandom()

    fun createInvite(me: UserDto, req: CreateInviteRequest): InviteDto {
        val email = normaliseEmail(req.email)
        if (req.relationship !in Relationship.all) {
            throw ApiException.badRequest("bad_relationship", "Choose subordinate or equal.")
        }
        if (email == me.email) throw ApiException.badRequest("self_invite", "You can't invite yourself.")
        if (me.membership != Membership.CERTIFIED) {
            throw ApiException.forbidden("not_approved", "You can invite people once your own membership is approved.")
        }

        val token = ByteArray(32).also { random.nextBytes(it) }.let { Base64.getUrlEncoder().withoutPadding().encodeToString(it) }
        val id = UUID.randomUUID()
        val myId = UUID.fromString(me.id)

        var inviteDays = INVITE_DAYS
        val invite = ds.tx { c ->
            inviteDays = PolicyService.current(c).inviteDays
            deleteExpired(c)
            val existing = userIdByEmail(c, email)
            if (existing != null && related(c, myId, existing)) {
                throw ApiException(HttpStatusCode.Conflict, "already_related", "You're already connected to $email.")
            }
            // A newer invite from the same person to the same address replaces the older one.
            c.prepareStatement("DELETE FROM invites WHERE inviter_id = ? AND email = ? AND status = 'pending'").use {
                it.setObject(1, myId); it.setString(2, email); it.executeUpdate()
            }
            c.prepareStatement(
                """
                INSERT INTO invites (id, email, inviter_id, relationship, token_hash, expires_at)
                VALUES (?, ?, ?, ?, ?, now() + make_interval(days => ?))
                RETURNING expires_at
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, id); ps.setString(2, email); ps.setObject(3, myId)
                ps.setString(4, req.relationship); ps.setBytes(5, sha256(token)); ps.setInt(6, inviteDays)
                ps.executeQuery().use { rs ->
                    rs.next()
                    InviteDto(id.toString(), email, me.email, req.relationship, "pending", rs.getTimestamp(1).time)
                }
            }.also { AuditLog.append(c, myId, "invite_sent_${req.relationship}", email) }
        }

        val link = EnrollmentLink(serverUrl, caSpkiSha256, token).toUri()
        val role = if (req.relationship == Relationship.SUBORDINATE) "on their team (they'll be your manager)" else "as an equal"
        try {
            mailer.send(
                to = email,
                subject = "${me.email} invited you to SecureTasks",
                body = """
                    ${me.email} invited you to join SecureTasks $role.

                    Open this link on your phone (or scan it as a QR code) to connect the app to your company's server:

                    $link

                    Then create your account with this email address. The invite expires in $inviteDays days.
                    If you didn't expect this, ignore this email.
                """.trimIndent() + "\n",
            )
        } catch (e: Exception) {
            log.error("Could not send invite email", e)
            throw ApiException(HttpStatusCode.ServiceUnavailable, "email_failed", "Invite saved, but the email couldn't be sent. Try again.")
        }
        return invite
    }

    fun invites(me: UserDto): InvitesResponse = ds.tx { c ->
        deleteExpired(c)
        val received = queryInvites(c, "i.email = ? AND i.status = 'pending'") { it.setString(1, me.email) }
        val sent = queryInvites(c, "i.inviter_id = ?") { it.setObject(1, UUID.fromString(me.id)) }
        InvitesResponse(received, sent)
    }

    fun respond(me: UserDto, inviteId: String, accept: Boolean): OkResponse {
        val id = runCatching { UUID.fromString(inviteId) }.getOrNull()
            ?: throw ApiException.badRequest("invite_not_found", "Invite not found.")
        val myId = UUID.fromString(me.id)
        ds.tx { c ->
            deleteExpired(c)
            data class Row(val inviter: UUID, val relationship: String)
            val row = c.prepareStatement(
                "SELECT inviter_id, relationship FROM invites WHERE id = ? AND email = ? AND status = 'pending' FOR UPDATE",
            ).use { ps ->
                ps.setObject(1, id); ps.setString(2, me.email)
                ps.executeQuery().use { rs -> if (rs.next()) Row(rs.getObject(1, UUID::class.java), rs.getString(2)) else null }
            } ?: throw ApiException.badRequest("invite_not_found", "This invite is no longer valid.")

            if (accept) {
                acceptInTx(c, id, myId, row.inviter, row.relationship)
            } else {
                c.prepareStatement("UPDATE invites SET status = 'declined' WHERE id = ?").use { it.setObject(1, id); it.executeUpdate() }
                AuditLog.append(c, myId, "invite_declined", id.toString())
            }
        }
        return OkResponse()
    }

    fun org(me: UserDto): OrgResponse = ds.connection.use { c ->
        val myId = UUID.fromString(me.id)
        c.prepareStatement(
            """
            SELECT u.id, u.email, u.role, u.membership, u.identity_key, m.issuer_id, m.statement, m.signature, u.enc_key, u.enc_key_sig,
                   CASE
                     WHEN u.id = ? THEN 'you'
                     WHEN EXISTS (SELECT 1 FROM relationships r WHERE r.from_user = u.id AND r.to_user = ? AND r.kind = 'manages') THEN 'manages_you'
                     WHEN EXISTS (SELECT 1 FROM relationships r WHERE r.from_user = ? AND r.to_user = u.id AND r.kind = 'manages') THEN 'you_manage'
                     WHEN EXISTS (SELECT 1 FROM relationships r WHERE r.from_user = ? AND r.to_user = u.id AND r.kind = 'equal')   THEN 'equal'
                     ELSE 'none'
                   END
            FROM users u LEFT JOIN membership_certs m ON m.subject_id = u.id
            ORDER BY u.email
            """.trimIndent(),
        ).use { ps ->
            for (i in 1..4) ps.setObject(i, myId)
            ps.executeQuery().use { rs ->
                val people = ArrayList<PersonDto>()
                val b64 = Base64.getEncoder()
                while (rs.next()) {
                    val cert = rs.getObject(6, UUID::class.java)?.let { issuer ->
                        MembershipCertDto(issuer.toString(), rs.getString(7), b64.encodeToString(rs.getBytes(8)))
                    }
                    people += PersonDto(
                        id = rs.getObject(1, UUID::class.java).toString(),
                        email = rs.getString(2),
                        role = rs.getString(3),
                        relation = rs.getString(11),
                        membership = rs.getString(4),
                        identityKey = rs.getBytes(5)?.let { b64.encodeToString(it) },
                        certificate = cert,
                        encryptionKey = rs.getBytes(9)?.let { b64.encodeToString(it) },
                        encryptionKeySignature = rs.getBytes(10)?.let { b64.encodeToString(it) },
                    )
                }
                OrgResponse(people)
            }
        }
    }

    // ------------------------------------------------------------------ helpers

    private fun deleteExpired(c: Connection) {
        c.prepareStatement("DELETE FROM invites WHERE status = 'pending' AND expires_at < now()").use { it.executeUpdate() }
    }

    private fun queryInvites(c: Connection, where: String, bind: (java.sql.PreparedStatement) -> Unit): List<InviteDto> =
        c.prepareStatement(
            """
            SELECT i.id, i.email, u.email, i.relationship, i.status, i.expires_at
            FROM invites i JOIN users u ON u.id = i.inviter_id
            WHERE $where
            ORDER BY i.created_at DESC
            LIMIT 50
            """.trimIndent(),
        ).use { ps ->
            bind(ps)
            ps.executeQuery().use { rs ->
                val out = ArrayList<InviteDto>()
                while (rs.next()) {
                    out += InviteDto(rs.getObject(1, UUID::class.java).toString(), rs.getString(2), rs.getString(3),
                        rs.getString(4), rs.getString(5), rs.getTimestamp(6).time)
                }
                out
            }
        }

    private fun userIdByEmail(c: Connection, email: String): UUID? =
        c.prepareStatement("SELECT id FROM users WHERE email = ?").use { ps ->
            ps.setString(1, email)
            ps.executeQuery().use { rs -> if (rs.next()) rs.getObject(1, UUID::class.java) else null }
        }

    private fun sha256(s: String): ByteArray = MessageDigest.getInstance("SHA-256").digest(s.toByteArray(Charsets.UTF_8))

    companion object {
        const val INVITE_DAYS = 7

        /** Accepts an invite inside a transaction: creates the relation, refuses loops. */
        fun acceptInTx(c: Connection, inviteId: UUID, myId: UUID, inviter: UUID, relationship: String) {
            if (related(c, myId, inviter)) {
                throw ApiException(HttpStatusCode.Conflict, "already_related", "You're already connected to this person.")
            }
            if (relationship == Relationship.SUBORDINATE) {
                // The inviter will manage me. Refuse if I already manage them, directly or further down.
                if (manages(c, myId, inviter)) {
                    throw ApiException(HttpStatusCode.Conflict, "hierarchy_loop", "This would make the hierarchy go in a circle.")
                }
                insertRelation(c, inviter, myId, "manages")
            } else {
                insertRelation(c, inviter, myId, "equal")
                insertRelation(c, myId, inviter, "equal")
            }
            c.prepareStatement("UPDATE invites SET status = 'accepted' WHERE id = ?").use { it.setObject(1, inviteId); it.executeUpdate() }
            AuditLog.append(c, myId, "invite_accepted_$relationship", inviteId.toString())
        }

        /** Registration through an invite link: accept the invite that link belongs to (same email only). */
        fun acceptByTokenHash(c: Connection, tokenHash: ByteArray, email: String, userId: UUID) {
            data class Row(val id: UUID, val inviter: UUID, val relationship: String)
            val row = c.prepareStatement(
                """
                SELECT id, inviter_id, relationship FROM invites
                WHERE token_hash = ? AND email = ? AND status = 'pending' AND expires_at > now()
                FOR UPDATE
                """.trimIndent(),
            ).use { ps ->
                ps.setBytes(1, tokenHash); ps.setString(2, email)
                ps.executeQuery().use { rs -> if (rs.next()) Row(rs.getObject(1, UUID::class.java), rs.getObject(2, UUID::class.java), rs.getString(3)) else null }
            } ?: return
            acceptInTx(c, row.id, userId, row.inviter, row.relationship)
        }

        /** Any direct relation between a and b, in either direction. */
        internal fun related(c: Connection, a: UUID, b: UUID): Boolean =
            c.prepareStatement("SELECT 1 FROM relationships WHERE (from_user = ? AND to_user = ?) OR (from_user = ? AND to_user = ?)").use { ps ->
                ps.setObject(1, a); ps.setObject(2, b); ps.setObject(3, b); ps.setObject(4, a)
                ps.executeQuery().use { it.next() }
            }

        /** Does [manager] manage [person], directly or through any number of levels? */
        internal fun manages(c: Connection, manager: UUID, person: UUID): Boolean =
            c.prepareStatement(
                """
                WITH RECURSIVE below(id) AS (
                    SELECT to_user FROM relationships WHERE from_user = ? AND kind = 'manages'
                    UNION
                    SELECT r.to_user FROM relationships r JOIN below b ON r.from_user = b.id WHERE r.kind = 'manages'
                )
                SELECT 1 FROM below WHERE id = ?
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, manager); ps.setObject(2, person)
                ps.executeQuery().use { it.next() }
            }

        private fun insertRelation(c: Connection, from: UUID, to: UUID, kind: String) {
            c.prepareStatement("INSERT INTO relationships (from_user, to_user, kind) VALUES (?, ?, ?)").use {
                it.setObject(1, from); it.setObject(2, to); it.setString(3, kind); it.executeUpdate()
            }
        }


        /** Used by registration: is there a pending, unexpired invite for this address? */
        fun hasPendingInvite(c: Connection, email: String): Boolean =
            c.prepareStatement("SELECT 1 FROM invites WHERE email = ? AND status = 'pending' AND expires_at > now()").use { ps ->
                ps.setString(1, email)
                ps.executeQuery().use { it.next() }
            }
    }
}

private val EMAIL = Regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$")

/** Lower-case, trimmed, plausible email address; shared by accounts and invites. */
fun normaliseEmail(raw: String): String {
    val email = raw.trim().lowercase()
    if (email.length > 254 || !EMAIL.matches(email)) throw ApiException.badRequest("bad_email", "That doesn't look like an email address.")
    return email
}
