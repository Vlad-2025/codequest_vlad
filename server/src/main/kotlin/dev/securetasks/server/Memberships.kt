package dev.securetasks.server

import dev.securetasks.shared.ApprovalRequestDto
import dev.securetasks.shared.ApprovalsResponse
import dev.securetasks.shared.CertifyRequest
import dev.securetasks.shared.EncryptionKeys
import dev.securetasks.shared.EventDto
import dev.securetasks.shared.RegisterEncryptionKeyRequest
import dev.securetasks.shared.Membership
import dev.securetasks.shared.OkResponse
import dev.securetasks.shared.RegisterIdentityRequest
import dev.securetasks.shared.TaskActions
import dev.securetasks.shared.UserDto
import io.ktor.http.HttpStatusCode
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.sec.SECObjectIdentifiers
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.slf4j.LoggerFactory
import java.sql.Connection
import java.util.Base64
import java.util.UUID
import javax.sql.DataSource

/**
 * Signing keys and signed approvals. The server stores and relays them, and checks them so it
 * doesn't store garbage, but it can't create them: only phones hold the signing keys.
 *
 * - The admin is the root: certified as soon as their signing key is registered.
 * - Everyone else is "pending" until someone certified signs an approval for them: the person
 *   who invited them, or the admin.
 */
class Memberships(private val ds: DataSource, private val serverUrl: String) {

    private val log = LoggerFactory.getLogger(Memberships::class.java)

    fun registerIdentity(me: UserDto, req: RegisterIdentityRequest): OkResponse {
        val der = runCatching { Base64.getDecoder().decode(req.publicKey) }.getOrNull()
            ?: throw ApiException.badRequest("bad_key", "Unreadable signing key.")
        checkP256(der)
        val myId = UUID.fromString(me.id)
        ds.tx { c ->
            val current = c.prepareStatement("SELECT identity_key FROM users WHERE id = ? FOR UPDATE").use { ps ->
                ps.setObject(1, myId)
                ps.executeQuery().use { rs -> if (rs.next()) rs.getBytes(1) else null }
            }
            if (current != null) {
                if (current.contentEquals(der)) return@tx
                // A key can't be silently replaced: that's exactly the attack approvals prevent.
                throw ApiException(HttpStatusCode.Conflict, "key_exists", "This account already has a different signing key.")
            }
            c.prepareStatement(
                "UPDATE users SET identity_key = ?, membership = CASE WHEN role = 'admin' THEN 'certified' ELSE membership END WHERE id = ?",
            ).use { ps -> ps.setBytes(1, der); ps.setObject(2, myId); ps.executeUpdate() }
            AuditLog.append(c, myId, "signing_key_registered", Membership.keySha256(req.publicKey).take(16))
            log.info("Signing key registered for {}", me.email)
        }
        return OkResponse()
    }

    /** Publishes my encryption key bundle, signed by my signing key. Once per account. */
    fun registerEncryptionKey(me: UserDto, req: RegisterEncryptionKeyRequest): OkResponse {
        val myKey = me.identityKey ?: throw ApiException.forbidden("no_key", "Set up your signing key first.")
        val bundle = runCatching { Base64.getDecoder().decode(req.bundle) }.getOrNull()
            ?: throw ApiException.badRequest("bad_key", "Unreadable encryption key.")
        if (bundle.size != 32 + 1184) throw ApiException.badRequest("bad_key", "Encryption key must be X25519 + ML-KEM-768.")
        if (!Membership.verify(myKey, EncryptionKeys.statement(serverUrl, me.id, req.bundle), req.signature)) {
            throw ApiException.badRequest("bad_signature", "The encryption key isn't signed by your signing key.")
        }
        val myId = UUID.fromString(me.id)
        ds.tx { c ->
            val current = c.prepareStatement("SELECT enc_key FROM users WHERE id = ? FOR UPDATE").use { ps ->
                ps.setObject(1, myId); ps.executeQuery().use { rs -> if (rs.next()) rs.getBytes(1) else null }
            }
            if (current != null) {
                if (current.contentEquals(bundle)) return@tx
                throw ApiException(HttpStatusCode.Conflict, "key_exists", "This account already has a different encryption key.")
            }
            c.prepareStatement("UPDATE users SET enc_key = ?, enc_key_sig = ? WHERE id = ?").use { ps ->
                ps.setBytes(1, bundle); ps.setBytes(2, Base64.getDecoder().decode(req.signature)); ps.setObject(3, myId); ps.executeUpdate()
            }
            AuditLog.append(c, myId, "encryption_key_published", Membership.keySha256(req.bundle).take(16))
        }
        return OkResponse()
    }

    /** People waiting for MY approval: whom I invited (accepted), or anyone pending if I'm admin. */
    fun waitingForMe(me: UserDto): ApprovalsResponse = ds.connection.use { c ->
        if (!isCertified(c, UUID.fromString(me.id))) return@use ApprovalsResponse(emptyList())
        c.prepareStatement(
            """
            SELECT u.id, u.email, coalesce(
                     (SELECT i.relationship FROM invites i
                       WHERE i.email = u.email AND i.inviter_id = ? AND i.status = 'accepted'
                       ORDER BY i.created_at DESC LIMIT 1), 'member'),
                   u.identity_key
            FROM users u
            WHERE u.membership = 'pending' AND u.identity_key IS NOT NULL AND u.id <> ?
              AND ( ? OR EXISTS (SELECT 1 FROM invites i
                                 WHERE i.email = u.email AND i.inviter_id = ? AND i.status = 'accepted') )
            ORDER BY u.email
            """.trimIndent(),
        ).use { ps ->
            val myId = UUID.fromString(me.id)
            ps.setObject(1, myId); ps.setObject(2, myId); ps.setBoolean(3, me.role == "admin"); ps.setObject(4, myId)
            ps.executeQuery().use { rs ->
                val out = ArrayList<ApprovalRequestDto>()
                while (rs.next()) {
                    out += ApprovalRequestDto(rs.getObject(1, UUID::class.java).toString(), rs.getString(2), rs.getString(3),
                        Base64.getEncoder().encodeToString(rs.getBytes(4)))
                }
                ApprovalsResponse(out)
            }
        }
    }

    fun certify(me: UserDto, req: CertifyRequest, certSha256: String?): OkResponse {
        val myId = UUID.fromString(me.id)
        val subjectId = runCatching { UUID.fromString(req.subjectId) }.getOrNull()
            ?: throw ApiException.badRequest("not_found", "Unknown person.")
        val st = runCatching { Membership.parse(req.statement) }.getOrNull()
            ?: throw ApiException.badRequest("bad_statement", "Malformed approval.")

        ds.tx { c ->
            PolicyService.requireAttestedDevice(c, certSha256, me, "member_approve")
            data class Subject(val email: String, val key: ByteArray?, val membership: String)
            val subject = c.prepareStatement("SELECT email, identity_key, membership FROM users WHERE id = ? FOR UPDATE").use { ps ->
                ps.setObject(1, subjectId)
                ps.executeQuery().use { rs -> if (rs.next()) Subject(rs.getString(1), rs.getBytes(2), rs.getString(3)) else null }
            } ?: throw ApiException.badRequest("not_found", "Unknown person.")
            val subjectKey = subject.key ?: throw ApiException.badRequest("no_key", "${subject.email} has no signing key yet.")
            if (subject.membership != Membership.PENDING) throw ApiException(HttpStatusCode.Conflict, "already_member", "${subject.email} is already approved.")

            val myKey = c.prepareStatement("SELECT identity_key FROM users WHERE id = ?").use { ps ->
                ps.setObject(1, myId); ps.executeQuery().use { rs -> if (rs.next()) rs.getBytes(1) else null }
            } ?: throw ApiException.forbidden("no_key", "Your signing key isn't set up yet.")
            if (!isCertified(c, myId)) throw ApiException.forbidden("not_member", "You need to be approved yourself first.")

            val invited = c.prepareStatement("SELECT 1 FROM invites WHERE email = ? AND inviter_id = ? AND status = 'accepted'").use { ps ->
                ps.setString(1, subject.email); ps.setObject(2, myId); ps.executeQuery().use { it.next() }
            }
            if (!invited && me.role != "admin") throw ApiException.forbidden("not_inviter", "Only the person who invited them (or the admin) can approve.")

            // The statement must say exactly this, and be signed by MY registered key.
            val b64 = Base64.getEncoder()
            val expected = Membership.Statement(serverUrl, subjectId.toString(), subject.email,
                Membership.keySha256(b64.encodeToString(subjectKey)), myId.toString(), st.issuedAtMillis)
            if (st != expected) throw ApiException.badRequest("bad_statement", "The approval doesn't match this person or their key.")
            if (!Membership.verify(b64.encodeToString(myKey), req.statement, req.signature)) {
                throw ApiException.badRequest("bad_signature", "The approval signature is invalid.")
            }

            c.prepareStatement("INSERT INTO membership_certs (subject_id, issuer_id, statement, signature) VALUES (?, ?, ?, ?)").use { ps ->
                ps.setObject(1, subjectId); ps.setObject(2, myId); ps.setString(3, req.statement)
                ps.setBytes(4, Base64.getDecoder().decode(req.signature))
                ps.executeUpdate()
            }
            c.prepareStatement("UPDATE users SET membership = 'certified' WHERE id = ?").use { it.setObject(1, subjectId); it.executeUpdate() }
            AuditLog.append(c, myId, "member_approved", subjectId.toString(), TaskActions.hash(req.statement))
            log.info("{} approved {}", me.email, subject.email)
        }
        Events.send(listOf(subjectId.toString()), EventDto("org"))
        return OkResponse()
    }

    private fun isCertified(c: Connection, id: UUID): Boolean =
        c.prepareStatement("SELECT membership = 'certified' FROM users WHERE id = ?").use { ps ->
            ps.setObject(1, id); ps.executeQuery().use { rs -> rs.next() && rs.getBoolean(1) }
        }

    private fun checkP256(der: ByteArray) {
        val ok = runCatching {
            val spki = SubjectPublicKeyInfo.getInstance(der)
            spki.algorithm.algorithm == X9ObjectIdentifiers.id_ecPublicKey &&
                ASN1ObjectIdentifier.getInstance(spki.algorithm.parameters) == SECObjectIdentifiers.secp256r1
        }.getOrDefault(false)
        if (!ok) throw ApiException.badRequest("bad_key", "Signing key must be EC P-256.")
    }
}
