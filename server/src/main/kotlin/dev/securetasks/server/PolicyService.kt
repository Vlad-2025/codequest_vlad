package dev.securetasks.server

import dev.securetasks.shared.AdminUserDto
import dev.securetasks.shared.AdminUsersResponse
import dev.securetasks.shared.Membership
import dev.securetasks.shared.OkResponse
import dev.securetasks.shared.OrgPolicy
import dev.securetasks.shared.PolicyDto
import dev.securetasks.shared.PublishPolicyRequest
import dev.securetasks.shared.TaskActions
import dev.securetasks.shared.UserDto
import io.ktor.http.HttpStatusCode
import org.slf4j.LoggerFactory
import java.sql.Connection
import java.util.Base64
import java.util.UUID
import javax.sql.DataSource

/**
 * The admin-signed policy, and the server-side controls that depend on it.
 * Only the admin can publish a policy; it must be signed by the admin's signing key, name this
 * server and have a higher version than the current one. Every publish is in the audit log.
 */
class PolicyService(private val ds: DataSource, private val serverUrl: String) {

    private val log = LoggerFactory.getLogger(PolicyService::class.java)

    fun get(): PolicyDto = ds.connection.use { c ->
        c.prepareStatement("SELECT statement, signature FROM org_policy WHERE id = 1").use { ps ->
            ps.executeQuery().use { rs ->
                if (rs.next()) PolicyDto(rs.getString(1), Base64.getEncoder().encodeToString(rs.getBytes(2))) else PolicyDto()
            }
        }
    }

    fun publish(me: UserDto, req: PublishPolicyRequest): OkResponse {
        if (me.role != "admin") throw ApiException.forbidden("admin_only", "Only the admin can change the policy.")
        val key = me.identityKey ?: throw ApiException.forbidden("no_key", "Your signing key isn't set up yet.")
        val (policy, server) = runCatching { OrgPolicy.parse(req.statement) }.getOrElse {
            throw ApiException.badRequest("bad_policy", it.message ?: "Malformed policy.")
        }
        if (server != serverUrl) throw ApiException.badRequest("bad_policy", "The policy is for another server.")
        if (!Membership.verify(key, req.statement, req.signature)) throw ApiException.badRequest("bad_signature", "The policy isn't signed by you.")
        val myId = UUID.fromString(me.id)
        ds.tx { c ->
            val current = current(c)
            if (policy.version <= current.version) {
                throw ApiException(HttpStatusCode.Conflict, "old_version", "Policy version must be higher than ${current.version}.")
            }
            c.prepareStatement(
                """
                INSERT INTO org_policy (id, version, statement, signature) VALUES (1, ?, ?, ?)
                ON CONFLICT (id) DO UPDATE SET version = EXCLUDED.version, statement = EXCLUDED.statement,
                    signature = EXCLUDED.signature, updated_at = now()
                """.trimIndent(),
            ).use { ps ->
                ps.setInt(1, policy.version); ps.setString(2, req.statement); ps.setBytes(3, Base64.getDecoder().decode(req.signature))
                ps.executeUpdate()
            }
            AuditLog.append(c, myId, "policy_published_v${policy.version}",
                "screen=${policy.screenCapture},usb=${policy.usbDebugging},attest=${policy.attestation},patch=${policy.minPatch}",
                TaskActions.hash(req.statement))
        }
        log.info("Policy v{} published by {}", policy.version, me.email)
        return OkResponse()
    }

    fun users(me: UserDto): AdminUsersResponse {
        if (me.role != "admin") throw ApiException.forbidden("admin_only", "Only the admin can see this.")
        return ds.connection.use { c ->
            c.prepareStatement(
                """
                SELECT u.email, u.role, u.membership, d.attest_ok, d.attest_report, d.attest_at
                FROM users u
                LEFT JOIN devices d ON d.user_id = u.id AND d.revoked_at IS NULL AND d.not_after > now()
                ORDER BY u.email
                """.trimIndent(),
            ).use { ps ->
                ps.executeQuery().use { rs ->
                    val out = ArrayList<AdminUserDto>()
                    while (rs.next()) {
                        val ok = rs.getObject(4) as Boolean?
                        out += AdminUserDto(rs.getString(1), rs.getString(2), rs.getString(3), ok, rs.getString(5).orEmpty(),
                            rs.getTimestamp(6)?.time)
                    }
                    AdminUsersResponse(out)
                }
            }
        }
    }

    companion object {
        private val log = LoggerFactory.getLogger(PolicyService::class.java)

        /** The policy in force (its signature was checked when it was published). */
        fun current(c: Connection): OrgPolicy =
            c.prepareStatement("SELECT statement FROM org_policy WHERE id = 1").use { ps ->
                ps.executeQuery().use { rs -> if (rs.next()) runCatching { OrgPolicy.parse(rs.getString(1)).first }.getOrNull() else null }
            } ?: OrgPolicy.DEFAULT

        /**
         * Sensitive actions (task changes, approvals, group changes) need a device that passed
         * attestation in the last 24 hours. "enforce" refuses; "report" allows and logs it.
         */
        fun requireAttestedDevice(c: Connection, certSha256: String?, me: UserDto, action: String) {
            val policy = current(c)
            val ok = certSha256 != null && c.prepareStatement(
                "SELECT coalesce(attest_ok, false) AND attest_at > now() - interval '24 hours' FROM devices WHERE cert_sha256 = ?",
            ).use { ps -> ps.setString(1, certSha256); ps.executeQuery().use { rs -> rs.next() && rs.getBoolean(1) } }
            if (ok) return
            if (policy.attestation == OrgPolicy.ENFORCE) {
                throw ApiException.forbidden("device_not_attested",
                    "Policy requires a device that passed the security check in the last 24 hours. Open Security status and run the device check.")
            }
            AuditLog.append(c, UUID.fromString(me.id), "would_have_blocked_unattested_device", action)
            log.info("Report-only: {} would have been blocked (device not attested)", me.email)
        }
    }
}
