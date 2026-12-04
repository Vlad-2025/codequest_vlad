package dev.securetasks.server

import dev.securetasks.shared.EnrollFinishRequest
import dev.securetasks.shared.EnrollFinishResponse
import dev.securetasks.shared.EnrollStartRequest
import dev.securetasks.shared.EnrollStartResponse
import dev.securetasks.shared.LoginResponse
import dev.securetasks.shared.Protocol
import dev.securetasks.shared.UserDto
import io.ktor.http.HttpStatusCode
import org.slf4j.LoggerFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.sql.Connection
import java.sql.Timestamp
import java.util.Base64
import java.util.UUID
import javax.sql.DataSource

/** An error the client should see: HTTP status + stable code + human sentence. */
class ApiException(val status: HttpStatusCode, val code: String, override val message: String) : RuntimeException(message) {
    companion object {
        fun badRequest(code: String, message: String) = ApiException(HttpStatusCode.BadRequest, code, message)
        fun unauthorized(code: String, message: String) = ApiException(HttpStatusCode.Unauthorized, code, message)
        fun forbidden(code: String, message: String) = ApiException(HttpStatusCode.Forbidden, code, message)
    }
}

/**
 * Accounts, phones and sessions.
 *
 * Creating an account (or moving it to a new phone) takes two steps:
 *   1. start:  email + password (+ setup code for the first admin) + the phone's certificate request
 *              -> a 6-digit code is emailed
 *   2. finish: the code -> the server signs the phone's certificate and links it to the account
 * One phone per account (multi-device is a production-path item): a new phone replaces the old one.
 *
 * Signing in: the phone presents its certificate (mutual TLS) + the password -> a 12-hour session
 * token that only works together with that same certificate.
 */
class Accounts(private val ds: DataSource, private val ca: DeviceCa, private val mailer: Mailer) {

    private val log = LoggerFactory.getLogger(Accounts::class.java)
    private val random = SecureRandom()

    private class UserRow(
        val id: UUID, val email: String, val role: String, val passwordHash: String,
        val membership: String = "pending", val identityKey: ByteArray? = null,
    )

    // ------------------------------------------------------------ enrollment

    fun start(req: EnrollStartRequest): EnrollStartResponse {
        val email = normaliseEmail(req.email)
        if (req.password.length < Protocol.MIN_PASSWORD_LENGTH || req.password.length > 200) {
            throw ApiException.badRequest("weak_password", "Password must be at least ${Protocol.MIN_PASSWORD_LENGTH} characters.")
        }
        ca.checkCsr(req.csrPem)

        val id = UUID.randomUUID()
        val code = (0 until 6).joinToString("") { random.nextInt(10).toString() }

        val mode = ds.tx { c ->
            val existing = findUserByEmail(c, email)
            val passwordHash: String
            var claimsAdmin = false
            val mode: String
            if (existing != null) {
                // Moving an existing account to this phone: the password must be right.
                if (!Passwords.verify(req.password, existing.passwordHash)) {
                    throw ApiException.unauthorized("bad_credentials", "Wrong email or password.")
                }
                passwordHash = existing.passwordHash
                mode = "reenroll"
            } else {
                if (!SetupCode.isAdminClaimed(c)) {
                    val setup = req.setupCode?.takeIf { it.isNotBlank() }
                        ?: throw ApiException.forbidden(
                            "setup_required",
                            "This server has no admin yet. The first account needs the one-time setup code.",
                        )
                    if (!SetupCode.matches(c, setup)) throw ApiException.forbidden("bad_setup_code", "Wrong setup code.")
                    claimsAdmin = true
                } else if (!Org.hasPendingInvite(c, email)) {
                    // Once an admin exists, nobody joins without an invite.
                    throw ApiException.forbidden("invite_required", "This server is invite-only. Ask someone in your company to invite $email.")
                }
                passwordHash = Passwords.hash(req.password)
                mode = "register"
            }
            c.prepareStatement("DELETE FROM enrollments WHERE email = ?").use { it.setString(1, email); it.executeUpdate() }
            c.prepareStatement(
                """
                INSERT INTO enrollments (id, email, password_hash, user_id, claims_admin, csr_pem, code_hash, invite_token_hash, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, now() + interval '10 minutes')
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, id)
                ps.setString(2, email)
                ps.setString(3, passwordHash)
                ps.setObject(4, existing?.id)
                ps.setBoolean(5, claimsAdmin)
                ps.setString(6, req.csrPem)
                ps.setBytes(7, codeHash(id, code))
                ps.setBytes(8, req.inviteToken?.takeIf { it.isNotBlank() }?.let { sha256(it) })
                ps.executeUpdate()
            }
            mode
        }

        try {
            mailer.send(
                to = email,
                subject = "Your SecureTasks verification code: $code",
                body = "Your verification code is $code\n\nIt expires in 10 minutes. If you didn't ask for it, ignore this email.\n",
            )
        } catch (e: Exception) {
            log.error("Could not send verification email", e)
            throw ApiException(HttpStatusCode.ServiceUnavailable, "email_failed", "The server couldn't send the email. Try again later.")
        }
        return EnrollStartResponse(id.toString(), mode)
    }

    fun finish(req: EnrollFinishRequest): EnrollFinishResponse {
        val id = runCatching { UUID.fromString(req.enrollmentId) }.getOrNull()
            ?: throw ApiException.badRequest("enrollment_not_found", "Start again.")
        var failure: ApiException? = null

        val result = ds.tx<EnrollFinishResponse?> { c ->
            class Pending(val email: String, val passwordHash: String, val userId: UUID?, val claimsAdmin: Boolean,
                          val csrPem: String, val codeHash: ByteArray, val attempts: Int, val expired: Boolean,
                          val inviteTokenHash: ByteArray?)

            val p = c.prepareStatement(
                """
                SELECT email, password_hash, user_id, claims_admin, csr_pem, code_hash, attempts, expires_at < now(), invite_token_hash
                FROM enrollments WHERE id = ? FOR UPDATE
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, id)
                ps.executeQuery().use { rs ->
                    if (!rs.next()) null
                    else Pending(rs.getString(1), rs.getString(2), rs.getObject(3, UUID::class.java), rs.getBoolean(4),
                        rs.getString(5), rs.getBytes(6), rs.getInt(7), rs.getBoolean(8), rs.getBytes(9))
                }
            } ?: throw ApiException.badRequest("enrollment_not_found", "This code request is no longer valid. Start again.")

            fun deleteEnrollment() = c.prepareStatement("DELETE FROM enrollments WHERE id = ?").use { it.setObject(1, id); it.executeUpdate() }

            // Failures below are committed (attempt counter, deletion), then thrown after the transaction.
            if (p.expired) {
                deleteEnrollment()
                failure = ApiException.badRequest("code_expired", "The code expired. Start again.")
                return@tx null
            }
            if (!MessageDigest.isEqual(codeHash(id, req.code.trim()), p.codeHash)) {
                if (p.attempts + 1 >= MAX_CODE_ATTEMPTS) {
                    deleteEnrollment()
                    failure = ApiException(HttpStatusCode.TooManyRequests, "too_many_attempts", "Too many wrong codes. Start again.")
                } else {
                    c.prepareStatement("UPDATE enrollments SET attempts = attempts + 1 WHERE id = ?").use { it.setObject(1, id); it.executeUpdate() }
                    failure = ApiException.badRequest("wrong_code", "Wrong code. ${MAX_CODE_ATTEMPTS - p.attempts - 1} tries left.")
                }
                return@tx null
            }

            // Code is right: create the account if new, then register this phone.
            val user: UserRow = if (p.userId != null) {
                findUserById(c, p.userId) ?: throw ApiException.badRequest("enrollment_not_found", "Start again.")
            } else {
                if (findUserByEmail(c, p.email) != null) {
                    throw ApiException(HttpStatusCode.Conflict, "email_taken", "An account with this email already exists.")
                }
                val role = if (p.claimsAdmin) {
                    if (!SetupCode.consume(c)) throw ApiException.forbidden("setup_used", "The setup code was already used.")
                    "admin"
                } else "member"
                val newId = UUID.randomUUID()
                c.prepareStatement("INSERT INTO users (id, email, password_hash, role) VALUES (?, ?, ?, ?)").use { ps ->
                    ps.setObject(1, newId); ps.setString(2, p.email); ps.setString(3, p.passwordHash); ps.setString(4, role)
                    ps.executeUpdate()
                }
                UserRow(newId, p.email, role, p.passwordHash)
            }

            // One phone per account: the previous phone stops working, its sessions end.
            c.prepareStatement("UPDATE devices SET revoked_at = now() WHERE user_id = ? AND revoked_at IS NULL").use {
                it.setObject(1, user.id); it.executeUpdate()
            }
            c.prepareStatement("DELETE FROM sessions WHERE user_id = ?").use { it.setObject(1, user.id); it.executeUpdate() }

            if (p.userId != null) {
                // New phone = new signing key. Members must be approved again; the admin stays the root
                // (but every phone will notice the admin key changed: see README).
                c.prepareStatement(
                    "UPDATE users SET identity_key = NULL, enc_key = NULL, enc_key_sig = NULL, membership = CASE WHEN role = 'admin' THEN membership ELSE 'pending' END WHERE id = ?",
                ).use { it.setObject(1, user.id); it.executeUpdate() }
                c.prepareStatement("DELETE FROM membership_certs WHERE subject_id = ? AND ? <> 'admin'").use {
                    it.setObject(1, user.id); it.setString(2, user.role); it.executeUpdate()
                }
            }

            // Registered through an invite link: using the link means yes, so accept that invite now.
            p.inviteTokenHash?.let { tokenHash ->
                try {
                    Org.acceptByTokenHash(c, tokenHash, user.email, user.id)
                } catch (e: ApiException) {
                    log.info("Invite from link not accepted automatically: {}", e.message)
                }
            }

            val issued = ca.issue(p.csrPem)
            c.prepareStatement("INSERT INTO devices (cert_sha256, user_id, subject, not_after) VALUES (?, ?, ?, ?)").use { ps ->
                ps.setString(1, issued.sha256Hex); ps.setObject(2, user.id); ps.setString(3, issued.subject)
                ps.setTimestamp(4, Timestamp.from(issued.notAfter))
                ps.executeUpdate()
            }
            deleteEnrollment()
            val what = when {
                p.userId != null -> "account_moved_to_new_phone"
                user.role == "admin" -> "admin_created_with_setup_code"
                else -> "account_created"
            }
            AuditLog.append(c, user.id, what, user.email)
            log.info("Device {} registered for user {} ({})", issued.sha256Hex.take(16), user.id, user.role)
            EnrollFinishResponse(issued.chainPem, user.toDto())
        }
        failure?.let { throw it }
        return result ?: throw IllegalStateException("enrollment finished without result")
    }

    // ------------------------------------------------------------ sessions

    fun login(certSha256: String?, password: String): LoginResponse {
        val fp = certSha256 ?: throw ApiException.unauthorized("no_client_certificate", "This phone has no certificate yet.")
        var failure: ApiException? = null

        val result = ds.tx<LoginResponse?> { c ->
            data class Row(val user: UserRow, val failed: Int, val locked: Boolean)
            val row = c.prepareStatement(
                """
                SELECT u.id, u.email, u.role, u.password_hash, u.membership, u.identity_key,
                       u.failed_logins, coalesce(u.locked_until > now(), false)
                FROM devices d JOIN users u ON u.id = d.user_id
                WHERE d.cert_sha256 = ? AND d.revoked_at IS NULL AND d.not_after > now()
                FOR UPDATE OF u
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, fp)
                ps.executeQuery().use { rs ->
                    if (!rs.next()) null
                    else Row(userRow(rs), rs.getInt(7), rs.getBoolean(8))
                }
            } ?: throw ApiException.unauthorized("unknown_device", "This phone isn't registered to an account. Create an account or move yours to this phone.")

            if (row.locked) throw ApiException(HttpStatusCode.TooManyRequests, "locked", "Too many wrong passwords. Try again in 15 minutes.")

            if (!Passwords.verify(password, row.user.passwordHash)) {
                val failed = row.failed + 1
                c.prepareStatement(
                    if (failed >= MAX_LOGIN_FAILURES) "UPDATE users SET failed_logins = 0, locked_until = now() + interval '15 minutes' WHERE id = ?"
                    else "UPDATE users SET failed_logins = failed_logins + 1 WHERE id = ?",
                ).use { it.setObject(1, row.user.id); it.executeUpdate() }
                AuditLog.append(c, row.user.id, if (failed >= MAX_LOGIN_FAILURES) "login_failed_locked" else "login_failed", fp.take(16))
                failure = ApiException.unauthorized("bad_credentials", "Wrong password.")
                return@tx null
            }

            c.prepareStatement("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?").use {
                it.setObject(1, row.user.id); it.executeUpdate()
            }
            val token = ByteArray(32).also { random.nextBytes(it) }.let { Base64.getUrlEncoder().withoutPadding().encodeToString(it) }
            val expiresAt = System.currentTimeMillis() + SESSION_HOURS * 3_600_000L
            c.prepareStatement("INSERT INTO sessions (token_hash, user_id, cert_sha256, expires_at) VALUES (?, ?, ?, ?)").use { ps ->
                ps.setBytes(1, sha256(token)); ps.setObject(2, row.user.id); ps.setString(3, fp)
                ps.setTimestamp(4, Timestamp(expiresAt))
                ps.executeUpdate()
            }
            AuditLog.append(c, row.user.id, "login", fp.take(16))
            LoginResponse(token, expiresAt, row.user.toDto())
        }
        failure?.let { throw it }
        return result ?: throw IllegalStateException("login finished without result")
    }

    /** The signed-in user, only if the token AND the certificate on this connection belong together. */
    fun sessionUser(certSha256: String?, token: String?): UserDto {
        if (certSha256 == null || token == null) throw ApiException.unauthorized("not_signed_in", "Please sign in.")
        return ds.connection.use { c ->
            c.prepareStatement(
                """
                SELECT u.id, u.email, u.role, u.password_hash, u.membership, u.identity_key
                FROM sessions s
                JOIN devices d ON d.cert_sha256 = s.cert_sha256
                JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = ? AND s.cert_sha256 = ? AND s.expires_at > now()
                  AND d.revoked_at IS NULL AND d.not_after > now()
                """.trimIndent(),
            ).use { ps ->
                ps.setBytes(1, sha256(token)); ps.setString(2, certSha256)
                ps.executeQuery().use { rs ->
                    if (!rs.next()) throw ApiException.unauthorized("not_signed_in", "Your session ended. Please sign in again.")
                    userRow(rs).toDto()
                }
            }
        }
    }

    fun logout(token: String?) {
        if (token == null) return
        ds.connection.use { c ->
            c.prepareStatement("DELETE FROM sessions WHERE token_hash = ?").use { it.setBytes(1, sha256(token)); it.executeUpdate() }
        }
    }

    // ------------------------------------------------------------ helpers

    private fun findUserByEmail(c: Connection, email: String): UserRow? =
        c.prepareStatement("SELECT id, email, role, password_hash, membership, identity_key FROM users WHERE email = ?").use { ps ->
            ps.setString(1, email)
            ps.executeQuery().use { rs -> if (rs.next()) userRow(rs) else null }
        }

    private fun findUserById(c: Connection, id: UUID): UserRow? =
        c.prepareStatement("SELECT id, email, role, password_hash, membership, identity_key FROM users WHERE id = ?").use { ps ->
            ps.setObject(1, id)
            ps.executeQuery().use { rs -> if (rs.next()) userRow(rs) else null }
        }

    /** Columns: id, email, role, password_hash, membership, identity_key. */
    private fun userRow(rs: java.sql.ResultSet) = UserRow(
        rs.getObject(1, UUID::class.java), rs.getString(2), rs.getString(3), rs.getString(4), rs.getString(5), rs.getBytes(6),
    )

    private fun UserRow.toDto() = UserDto(id.toString(), email, role, membership, identityKey?.let { Base64.getEncoder().encodeToString(it) })

    private fun codeHash(id: UUID, code: String) = sha256("$id:$code")

    private fun sha256(s: String): ByteArray = MessageDigest.getInstance("SHA-256").digest(s.toByteArray(Charsets.UTF_8))

    private companion object {
        const val MAX_CODE_ATTEMPTS = 5
        const val MAX_LOGIN_FAILURES = 5
        const val SESSION_HOURS = 12
    }
}
