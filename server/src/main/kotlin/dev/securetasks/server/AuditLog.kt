package dev.securetasks.server

import dev.securetasks.shared.Audit
import dev.securetasks.shared.AuditEntryDto
import dev.securetasks.shared.AuditHeadDto
import dev.securetasks.shared.AuditResponse
import dev.securetasks.shared.UserDto
import org.slf4j.LoggerFactory
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.sql.Connection
import java.util.Base64
import java.util.UUID
import javax.sql.DataSource

/**
 * The server's audit log: append-only (enforced by the database), hash-chained, and with the latest
 * hash signed every [HEAD_EVERY] entries by a key that only this server holds (/data/audit-key).
 *
 * append() is called INSIDE the transaction of the action it records, so an action and its audit
 * entry are saved together or not at all.
 */
object AuditLog {
    private val log = LoggerFactory.getLogger(AuditLog::class.java)
    private const val HEAD_EVERY = 10
    private const val LOCK_ID = 4242L

    private lateinit var keys: KeyPair
    val publicKeyBase64: String get() = Base64.getEncoder().encodeToString(keys.public.encoded)

    /** Loads or creates the audit signing key (EC P-256) in the data volume. */
    fun init(dataDir: Path) {
        val file = dataDir.resolve("audit-key")
        keys = if (Files.exists(file)) {
            val (priv, pub) = Files.readString(file).trim().split(":").map { Base64.getDecoder().decode(it) }
            val kf = KeyFactory.getInstance("EC")
            KeyPair(kf.generatePublic(X509EncodedKeySpec(pub)), kf.generatePrivate(PKCS8EncodedKeySpec(priv)))
        } else {
            val kp = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
            val b64 = Base64.getEncoder()
            val tmp = Files.createTempFile(dataDir, "audit", ".tmp",
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
            Files.writeString(tmp, b64.encodeToString(kp.private.encoded) + ":" + b64.encodeToString(kp.public.encoded))
            Files.move(tmp, file)
            log.info("Created the audit signing key")
            kp
        }
    }

    /** Appends one entry to the chain (call inside the action's own transaction). */
    fun append(c: Connection, actor: UUID?, action: String, target: String, statementHash: String? = null) {
        // One writer at a time, so every entry links to the true previous one.
        c.prepareStatement("SELECT pg_advisory_xact_lock(?)").use { it.setLong(1, LOCK_ID); it.executeQuery().close() }
        val (lastSeq, lastHash) = c.prepareStatement("SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").use { ps ->
            ps.executeQuery().use { rs -> if (rs.next()) rs.getLong(1) to rs.getString(2) else 0L to Audit.GENESIS }
        }
        val seq = lastSeq + 1
        val at = System.currentTimeMillis()
        val who = actor?.toString() ?: "-"
        val st = statementHash ?: "-"
        val hash = Audit.entryHash(lastHash, seq, at, who, action, target, st)
        c.prepareStatement(
            "INSERT INTO audit_log (seq, at_millis, actor, action, target, statement_hash, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ).use { ps ->
            ps.setLong(1, seq); ps.setLong(2, at); ps.setString(3, who); ps.setString(4, action); ps.setString(5, target)
            ps.setString(6, st); ps.setString(7, lastHash); ps.setString(8, hash)
            ps.executeUpdate()
        }
        if (seq % HEAD_EVERY == 0L) {
            val sig = Signature.getInstance("SHA256withECDSA").run {
                initSign(keys.private); update(Audit.headStatement(seq, hash, at).toByteArray()); sign()
            }
            c.prepareStatement("INSERT INTO audit_heads (seq, entry_hash, at_millis, signature) VALUES (?, ?, ?, ?)").use { ps ->
                ps.setLong(1, seq); ps.setString(2, hash); ps.setLong(3, at); ps.setBytes(4, sig); ps.executeUpdate()
            }
        }
    }

    /** True if [signature] is this server's signature on that chain head. */
    fun verifyHead(seq: Long, entryHash: String, atMillis: Long, signature: ByteArray): Boolean = runCatching {
        Signature.getInstance("SHA256withECDSA").run {
            initVerify(keys.public); update(Audit.headStatement(seq, entryHash, atMillis).toByteArray()); verify(signature)
        }
    }.getOrDefault(false)

    /** Convenience when there is no surrounding transaction. */
    fun append(ds: DataSource, actor: UUID?, action: String, target: String, statementHash: String? = null) =
        ds.tx { append(it, actor, action, target, statementHash) }

    /** My own entries (for comparing with the log on my phone). */
    fun mine(ds: DataSource, me: UserDto): AuditResponse = ds.connection.use { c ->
        AuditResponse(query(c, "WHERE actor = ?", me.id), heads(c), publicKeyBase64)
    }

    /** The whole chain, for the admin's integrity check (metadata only: no task content is in here). */
    fun chain(ds: DataSource, me: UserDto): AuditResponse {
        if (me.role != "admin") throw ApiException.forbidden("admin_only", "Only the admin can check the full server log.")
        return ds.connection.use { c -> AuditResponse(query(c, "", null), heads(c), publicKeyBase64) }
    }

    private fun query(c: Connection, where: String, arg: String?): List<AuditEntryDto> =
        c.prepareStatement(
            "SELECT seq, at_millis, actor, action, target, statement_hash, prev_hash, entry_hash FROM audit_log $where ORDER BY seq LIMIT 5000",
        ).use { ps ->
            if (arg != null) ps.setString(1, arg)
            ps.executeQuery().use { rs ->
                val out = ArrayList<AuditEntryDto>()
                while (rs.next()) out += AuditEntryDto(rs.getLong(1), rs.getLong(2), rs.getString(3), rs.getString(4),
                    rs.getString(5), rs.getString(6), rs.getString(7), rs.getString(8))
                out
            }
        }

    private fun heads(c: Connection): List<AuditHeadDto> =
        c.prepareStatement("SELECT seq, entry_hash, at_millis, signature FROM audit_heads ORDER BY seq").use { ps ->
            ps.executeQuery().use { rs ->
                val out = ArrayList<AuditHeadDto>()
                while (rs.next()) out += AuditHeadDto(rs.getLong(1), rs.getString(2), rs.getLong(3), Base64.getEncoder().encodeToString(rs.getBytes(4)))
                out
            }
        }
}
