package dev.securetasks.server

import org.slf4j.LoggerFactory
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import java.security.SecureRandom
import java.sql.Connection
import javax.sql.DataSource

/**
 * One-time setup code that lets the first account become admin.
 *
 * - Generated on first start; only its SHA-256 hash goes into the database.
 * - The plaintext goes to a file readable only by the server's own user inside the container,
 *   not to the logs (logs often end up in monitoring tools).
 * - Used once, when the first account is created; the file is deleted on the next start.
 */
object SetupCode {
    private val log = LoggerFactory.getLogger(SetupCode::class.java)
    private const val FILE_NAME = "setup-code.txt"

    // Crockford base32: no I, L, O, U, so the code is easy to read aloud and type.
    private const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    private const val LENGTH = 25 // 25 x 5 bits = 125 bits of entropy

    private val random = SecureRandom()

    fun ensure(ds: DataSource, dataDir: Path) {
        val file = dataDir.resolve(FILE_NAME)
        ds.tx { c ->
            c.createStatement().use { it.execute("LOCK TABLE bootstrap IN EXCLUSIVE MODE") }
            var exists = false
            var used = false
            c.prepareStatement("SELECT used_at FROM bootstrap WHERE id = 1").use { ps ->
                ps.executeQuery().use { rs ->
                    if (rs.next()) {
                        exists = true
                        used = rs.getTimestamp(1) != null
                    }
                }
            }
            when {
                used -> {
                    Files.deleteIfExists(file)
                    log.info("Admin already claimed; setup code is disabled.")
                }
                exists && Files.exists(file) -> {
                    log.info("An unused setup code is waiting. Read it with: docker compose exec api cat {}", file)
                }
                else -> {
                    // First start, or the file was lost before anyone used the code: issue a new one.
                    val code = generate()
                    c.prepareStatement(
                        """
                        INSERT INTO bootstrap (id, setup_code_hash) VALUES (1, ?)
                        ON CONFLICT (id) DO UPDATE SET setup_code_hash = EXCLUDED.setup_code_hash, created_at = now()
                        """.trimIndent(),
                    ).use { ps ->
                        ps.setBytes(1, hash(code))
                        ps.executeUpdate()
                    }
                    writeOwnerOnly(file, code)
                    log.warn("New one-time setup code issued. Read it with: docker compose exec api cat {}", file)
                }
            }
        }
    }

    fun isAdminClaimed(ds: DataSource): Boolean = ds.connection.use { isAdminClaimed(it) }

    fun isAdminClaimed(c: Connection): Boolean =
        c.prepareStatement("SELECT used_at IS NOT NULL FROM bootstrap WHERE id = 1").use { ps ->
            ps.executeQuery().use { rs -> rs.next() && rs.getBoolean(1) }
        }

    /** True if [code] is the current, unused setup code. Constant-time comparison. */
    fun matches(c: Connection, code: String): Boolean =
        c.prepareStatement("SELECT setup_code_hash FROM bootstrap WHERE id = 1 AND used_at IS NULL").use { ps ->
            ps.executeQuery().use { rs -> rs.next() && MessageDigest.isEqual(rs.getBytes(1), hash(code)) }
        }

    /** Marks the code used. Returns false if someone else used it first. */
    fun consume(c: Connection): Boolean =
        c.prepareStatement("UPDATE bootstrap SET used_at = now() WHERE id = 1 AND used_at IS NULL").use {
            it.executeUpdate() == 1
        }

    fun hash(code: String): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(normalise(code).toByteArray(Charsets.US_ASCII))

    private fun normalise(code: String) = code.uppercase().filter { it.isLetterOrDigit() }

    private fun generate(): String =
        (1..LENGTH).map { ALPHABET[random.nextInt(ALPHABET.length)] }
            .chunked(5) { it.joinToString("") }
            .joinToString("-")

    private fun writeOwnerOnly(target: Path, content: String) {
        val tmp = Files.createTempFile(
            target.parent, "setup", ".tmp",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")),
        )
        Files.writeString(tmp, content + "\n")
        Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
    }
}
