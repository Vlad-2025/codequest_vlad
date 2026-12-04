package dev.securetasks.shared

import kotlinx.serialization.Serializable
import java.security.MessageDigest

/**
 * Hash-chained audit logs (server and phone use the same rules).
 *
 * Each entry's hash covers its own fields AND the previous entry's hash, so changing, removing or
 * reordering any entry breaks every hash after it. The server also signs the latest hash every few
 * entries, so even rewriting the whole chain is detectable by anyone holding an older signed head.
 */
object Audit {
    const val GENESIS = "0"

    fun entryHash(prevHash: String, seq: Long, atMillis: Long, actor: String, action: String, target: String, statementHash: String): String {
        val line = listOf("audit-v1", prevHash, seq, atMillis, actor, action, target, statementHash).joinToString("|")
        return MessageDigest.getInstance("SHA-256").digest(line.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
    }

    /** Text the server signs for a chain head. */
    fun headStatement(seq: Long, entryHash: String, atMillis: Long) = "audit-head-v1|$seq|$entryHash|$atMillis"

    /** Checks links and hashes. Returns null if intact, otherwise where it breaks. */
    fun verifyChain(entries: List<AuditEntryDto>): String? {
        var prev: String? = null
        for (e in entries.sortedBy { it.seq }) {
            if (prev != null && e.prevHash != prev) return "link broken at entry ${e.seq}"
            val expected = entryHash(e.prevHash, e.seq, e.atMillis, e.actor, e.action, e.target, e.statementHash)
            if (expected != e.entryHash) return "entry ${e.seq} was altered"
            prev = e.entryHash
        }
        return null
    }
}

@Serializable
data class AuditEntryDto(
    val seq: Long,
    val atMillis: Long,
    /** user id, or "-" for the server itself */
    val actor: String,
    val action: String,
    /** what it was about: a task id, an email, ... */
    val target: String,
    /** hash of the signed statement behind this entry, or "-" */
    val statementHash: String,
    val prevHash: String,
    val entryHash: String,
)

@Serializable
data class AuditHeadDto(val seq: Long, val entryHash: String, val atMillis: Long, val signature: String)

@Serializable
data class AuditResponse(
    val entries: List<AuditEntryDto>,
    val heads: List<AuditHeadDto>,
    /** base64 DER public key the server signs heads with */
    val serverKey: String,
)
