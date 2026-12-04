package dev.securetasks.shared

import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

/**
 * Signed memberships. A newcomer becomes a full member only when someone already trusted
 * (normally the person who invited them) signs a statement with their phone's signing key:
 *
 *   "I, <issuer>, confirm that <subject> (<email>) on <server> uses the signing key with hash <h>."
 *
 * Every phone checks these signatures itself, all the way up to the admin, so the server can't
 * secretly add a member or swap someone's key: it would need a signature it can't make.
 *
 * Signatures: ECDSA P-256 with SHA-256 (keys in the phone's secure hardware, fingerprint per use).
 * Post-quantum hybrid signatures arrive with signed task actions (milestone 4).
 */
object Membership {
    const val PENDING = "pending"
    const val CERTIFIED = "certified"
    private const val HEADER = "securetasks-membership-v1"

    data class Statement(
        val server: String,
        val subjectId: String,
        val subjectEmail: String,
        /** SHA-256 (hex) of the subject's signing public key, DER encoded. */
        val subjectKeySha256: String,
        val issuerId: String,
        val issuedAtMillis: Long,
    ) {
        /** Exact bytes that get signed: one field per line, fixed order, no ambiguity. */
        fun encode(): String = listOf(
            HEADER,
            "server=$server",
            "subject=$subjectId",
            "email=$subjectEmail",
            "key=$subjectKeySha256",
            "issuer=$issuerId",
            "issued=$issuedAtMillis",
        ).joinToString("\n")
    }

    fun parse(text: String): Statement {
        val lines = text.split("\n")
        require(lines.size == 7 && lines[0] == HEADER) { "Not a membership statement" }
        fun field(i: Int, name: String): String {
            require(lines[i].startsWith("$name=")) { "Statement field $name missing" }
            return lines[i].removePrefix("$name=")
        }
        val s = Statement(
            server = field(1, "server"),
            subjectId = field(2, "subject"),
            subjectEmail = field(3, "email"),
            subjectKeySha256 = field(4, "key"),
            issuerId = field(5, "issuer"),
            issuedAtMillis = field(6, "issued").toLong(),
        )
        require(s.encode() == text) { "Statement is not in canonical form" }
        return s
    }

    fun keySha256(publicKeyBase64: String): String =
        MessageDigest.getInstance("SHA-256").digest(Base64.getDecoder().decode(publicKeyBase64))
            .joinToString("") { "%02x".format(it) }

    /** Short code two people can read to each other to be sure they see the same key. */
    fun safetyCode(publicKeyBase64: String): String =
        keySha256(publicKeyBase64).take(16).uppercase().chunked(4).joinToString(" ")

    /** ECDSA P-256 / SHA-256 signature check, using only standard Java APIs (works on Android too). */
    fun verify(publicKeyBase64: String, statement: String, signatureBase64: String): Boolean = runCatching {
        val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(publicKeyBase64)))
        Signature.getInstance("SHA256withECDSA").run {
            initVerify(key)
            update(statement.toByteArray(Charsets.UTF_8))
            verify(Base64.getDecoder().decode(signatureBase64))
        }
    }.getOrDefault(false)

    sealed class Verdict {
        /** chain: issuer emails from the direct approver up to the admin. */
        data class Verified(val chain: List<String>) : Verdict()
        data object Pending : Verdict()
        data class Unproven(val reason: String) : Verdict()
    }

    /**
     * Checks one person's membership by walking the approval chain up to the admin.
     * [trustedAdminKeySha256] is the admin key this phone remembered the first time it saw it.
     */
    fun check(
        personId: String,
        people: Map<String, PersonDto>,
        server: String,
        trustedAdminKeySha256: String?,
        depth: Int = 0,
    ): Verdict {
        val p = people[personId] ?: return Verdict.Unproven("unknown person")
        if (depth > 10) return Verdict.Unproven("approval chain too long or circular")
        val key = p.identityKey ?: return if (p.membership == PENDING) Verdict.Pending else Verdict.Unproven("no signing key")

        if (p.role == "admin") {
            return when {
                trustedAdminKeySha256 == null -> Verdict.Unproven("admin key not known yet")
                keySha256(key) == trustedAdminKeySha256 -> Verdict.Verified(emptyList())
                else -> Verdict.Unproven("admin key CHANGED since this phone first saw it")
            }
        }
        if (p.membership == PENDING && p.certificate == null) return Verdict.Pending
        val cert = p.certificate ?: return Verdict.Unproven("server says member, but there is no signed approval")

        val st = runCatching { parse(cert.statement) }.getOrNull() ?: return Verdict.Unproven("malformed approval")
        if (st.server != server) return Verdict.Unproven("approval is for another server")
        if (st.subjectId != p.id || st.subjectEmail != p.email) return Verdict.Unproven("approval is for someone else")
        if (st.subjectKeySha256 != keySha256(key)) return Verdict.Unproven("signing key differs from the approved one")
        if (st.issuerId != cert.issuerId) return Verdict.Unproven("approval issuer mismatch")

        val issuer = people[st.issuerId] ?: return Verdict.Unproven("approver unknown")
        val issuerKey = issuer.identityKey ?: return Verdict.Unproven("approver has no signing key")
        if (!verify(issuerKey, cert.statement, cert.signature)) return Verdict.Unproven("approval signature INVALID")

        return when (val up = check(issuer.id, people, server, trustedAdminKeySha256, depth + 1)) {
            is Verdict.Verified -> Verdict.Verified(listOf(issuer.email) + up.chain)
            Verdict.Pending -> Verdict.Unproven("approver ${issuer.email} isn't approved yet")
            is Verdict.Unproven -> Verdict.Unproven("approver ${issuer.email}: ${up.reason}")
        }
    }
}
