package dev.securetasks.server

import dev.securetasks.shared.AttestationReportDto
import dev.securetasks.shared.ChallengeDto
import dev.securetasks.shared.CheckDto
import dev.securetasks.shared.UserDto
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import org.bouncycastle.asn1.ASN1Boolean
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1Enumerated
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1Set
import org.bouncycastle.asn1.ASN1TaggedObject
import org.slf4j.LoggerFactory
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Duration
import java.util.Base64
import java.util.UUID
import javax.sql.DataSource

/**
 * Android Key Attestation, checked on the server.
 *
 * The phone creates a throw-away key in its Keystore with our one-time challenge; the Keystore
 * returns a certificate chain signed by Google's attestation root that describes the device:
 * hardware security level, verified boot, bootloader lock, patch level, and which app asked.
 * We check: chain → Google root (downloaded from Google by dev-up.sh), nothing revoked (Google's
 * status list), our challenge, hardware-backed, verified boot + locked bootloader, patch level,
 * package name, and (once pinned in the policy) the app's signing digest.
 */
class Attestation(private val ds: DataSource, rootsFile: Path?) {

    private val log = LoggerFactory.getLogger(Attestation::class.java)
    private val random = SecureRandom()
    private val http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()

    /** Public keys of Google's attestation roots. */
    private val rootKeys: List<ByteArray> = runCatching {
        val text = Files.readString(rootsFile!!)
        Regex("-----BEGIN CERTIFICATE-----[\\s\\S]*?-----END CERTIFICATE-----")
            .findAll(text.replace("\\n", "\n"))
            .map { m ->
                (CertificateFactory.getInstance("X.509").generateCertificate(m.value.byteInputStream()) as X509Certificate).publicKey.encoded
            }.toList()
    }.getOrElse {
        log.warn("No attestation roots loaded ({}): device checks will fail. Run infra/scripts/dev-up.sh with internet.", it.message)
        emptyList()
    }

    init {
        log.info("Loaded {} Google attestation root(s)", rootKeys.size)
    }

    fun challenge(me: UserDto): ChallengeDto {
        val ch = ByteArray(32).also { random.nextBytes(it) }
        ds.tx { c ->
            c.prepareStatement("DELETE FROM attestation_challenges WHERE expires_at < now()").use { it.executeUpdate() }
            c.prepareStatement("INSERT INTO attestation_challenges (challenge, user_id, expires_at) VALUES (?, ?, now() + interval '5 minutes')").use { ps ->
                ps.setBytes(1, ch); ps.setObject(2, UUID.fromString(me.id)); ps.executeUpdate()
            }
        }
        return ChallengeDto(Base64.getEncoder().encodeToString(ch))
    }

    fun verify(me: UserDto, certSha256: String?, chainPem: List<String>): AttestationReportDto {
        val fp = certSha256 ?: throw ApiException.unauthorized("no_client_certificate", "No client certificate on this connection.")
        val policy = ds.connection.use { PolicyService.current(it) }
        val checks = ArrayList<CheckDto>()
        fun check(name: String, ok: Boolean, detail: String) { checks += CheckDto(name, ok, detail) }
        var appDigest: String? = null

        try {
            val cf = CertificateFactory.getInstance("X.509")
            val chain = chainPem.map { cf.generateCertificate(it.byteInputStream()) as X509Certificate }
            require(chain.size >= 2) { "chain too short" }

            // 1. Every certificate signed by the next one, the last one by a Google root key.
            val linked = chain.zipWithNext().all { (child, parent) -> runCatching { child.verify(parent.publicKey) }.isSuccess }
            val root = chain.last()
            val rootOk = rootKeys.any { it.contentEquals(root.publicKey.encoded) } && runCatching { root.verify(root.publicKey) }.isSuccess
            check("Chain to Google's attestation root", linked && rootOk,
                if (rootKeys.isEmpty()) "no Google roots loaded on the server" else if (!linked) "a certificate isn't signed by the next" else if (!rootOk) "unknown root" else "${chain.size} certificates")

            // 2. Revocation (Google's status list). If unreachable, say so rather than pretend.
            val revoked = runCatching { revokedSerials() }
            revoked.onSuccess { list ->
                val hit = chain.firstOrNull { it.serialNumber.toString(16).lowercase() in list }
                check("Not revoked", hit == null, if (hit == null) "checked against Google's status list" else "certificate ${hit.serialNumber.toString(16)} is revoked")
            }.onFailure { check("Not revoked", policy.attestation != "enforce", "status list unreachable: ${it.message}") }

            // 3. The attestation record itself.
            val kd = keyDescription(chain.first())
            val challengeOk = ds.tx { c ->
                c.prepareStatement("DELETE FROM attestation_challenges WHERE challenge = ? AND user_id = ? AND expires_at > now()").use { ps ->
                    ps.setBytes(1, kd.challenge); ps.setObject(2, UUID.fromString(me.id)); ps.executeUpdate() == 1
                }
            }
            check("Fresh challenge from this server", challengeOk, if (challengeOk) "one-time, used now" else "unknown, expired or reused")
            check("Key in secure hardware", kd.securityLevel >= 1, when (kd.securityLevel) { 2 -> "StrongBox"; 1 -> "TEE"; else -> "SOFTWARE" })
            check("Verified boot, bootloader locked", kd.verifiedBootState == 0 && kd.deviceLocked == true,
                "boot state ${listOf("verified", "self-signed", "unverified", "failed").getOrElse(kd.verifiedBootState ?: 9) { "unknown" }}, " +
                    "bootloader ${if (kd.deviceLocked == true) "locked" else "UNLOCKED"}")
            val patch = kd.osPatchLevel
            check("Security patch ≥ ${policy.minPatch}", patch != null && patch >= policy.minPatchNumber,
                patch?.let { "${it / 100}-${(it % 100).toString().padStart(2, '0')}" } ?: "not reported")
            check("App is dev.securetasks.app", "dev.securetasks.app" in kd.packages, kd.packages.joinToString().ifEmpty { "none reported" })
            appDigest = kd.signatureDigests.firstOrNull()
            if (policy.appDigest == "-") {
                check("App signing key pinned", true, "not pinned yet; this build reports ${appDigest?.take(16)}…")
            } else {
                check("App signing key pinned", policy.appDigest in kd.signatureDigests, if (policy.appDigest in kd.signatureDigests) "matches the policy" else "DIFFERENT signing key")
            }
        } catch (e: Exception) {
            check("Readable attestation", false, e.message ?: e.javaClass.simpleName)
        }

        val ok = checks.all { it.ok }
        val report = AttestationReportDto(ok, checks, appDigest, System.currentTimeMillis())
        ds.tx { c ->
            c.prepareStatement("UPDATE devices SET attest_ok = ?, attest_report = ?, attest_at = now() WHERE cert_sha256 = ?").use { ps ->
                ps.setBoolean(1, ok)
                ps.setString(2, checks.filterNot { it.ok }.joinToString("; ") { "${it.name}: ${it.detail}" }.ifEmpty { "all checks passed" })
                ps.setString(3, fp)
                ps.executeUpdate()
            }
            AuditLog.append(c, UUID.fromString(me.id), if (ok) "device_attestation_passed" else "device_attestation_failed",
                fp.take(16), null)
        }
        return report
    }

    // ------------------------------------------------------------------ parsing

    private class KeyDescription(
        val challenge: ByteArray,
        val securityLevel: Int,
        val verifiedBootState: Int?,
        val deviceLocked: Boolean?,
        val osPatchLevel: Int?,
        val packages: List<String>,
        val signatureDigests: List<String>,
    )

    /** The KeyDescription extension (OID 1.3.6.1.4.1.11129.2.1.17) of the leaf certificate. */
    private fun keyDescription(leaf: X509Certificate): KeyDescription {
        val raw = leaf.getExtensionValue("1.3.6.1.4.1.11129.2.1.17") ?: error("no attestation extension")
        val seq = ASN1Sequence.getInstance(ASN1OctetString.getInstance(raw).octets)
        val securityLevel = ASN1Enumerated.getInstance(seq.getObjectAt(1)).value.toInt()
        val challenge = ASN1OctetString.getInstance(seq.getObjectAt(4)).octets
        val software = ASN1Sequence.getInstance(seq.getObjectAt(6))
        val hardware = ASN1Sequence.getInstance(seq.getObjectAt(7))

        fun field(list: ASN1Sequence, tag: Int): ASN1Primitive? = list.toArray()
            .map { ASN1TaggedObject.getInstance(it) }
            .firstOrNull { it.tagNo == tag }
            ?.explicitBaseObject?.toASN1Primitive()
        fun any(tag: Int) = field(hardware, tag) ?: field(software, tag)

        val rot = field(hardware, 704)?.let { ASN1Sequence.getInstance(it) }
        val locked = rot?.let { ASN1Boolean.getInstance(it.getObjectAt(1)).isTrue }
        val bootState = rot?.let { ASN1Enumerated.getInstance(it.getObjectAt(2)).value.toInt() }
        val patch = any(706)?.let { ASN1Integer.getInstance(it).value.toInt() }

        val packages = ArrayList<String>()
        val digests = ArrayList<String>()
        any(709)?.let { appIdOctets ->
            val appId = ASN1Sequence.getInstance(ASN1OctetString.getInstance(appIdOctets).octets)
            ASN1Set.getInstance(appId.getObjectAt(0)).forEach { info: ASN1Encodable ->
                packages += String(ASN1OctetString.getInstance(ASN1Sequence.getInstance(info).getObjectAt(0)).octets)
            }
            ASN1Set.getInstance(appId.getObjectAt(1)).forEach { d: ASN1Encodable ->
                digests += ASN1OctetString.getInstance(d).octets.joinToString("") { "%02x".format(it) }
            }
        }
        return KeyDescription(challenge, securityLevel, bootState, locked, patch, packages, digests)
    }

    @Volatile private var revokedCache: Pair<Long, Set<String>>? = null

    /** Serial numbers (lower-case hex) on Google's attestation status list; cached for an hour. */
    private fun revokedSerials(): Set<String> {
        revokedCache?.let { (at, set) -> if (System.currentTimeMillis() - at < 3_600_000) return set }
        val body = http.send(
            HttpRequest.newBuilder(URI("https://android.googleapis.com/attestation/status")).timeout(Duration.ofSeconds(8)).GET().build(),
            HttpResponse.BodyHandlers.ofString(),
        ).body()
        val entries = Json.parseToJsonElement(body).jsonObject["entries"]?.jsonObject ?: error("no entries")
        val set = entries.keys.map { it.lowercase().trimStart('0') }.toSet()
        revokedCache = System.currentTimeMillis() to set
        return set
    }

    @Suppress("unused")
    private fun sha256Hex(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b).joinToString("") { "%02x".format(it) }
}
