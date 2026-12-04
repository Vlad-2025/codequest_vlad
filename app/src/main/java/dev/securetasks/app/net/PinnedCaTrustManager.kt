package dev.securetasks.app.net

import java.security.MessageDigest
import java.security.cert.CertPathValidator
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import javax.net.ssl.X509TrustManager

/**
 * Trusts exactly one CA: the company CA whose public-key fingerprint came in the enrollment link.
 *
 * - If we already stored the CA certificate, it is the only trust anchor.
 * - Otherwise we look for a certificate in the server's chain whose fingerprint matches the pin
 *   (Caddy sends leaf + CA), and remember it after a successful check.
 * Either way the anchor's fingerprint is re-checked against the pin on every handshake, the chain
 * is validated with PKIX, and the leaf must be a server certificate. Hostname checking is done
 * separately by OkHttp.
 *
 * Revocation is off: certificates are short-lived (server 397 days, clients 90). Production path:
 * shorter lifetimes or OCSP stapling.
 */
class PinnedCaTrustManager(
    pinSha256: ByteArray,
    initialCa: X509Certificate?,
    private val onCaLearned: (X509Certificate) -> Unit,
) : X509TrustManager {

    private val pin = pinSha256.copyOf()

    @Volatile
    private var ca: X509Certificate? = initialCa

    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        throw CertificateException("This trust manager only checks servers")
    }

    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        verify(chain)
    }

    /**
     * Called by reflection from android.net.http.X509TrustManagerExtensions, which OkHttp uses to get
     * the verified chain for CertificatePinner. Kept in release builds by proguard-rules.pro.
     */
    @Suppress("unused", "UNUSED_PARAMETER")
    fun checkServerTrusted(chain: Array<X509Certificate>, authType: String, host: String): List<X509Certificate> =
        verify(chain)

    override fun getAcceptedIssuers(): Array<X509Certificate> = ca?.let { arrayOf(it) } ?: emptyArray()

    private fun verify(chain: Array<out X509Certificate>?): List<X509Certificate> {
        if (chain.isNullOrEmpty()) throw CertificateException("Empty server certificate chain")

        val known = ca
        val anchor = known ?: chain.firstOrNull { MessageDigest.isEqual(Pins.spkiSha256(it), pin) }
            ?: throw CertificateException("No certificate matches the pinned company CA")
        if (!MessageDigest.isEqual(Pins.spkiSha256(anchor), pin)) {
            throw CertificateException("Stored CA does not match the pin")
        }
        if (anchor.basicConstraints < 0) throw CertificateException("Pinned certificate is not a CA")

        val path = chain.filterNot { it == anchor }
        if (path.isEmpty()) throw CertificateException("Server sent only the CA certificate")

        try {
            val certPath = CertificateFactory.getInstance("X.509").generateCertPath(path)
            val params = PKIXParameters(setOf(TrustAnchor(anchor, null))).apply { isRevocationEnabled = false }
            CertPathValidator.getInstance("PKIX").validate(certPath, params)
        } catch (e: Exception) {
            throw CertificateException("Server chain does not validate to the company CA", e)
        }

        val leaf = path[0]
        if (leaf.extendedKeyUsage?.contains(Pins.EKU_SERVER_AUTH) != true) {
            throw CertificateException("Leaf certificate is not a TLS server certificate")
        }

        if (known == null) {
            ca = anchor
            onCaLearned(anchor)
        }
        return path + anchor
    }
}
