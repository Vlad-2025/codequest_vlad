package dev.securetasks.app.account

import android.content.Context
import dev.securetasks.shared.EnrollmentLink
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64

/**
 * Milestone 1: one account, stored in plain SharedPreferences. What's here is public
 * (server address, CA fingerprint, CA certificate) but its integrity matters, so milestone 2
 * moves it into the per-account encrypted store and adds multiple accounts.
 */
class AccountStore(context: Context) {

    class Account(
        val serverUrl: String,
        val caPinSha256: ByteArray,
        val caCert: X509Certificate?,
    )

    private val prefs = context.getSharedPreferences("account_default", Context.MODE_PRIVATE)

    fun load(): Account? {
        val url = prefs.getString(KEY_URL, null) ?: return null
        val pin = prefs.getString(KEY_PIN, null)?.let { Base64.getDecoder().decode(it) } ?: return null
        val ca = prefs.getString(KEY_CA_CERT, null)?.let { der ->
            CertificateFactory.getInstance("X.509")
                .generateCertificate(ByteArrayInputStream(Base64.getDecoder().decode(der))) as X509Certificate
        }
        return Account(url, pin, ca)
    }

    fun saveEnrollment(link: EnrollmentLink) {
        prefs.edit()
            .clear()
            .putString(KEY_URL, link.serverUrl)
            .putString(KEY_PIN, link.caPinBase64)
            .commit()
    }

    fun saveCaCert(cert: X509Certificate) {
        prefs.edit().putString(KEY_CA_CERT, Base64.getEncoder().encodeToString(cert.encoded)).commit()
    }

    fun clear() {
        prefs.edit().clear().commit()
    }

    private companion object {
        const val KEY_URL = "server_url"
        const val KEY_PIN = "ca_pin_sha256"
        const val KEY_CA_CERT = "ca_cert_der"
    }
}
