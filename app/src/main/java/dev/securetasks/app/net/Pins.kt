package dev.securetasks.app.net

import java.security.MessageDigest
import java.security.cert.X509Certificate

object Pins {
    const val EKU_SERVER_AUTH = "1.3.6.1.5.5.7.3.1"
    const val EKU_CLIENT_AUTH = "1.3.6.1.5.5.7.3.2"

    /** SHA-256 of the DER SubjectPublicKeyInfo: same value as OkHttp's "sha256/..." pins. */
    fun spkiSha256(cert: X509Certificate): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded)
}
