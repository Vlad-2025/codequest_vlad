package dev.securetasks.app.identity

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import dev.securetasks.app.net.ApiClient
import dev.securetasks.shared.AttestationReportDto
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.UUID

/**
 * Proves to the server what this phone is: creates a throw-away Keystore key carrying the server's
 * one-time challenge, sends the certificate chain the Keystore returns (signed up to Google's
 * attestation root), then deletes the key. The SERVER decides; the app only relays.
 */
object DeviceAttestation {
    suspend fun run(api: ApiClient, token: String): AttestationReportDto {
        val challenge = Base64.getDecoder().decode(api.attestationChallenge(token).challenge)
        val alias = "attest_" + UUID.randomUUID()
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        try {
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").run {
                initialize(
                    KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                        .setDigests(KeyProperties.DIGEST_SHA256)
                        .setAttestationChallenge(challenge)
                        .build(),
                )
                generateKeyPair()
            }
            val chain = ks.getCertificateChain(alias).map { cert ->
                "-----BEGIN CERTIFICATE-----\n" +
                    Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(cert.encoded) +
                    "\n-----END CERTIFICATE-----\n"
            }
            return api.attest(token, chain)
        } finally {
            runCatching { ks.deleteEntry(alias) }
        }
    }
}
