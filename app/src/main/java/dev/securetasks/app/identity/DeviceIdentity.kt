package dev.securetasks.app.identity

import android.content.Context
import android.os.Build
import android.security.keystore.KeyInfo
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import dev.securetasks.app.net.Pins
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.bouncycastle.operator.ContentSigner
import org.bouncycastle.pkcs.PKCS10CertificationRequestBuilder
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.OutputStream
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/**
 * The device's TLS client key (mutual TLS).
 *
 * Kept in the regular secure environment (TEE), not StrongBox, on purpose: it signs on every
 * TLS handshake, StrongBox is slow, and TLS needs DIGEST_NONE which StrongBox may not offer.
 * StrongBox is reserved for the long-lived identity/signing keys (milestone 2+).
 *
 * No setUnlockedDeviceRequired here: background sync (milestone 8) must connect while locked.
 */
object DeviceIdentity {
    const val TLS_KEY_ALIAS = "acct_default.tls_client"
    const val CSR_FILE = "client.csr"
    const val CERT_FILE = "client.crt"
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"

    private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    /** /sdcard/Android/data/<pkg>/files — reachable by adb, not by other apps. Holds only public data. */
    fun exchangeDir(context: Context): File =
        context.getExternalFilesDir(null) ?: error("Shared storage not available")

    fun hasKey(): Boolean = keyStore().containsAlias(TLS_KEY_ALIAS)

    /** A signed chain is leaf + company CA; before import Android holds a self-signed placeholder. */
    fun signedChain(): List<X509Certificate>? =
        keyStore().getCertificateChain(TLS_KEY_ALIAS)
            ?.map { it as X509Certificate }
            ?.takeIf { it.size >= 2 }

    fun createKeyIfMissing() {
        if (hasKey()) return
        val spec = KeyGenParameterSpec.Builder(TLS_KEY_ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            // DIGEST_NONE is required: Android's TLS stack hashes first, then asks the key to sign.
            .setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256)
            .build()
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE).run {
            initialize(spec)
            generateKeyPair()
        }
    }

    @Suppress("DEPRECATION")
    fun keyLocation(): String? {
        if (!hasKey()) return null
        val key = keyStore().getKey(TLS_KEY_ALIAS, null) as PrivateKey
        val info = KeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE).getKeySpec(key, KeyInfo::class.java)
        return if (Build.VERSION.SDK_INT >= 31) {
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "secure environment (TEE)"
                KeyProperties.SECURITY_LEVEL_SOFTWARE -> "SOFTWARE (not hardware-backed!)"
                else -> "unknown"
            }
        } else if (info.isInsideSecureHardware) "secure hardware" else "SOFTWARE (not hardware-backed!)"
    }

    /** Builds a PKCS#10 request signed inside the Keystore and writes it for adb to pull. */
    fun writeCsr(context: Context): File {
        val ks = keyStore()
        val privateKey = ks.getKey(TLS_KEY_ALIAS, null) as PrivateKey
        val publicKey = ks.getCertificate(TLS_KEY_ALIAS).publicKey
        val id = ByteArray(8).also { SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it) }
        val csr = PKCS10CertificationRequestBuilder(
            X500Name("CN=device-$id"),
            SubjectPublicKeyInfo.getInstance(publicKey.encoded),
        ).build(KeystoreEcdsaSigner(privateKey))
        val out = File(exchangeDir(context), CSR_FILE)
        out.writeText(pem("CERTIFICATE REQUEST", csr.encoded))
        return out
    }

    /**
     * Imports the signed chain pushed by sign-client.sh. Refuses it unless:
     *  - the leaf certifies *this* device's key,
     *  - the last certificate is the company CA whose fingerprint we pinned at enrollment,
     *  - the CA really signed the leaf, and the leaf is currently valid.
     * Returns the CA certificate so the caller can store it as the trust anchor.
     */
    fun importSignedCertificate(context: Context, expectedCaPin: ByteArray): X509Certificate {
        val dir = exchangeDir(context)
        val file = File(dir, CERT_FILE)
        require(file.exists()) { "No $CERT_FILE yet. Run infra/scripts/sign-client.sh on the laptop." }
        val certs = file.inputStream().use { CertificateFactory.getInstance("X.509").generateCertificates(it) }
            .map { it as X509Certificate }
        require(certs.size == 2) { "Expected exactly: client certificate, then company CA" }
        val (leaf, ca) = certs

        val ks = keyStore()
        val devicePublic = ks.getCertificate(TLS_KEY_ALIAS)?.publicKey ?: error("No device key")
        require(leaf.publicKey.encoded.contentEquals(devicePublic.encoded)) { "Certificate is for a different key" }
        require(MessageDigest.isEqual(Pins.spkiSha256(ca), expectedCaPin)) { "Chain is not from the pinned company CA" }
        require(ca.basicConstraints >= 0) { "Issuer is not a CA certificate" }
        leaf.verify(ca.publicKey)
        leaf.checkValidity()
        require(leaf.extendedKeyUsage?.contains(Pins.EKU_CLIENT_AUTH) == true) { "Certificate is not for client authentication" }

        val privateKey = ks.getKey(TLS_KEY_ALIAS, null) as PrivateKey
        ks.setKeyEntry(TLS_KEY_ALIAS, privateKey, null, arrayOf(leaf, ca))
        file.delete()
        File(dir, CSR_FILE).delete()
        return ca
    }

    fun deleteKey() {
        val ks = keyStore()
        if (ks.containsAlias(TLS_KEY_ALIAS)) ks.deleteEntry(TLS_KEY_ALIAS)
    }

    private fun pem(type: String, der: ByteArray): String =
        "-----BEGIN $type-----\n" +
            Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(der) +
            "\n-----END $type-----\n"

    /** Bouncy Castle ContentSigner backed by the Keystore key. No "BC" provider is registered. */
    private class KeystoreEcdsaSigner(private val key: PrivateKey) : ContentSigner {
        private val buffer = ByteArrayOutputStream()
        override fun getAlgorithmIdentifier() = AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA256)
        override fun getOutputStream(): OutputStream = buffer
        override fun getSignature(): ByteArray = Signature.getInstance("SHA256withECDSA").run {
            initSign(key)
            update(buffer.toByteArray())
            sign()
        }
    }
}
