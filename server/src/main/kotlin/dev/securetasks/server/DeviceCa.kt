package dev.securetasks.server

import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.sec.SECObjectIdentifiers
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder
import org.bouncycastle.pkcs.PKCS10CertificationRequest
import java.math.BigInteger
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.Date

/**
 * Signs phones' TLS client certificates with the company CA (replaces milestone 1's sign-client.sh).
 * The certificate only proves "this is a phone registered on this server"; it can't read any
 * task content. Milestone 3 adds membership certificates signed by the admin's own phone.
 */
class DeviceCa(caCertFile: Path, caKeyFile: Path) {

    class Issued(val sha256Hex: String, val subject: String, val notAfter: Instant, val chainPem: String)

    private val caCert: X509Certificate =
        Files.newInputStream(caCertFile).use { CertificateFactory.getInstance("X.509").generateCertificate(it) } as X509Certificate
    private val caKey: PrivateKey =
        KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(Pem.decode(Files.readString(caKeyFile), "PRIVATE KEY")))
    private val random = SecureRandom()

    /** SHA-256 of the company CA's public key: the fingerprint that goes into enrollment links. */
    val caSpkiSha256: ByteArray get() = MessageDigest.getInstance("SHA-256").digest(caCert.publicKey.encoded)

    /** Parses a CSR and checks it: valid self-signature (the phone holds the key) and an EC P-256 key. */
    fun checkCsr(csrPem: String): PKCS10CertificationRequest {
        val csr = try {
            PKCS10CertificationRequest(Pem.decode(csrPem, "CERTIFICATE REQUEST"))
        } catch (e: Exception) {
            throw ApiException.badRequest("bad_csr", "The phone sent an unreadable certificate request.")
        }
        val alg = csr.subjectPublicKeyInfo.algorithm
        val curve = alg.parameters?.let { runCatching { ASN1ObjectIdentifier.getInstance(it) }.getOrNull() }
        if (alg.algorithm != X9ObjectIdentifiers.id_ecPublicKey || curve != SECObjectIdentifiers.secp256r1) {
            throw ApiException.badRequest("bad_csr", "Device key must be EC P-256.")
        }
        val verifier = JcaContentVerifierProviderBuilder().build(csr.subjectPublicKeyInfo)
        if (!csr.isSignatureValid(verifier)) throw ApiException.badRequest("bad_csr", "Certificate request signature is invalid.")
        return csr
    }

    fun issue(csrPem: String, validity: Duration = Duration.ofDays(90)): Issued {
        val csr = checkCsr(csrPem)
        val publicKey: PublicKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(csr.subjectPublicKeyInfo.encoded))
        val subject = "CN=device-" + ByteArray(8).also { random.nextBytes(it) }.joinToString("") { "%02x".format(it) }
        val now = Instant.now()
        val notAfter = now.plus(validity)
        val ext = JcaX509ExtensionUtils()
        val builder = JcaX509v3CertificateBuilder(
            caCert,
            BigInteger(127, random).add(BigInteger.ONE),
            Date.from(now.minusSeconds(300)), // small allowance for phone clock skew
            Date.from(notAfter),
            X500Name(subject),
            publicKey,
        )
            .addExtension(Extension.basicConstraints, true, BasicConstraints(false))
            .addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
            .addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth))
            .addExtension(Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(publicKey))
            .addExtension(Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(caCert))
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build(caKey)
        val cert = JcaX509CertificateConverter().getCertificate(builder.build(signer))

        val sha256 = MessageDigest.getInstance("SHA-256").digest(cert.encoded).joinToString("") { "%02x".format(it) }
        return Issued(sha256, subject, notAfter, Pem.encode("CERTIFICATE", cert.encoded) + Pem.encode("CERTIFICATE", caCert.encoded))
    }
}

object Pem {
    fun decode(pem: String, type: String): ByteArray {
        val begin = "-----BEGIN $type-----"
        val end = "-----END $type-----"
        val start = pem.indexOf(begin)
        val stop = pem.indexOf(end)
        require(start >= 0 && stop > start) { "Not a PEM $type" }
        return Base64.getMimeDecoder().decode(pem.substring(start + begin.length, stop))
    }

    fun encode(type: String, der: ByteArray): String =
        "-----BEGIN $type-----\n" +
            Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(der) +
            "\n-----END $type-----\n"
}
