package dev.securetasks.shared

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * End-to-end encryption of task content.
 *
 *  - Every task has its own random AES-256 key. Title, description and deadline are encrypted with
 *    it (AES-256-GCM). The task id is bound in as "associated data", so the server can't move
 *    ciphertext from one task to another without it being detected.
 *  - That task key is "wrapped" (encrypted) for each person allowed to read the task, using a
 *    HYBRID key exchange: X25519 (classic) + ML-KEM-768 (post-quantum, NIST FIPS 203). An attacker
 *    must break BOTH to read it, so data recorded today stays safe against future quantum computers.
 *    The two shared secrets are combined X-Wing style: HKDF-SHA256 over both secrets, with the
 *    X25519 values as salt.
 *  - Bouncy Castle lightweight API only (never registered as a provider: Android lesson).
 */
object TaskCrypto {
    private val random = SecureRandom()
    private val INFO = "securetasks-task-key-wrap-v1".toByteArray()
    private const val WRAP_VERSION: Byte = 1
    private const val X25519_LEN = 32
    private const val NONCE_LEN = 12
    private val MLKEM = MLKEMParameters.ml_kem_768

    /** A person's encryption key pair. Stays on their phone, inside the encrypted database. */
    class KeyPair(val x25519Private: ByteArray, val mlkemPrivate: ByteArray) {
        /** Public part to give to others: X25519 public (32 bytes) followed by ML-KEM-768 public (1184 bytes). */
        val publicBundle: ByteArray
            get() {
                val x = X25519PrivateKeyParameters(x25519Private, 0).generatePublicKey().encoded
                val m = MLKEMPrivateKeyParameters(MLKEM, mlkemPrivate).publicKeyParameters.encoded
                return x + m
            }
    }

    fun generateKeyPair(): KeyPair {
        val x = X25519PrivateKeyParameters(random)
        val mlkem = MLKEMKeyPairGenerator().apply { init(MLKEMKeyGenerationParameters(random, MLKEM)) }.generateKeyPair()
        return KeyPair(x.encoded, (mlkem.private as MLKEMPrivateKeyParameters).encoded)
    }

    fun newTaskKey(): ByteArray = ByteArray(32).also { random.nextBytes(it) }

    // ------------------------------------------------------------------ content

    /** nonce (12) || AES-256-GCM ciphertext+tag. */
    fun encrypt(taskKey: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray {
        val nonce = ByteArray(NONCE_LEN).also { random.nextBytes(it) }
        return nonce + gcm(Cipher.ENCRYPT_MODE, taskKey, nonce, aad, plaintext)
    }

    fun decrypt(taskKey: ByteArray, blob: ByteArray, aad: ByteArray): ByteArray {
        require(blob.size > NONCE_LEN + 16) { "Ciphertext too short" }
        return gcm(Cipher.DECRYPT_MODE, taskKey, blob.copyOfRange(0, NONCE_LEN), aad, blob.copyOfRange(NONCE_LEN, blob.size))
    }

    // ------------------------------------------------------------------ key wrapping (hybrid)

    /**
     * Wraps [taskKey] for the owner of [recipientBundle].
     * Output: version(1) || X25519 ephemeral public (32) || ML-KEM ciphertext (1088) || nonce (12) || wrapped key + tag (48)
     */
    fun wrap(taskKey: ByteArray, recipientBundle: ByteArray, aad: ByteArray): ByteArray {
        val (recipientX, recipientM) = splitBundle(recipientBundle)

        val eph = X25519PrivateKeyParameters(random)
        val ephPub = eph.generatePublicKey().encoded
        val ssX = ByteArray(32).also { eph.generateSecret(X25519PublicKeyParameters(recipientX, 0), it, 0) }

        val enc = MLKEMGenerator(random).generateEncapsulated(MLKEMPublicKeyParameters(MLKEM, recipientM))
        val ssM = enc.secret
        val ctM = enc.encapsulation

        val kek = combine(ssM, ssX, ephPub, recipientX)
        val nonce = ByteArray(NONCE_LEN).also { random.nextBytes(it) }
        val wrapped = gcm(Cipher.ENCRYPT_MODE, kek, nonce, aad, taskKey)
        ssX.fill(0); ssM.fill(0); kek.fill(0)
        return byteArrayOf(WRAP_VERSION) + ephPub + ctM + nonce + wrapped
    }

    fun unwrap(blob: ByteArray, mine: KeyPair, aad: ByteArray): ByteArray {
        val ctLen = MLKEM.encapsulationLength
        require(blob.size == 1 + X25519_LEN + ctLen + NONCE_LEN + 32 + 16 && blob[0] == WRAP_VERSION) { "Bad wrapped key" }
        var i = 1
        val ephPub = blob.copyOfRange(i, i + X25519_LEN).also { i += X25519_LEN }
        val ctM = blob.copyOfRange(i, i + ctLen).also { i += ctLen }
        val nonce = blob.copyOfRange(i, i + NONCE_LEN).also { i += NONCE_LEN }
        val wrapped = blob.copyOfRange(i, blob.size)

        val myX = X25519PrivateKeyParameters(mine.x25519Private, 0)
        val ssX = ByteArray(32).also { myX.generateSecret(X25519PublicKeyParameters(ephPub, 0), it, 0) }
        val ssM = MLKEMExtractor(MLKEMPrivateKeyParameters(MLKEM, mine.mlkemPrivate)).extractSecret(ctM)

        val kek = combine(ssM, ssX, ephPub, myX.generatePublicKey().encoded)
        try {
            return gcm(Cipher.DECRYPT_MODE, kek, nonce, aad, wrapped)
        } finally {
            ssX.fill(0); ssM.fill(0); kek.fill(0)
        }
    }

    // ------------------------------------------------------------------ helpers

    private fun splitBundle(bundle: ByteArray): Pair<ByteArray, ByteArray> {
        require(bundle.size == X25519_LEN + 1184) { "Bad public key bundle" }
        return bundle.copyOfRange(0, X25519_LEN) to bundle.copyOfRange(X25519_LEN, bundle.size)
    }

    /** X-Wing-style combiner: both secrets as key material, X25519 public values as salt. */
    private fun combine(ssMlkem: ByteArray, ssX25519: ByteArray, ephPub: ByteArray, recipientX: ByteArray): ByteArray {
        require(!ssX25519.all { it == 0.toByte() }) { "Invalid X25519 key" }
        val out = ByteArray(32)
        HKDFBytesGenerator(SHA256Digest()).apply {
            init(HKDFParameters(ssMlkem + ssX25519, ephPub + recipientX, INFO))
            generateBytes(out, 0, out.size)
        }
        return out
    }

    private fun gcm(mode: Int, key: ByteArray, nonce: ByteArray, aad: ByteArray, input: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(input)
    }
}
