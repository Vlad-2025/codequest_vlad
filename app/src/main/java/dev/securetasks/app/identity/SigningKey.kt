package dev.securetasks.app.identity

import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * One account's personal signing key: signs approvals now, and task actions later.
 *
 * - EC P-256 in StrongBox when available, otherwise the secure environment (TEE).
 * - Every single signature needs a fresh fingerprint (no time window).
 * - Uses the PLATFORM BiometricPrompt with a CryptoObject (not androidx.biometric, which unlocked
 *   the wrong operation on this Samsung in SecProbe), and keeps using our own Signature object.
 */
class SigningKey(accountId: String) {

    val alias = "acct_$accountId.signing"

    private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    fun publicKeyBase64(): String? =
        keyStore().getCertificate(alias)?.publicKey?.encoded?.let { Base64.getEncoder().encodeToString(it) }

    /** Creates the key if needed (no fingerprint needed to create it) and returns its public key. */
    fun createIfMissing(): String {
        publicKeyBase64()?.let { return it }
        fun generate(strongBox: Boolean) {
            val b = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(true)
                .setIsStrongBoxBacked(strongBox)
            if (Build.VERSION.SDK_INT >= 30) {
                b.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG) // 0 = every use
            } else {
                @Suppress("DEPRECATION")
                b.setUserAuthenticationValidityDurationSeconds(-1)
            }
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE).run {
                initialize(b.build())
                generateKeyPair()
            }
        }
        try {
            generate(strongBox = true)
        } catch (e: Exception) {
            try {
                generate(strongBox = false)
            } catch (e2: Exception) {
                throw IllegalStateException("Couldn't create the signing key. Is a fingerprint set up in Settings? (${e2.message})", e2)
            }
        }
        return publicKeyBase64() ?: error("Signing key missing after creation")
    }

    fun location(): String? = runCatching {
        val key = keyStore().getKey(alias, null) as PrivateKey
        val info = KeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE).getKeySpec(key, KeyInfo::class.java)
        if (Build.VERSION.SDK_INT >= 31) {
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "secure environment (TEE)"
                else -> "software"
            }
        } else {
            @Suppress("DEPRECATION")
            if (info.isInsideSecureHardware) "secure hardware" else "software"
        }
    }.getOrNull()

    /**
     * Shows the fingerprint prompt and signs [text] once the fingerprint is accepted.
     * [context] must be the Activity (the prompt is shown on top of it).
     */
    suspend fun signWithFingerprint(context: Context, text: String, title: String, subtitle: String): String {
        PolicyGate.beforeSensitiveAction(context) // e.g. USB debugging: enforce = refuse, report = log
        val key = keyStore().getKey(alias, null) as? PrivateKey ?: error("No signing key on this phone")
        val signature = Signature.getInstance("SHA256withECDSA").apply { initSign(key) }

        withContext(Dispatchers.Main) {
            suspendCancellableCoroutine<Unit> { cont ->
                val executor = context.mainExecutor
                val builder = BiometricPrompt.Builder(context)
                    .setTitle(title)
                    .setSubtitle(subtitle)
                    .setNegativeButton("Cancel", executor) { _, _ ->
                        if (cont.isActive) cont.resumeWithException(IllegalStateException("Cancelled"))
                    }
                if (Build.VERSION.SDK_INT >= 30) builder.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                val cancel = CancellationSignal()
                cont.invokeOnCancellation { cancel.cancel() }
                builder.build().authenticate(
                    BiometricPrompt.CryptoObject(signature),
                    cancel,
                    executor,
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            if (cont.isActive) cont.resume(Unit)
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            if (cont.isActive) cont.resumeWithException(IllegalStateException(errString.toString()))
                        }
                    },
                )
            }
        }

        // The fingerprint unlocked exactly this Signature object: use it, not the one in the result.
        signature.update(text.toByteArray(Charsets.UTF_8))
        return Base64.getEncoder().encodeToString(signature.sign())
    }

    fun delete() {
        runCatching { keyStore().deleteEntry(alias) }
    }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
    }
}
