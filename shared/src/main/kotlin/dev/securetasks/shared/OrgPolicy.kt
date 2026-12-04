package dev.securetasks.shared

import kotlinx.serialization.Serializable

/**
 * The organisation's security policy, published by the admin and SIGNED with the admin's signing key
 * (fingerprint). Phones apply it only if the signature checks out against the admin key they trust,
 * so the server can't quietly switch protections off.
 *
 * Each demo-sensitive control has two modes:
 *   enforce: block (default for screen capture)
 *   report:  allow, but write "would have blocked" to the audit log
 * Access refusals, delegation rules and tamper detection are ALWAYS enforced and aren't listed here.
 */
data class OrgPolicy(
    val version: Int = 0,
    val screenCapture: String = ENFORCE,
    /** Report by default: the demo runs over USB debugging (adb reverse, scrcpy). */
    val usbDebugging: String = REPORT,
    val attestation: String = REPORT,
    /** Minimum Android security patch, "YYYY-MM". */
    val minPatch: String = "2025-01",
    val inviteDays: Int = 7,
    /** Destroy an account's keys on a phone that wasn't used for this many days. */
    val inactivityDays: Int = 30,
    /** SHA-256 (hex) of the app's signing certificate that devices must run, or "-" = not pinned yet. */
    val appDigest: String = "-",
    val timeMillis: Long = 0,
) {
    fun encode(server: String): String = listOf(
        HEADER,
        "server=$server",
        "version=$version",
        "screen_capture=$screenCapture",
        "usb_debugging=$usbDebugging",
        "attestation=$attestation",
        "min_patch=$minPatch",
        "invite_days=$inviteDays",
        "inactivity_days=$inactivityDays",
        "app_digest=$appDigest",
        "time=$timeMillis",
    ).joinToString("\n")

    fun validate() {
        require(listOf(screenCapture, usbDebugging, attestation).all { it == ENFORCE || it == REPORT }) { "Modes must be enforce or report" }
        require(Regex("^\\d{4}-\\d{2}$").matches(minPatch)) { "Minimum patch must look like 2025-03" }
        require(inviteDays in 1..90 && inactivityDays in 1..3650) { "Days out of range" }
        require(appDigest == "-" || Regex("^[0-9a-f]{64}$").matches(appDigest)) { "App digest must be 64 hex characters or -" }
    }

    /** "2025-03" -> 202503, the form Android attestation uses. */
    val minPatchNumber: Int get() = minPatch.replace("-", "").toInt()

    companion object {
        const val ENFORCE = "enforce"
        const val REPORT = "report"
        private const val HEADER = "securetasks-policy-v1"
        val DEFAULT = OrgPolicy()

        /** Parses a policy statement; returns the policy and the server it names. */
        fun parse(text: String): Pair<OrgPolicy, String> {
            val lines = text.split("\n")
            require(lines.size == 11 && lines[0] == HEADER) { "Not a policy statement" }
            fun f(i: Int, n: String): String {
                require(lines[i].startsWith("$n=")) { "Field $n missing" }
                return lines[i].removePrefix("$n=")
            }
            val server = f(1, "server")
            val p = OrgPolicy(
                version = f(2, "version").toInt(),
                screenCapture = f(3, "screen_capture"),
                usbDebugging = f(4, "usb_debugging"),
                attestation = f(5, "attestation"),
                minPatch = f(6, "min_patch"),
                inviteDays = f(7, "invite_days").toInt(),
                inactivityDays = f(8, "inactivity_days").toInt(),
                appDigest = f(9, "app_digest"),
                timeMillis = f(10, "time").toLong(),
            )
            require(p.encode(server) == text) { "Policy is not in canonical form" }
            p.validate()
            return p to server
        }
    }
}

@Serializable
data class PolicyDto(val statement: String? = null, val signature: String? = null)

@Serializable
data class PublishPolicyRequest(val statement: String, val signature: String)

// ---------------------------------------------------------------- device attestation

@Serializable
data class ChallengeDto(val challenge: String)

@Serializable
data class AttestationRequest(
    /** PEM certificates, leaf first, as returned by the Keystore for a key made with the server's challenge. */
    val chainPem: List<String>,
)

@Serializable
data class CheckDto(val name: String, val ok: Boolean, val detail: String)

@Serializable
data class AttestationReportDto(
    val ok: Boolean,
    val checks: List<CheckDto>,
    /** Signing-certificate digest the device reported for this app (for pinning it in the policy). */
    val appDigest: String? = null,
    val atMillis: Long = 0,
)

@Serializable
data class AdminUserDto(
    val email: String,
    val role: String,
    val membership: String,
    val attestationOk: Boolean? = null,
    val attestationSummary: String = "",
    val attestedAtMillis: Long? = null,
)

@Serializable
data class AdminUsersResponse(val users: List<AdminUserDto>)
