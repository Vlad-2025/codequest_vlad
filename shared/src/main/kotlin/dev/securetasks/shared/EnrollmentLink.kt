package dev.securetasks.shared

import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.util.Base64

/**
 * What a phone needs to join a company's server:
 *   securetasks://enroll?v=1&server=<https URL>&ca=<base64url SHA-256 of the company CA's public key>[&invite=<token>]
 *
 * The CA fingerprint must arrive through this link (QR code, email, adb), never typed in,
 * because it is the only thing that tells the app which server certificate to trust.
 */
class EnrollmentLink(
    val serverUrl: String,
    caSpkiSha256: ByteArray,
    val inviteToken: String? = null,
) {
    private val pin: ByteArray = caSpkiSha256.copyOf()

    init {
        require(pin.size == 32) { "CA fingerprint must be a SHA-256 hash (32 bytes)" }
        validateServerUrl(serverUrl)
        require(inviteToken == null || inviteToken.isNotBlank()) { "Empty invite token" }
    }

    val caSpkiSha256: ByteArray get() = pin.copyOf()

    /** Standard base64, the format OkHttp's CertificatePinner expects after "sha256/". */
    val caPinBase64: String get() = Base64.getEncoder().encodeToString(pin)

    val serverHost: String get() = URI(serverUrl).host

    /** Full fingerprint as hex in groups of 4, for people to compare by eye. */
    fun fingerprintForHumans(): String =
        pin.joinToString("") { "%02X".format(it) }.chunked(4).joinToString(" ")

    fun toUri(): String = buildString {
        append("$SCHEME://$HOST?v=$VERSION")
        append("&server=").append(URLEncoder.encode(serverUrl, "UTF-8"))
        append("&ca=").append(Base64.getUrlEncoder().withoutPadding().encodeToString(pin))
        inviteToken?.let { append("&invite=").append(URLEncoder.encode(it, "UTF-8")) }
    }

    companion object {
        const val SCHEME = "securetasks"
        const val HOST = "enroll"
        const val VERSION = 1

        fun parse(link: String): EnrollmentLink {
            val uri = try {
                URI(link.trim())
            } catch (e: Exception) {
                throw IllegalArgumentException("Not a valid link")
            }
            require(uri.scheme == SCHEME && uri.host == HOST) { "Not an enrollment link" }
            require(uri.path.isNullOrEmpty() || uri.path == "/") { "Unexpected path in enrollment link" }
            val params = parseQuery(uri.rawQuery ?: "")
            require(params["v"] == VERSION.toString()) { "Unsupported enrollment link version" }
            val server = params["server"] ?: throw IllegalArgumentException("Missing server address")
            val ca = params["ca"] ?: throw IllegalArgumentException("Missing CA fingerprint")
            val pin = try {
                Base64.getUrlDecoder().decode(ca)
            } catch (e: IllegalArgumentException) {
                throw IllegalArgumentException("Malformed CA fingerprint")
            }
            return EnrollmentLink(server, pin, params["invite"])
        }

        /** Rejects duplicated keys so two parsers can never disagree about which value wins. */
        private fun parseQuery(raw: String): Map<String, String> {
            val out = LinkedHashMap<String, String>()
            if (raw.isEmpty()) return out
            for (part in raw.split('&')) {
                val kv = part.split('=', limit = 2)
                require(kv.size == 2) { "Malformed query parameter" }
                val key = URLDecoder.decode(kv[0], "UTF-8")
                val value = URLDecoder.decode(kv[1], "UTF-8")
                require(out.put(key, value) == null) { "Duplicate parameter: $key" }
            }
            return out
        }

        fun validateServerUrl(url: String) {
            val u = try {
                URI(url)
            } catch (e: Exception) {
                throw IllegalArgumentException("Invalid server address")
            }
            require(u.scheme == "https") { "Server address must use https" }
            require(!u.host.isNullOrEmpty()) { "Server address has no host" }
            require(u.rawUserInfo == null && u.rawQuery == null && u.rawFragment == null) {
                "Server address must be scheme://host[:port] only"
            }
            require(u.path.isNullOrEmpty() || u.path == "/") { "Server address must not have a path" }
        }
    }
}
