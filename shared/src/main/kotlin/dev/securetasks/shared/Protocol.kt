package dev.securetasks.shared

import kotlinx.serialization.Serializable

/** Wire protocol constants shared by the app and the server. */
object Protocol {
    /** Bump on any breaking API change. App and server version independently. */
    const val API_VERSION = 1

    /** Oldest app API version this server build still serves. */
    const val MIN_CLIENT_API_VERSION = 1

    /** Oldest server API version this app build can talk to. */
    const val MIN_SERVER_API_VERSION = 1

    const val API_PREFIX = "/api/v1"
    const val HEADER_API_VERSION = "X-Api-Version"

    /** Set by Caddy after it has verified the client certificate. Never trusted from anywhere else. */
    const val HEADER_CLIENT_CERT_SHA256 = "X-Client-Cert-Sha256"
    const val HEADER_CLIENT_CERT_SUBJECT = "X-Client-Cert-Subject"

    const val MIN_PASSWORD_LENGTH = 10
}

/** Policy constants. Later milestones make most of these admin-configurable. */
object Policy {
    const val MAX_DELEGATION_DEPTH = 3
}

// ---------------------------------------------------------------- basic

@Serializable
data class HealthResponse(
    val status: String,
    val apiVersion: Int,
    val minClientApiVersion: Int,
    val serverTimeMillis: Long,
    val database: String,
    val adminClaimed: Boolean,
)

@Serializable
data class WhoAmIResponse(
    val clientCertSha256: String,
    val clientCertSubject: String,
)

/** `error` is a stable code for programs, `message` is a sentence for people. */
@Serializable
data class ErrorResponse(val error: String, val message: String = "")

@Serializable
data class OkResponse(val status: String = "ok")

// ------------------------------------------------- accounts (milestone 2)

@Serializable
data class UserDto(val id: String, val email: String, val role: String)

/** Step 1 of creating an account (or moving your account to this phone). */
@Serializable
data class EnrollStartRequest(
    val email: String,
    val password: String,
    /** PEM certificate request for this phone's Keystore key. */
    val csrPem: String,
    /** Only for the very first account, which becomes admin. */
    val setupCode: String? = null,
)

@Serializable
data class EnrollStartResponse(
    val enrollmentId: String,
    /** "register" = new account, "reenroll" = existing account moves to this phone. */
    val mode: String,
)

/** Step 2: the 6-digit code from the email. */
@Serializable
data class EnrollFinishRequest(val enrollmentId: String, val code: String)

@Serializable
data class EnrollFinishResponse(
    /** This phone's certificate followed by the company CA, PEM. */
    val certChainPem: String,
    val user: UserDto,
)

@Serializable
data class LoginRequest(val password: String)

@Serializable
data class LoginResponse(val token: String, val expiresAtMillis: Long, val user: UserDto)

// ---------------------------------------------- organisation (milestone 3)

/** What the invited person becomes relative to the person inviting them. */
object Relationship {
    const val SUBORDINATE = "subordinate"
    const val EQUAL = "equal"
    val all = setOf(SUBORDINATE, EQUAL)
}

@Serializable
data class CreateInviteRequest(val email: String, val relationship: String)

@Serializable
data class InviteDto(
    val id: String,
    val email: String,
    val inviterEmail: String,
    val relationship: String,
    /** pending, accepted or declined */
    val status: String,
    val expiresAtMillis: Long,
)

@Serializable
data class InvitesResponse(val received: List<InviteDto>, val sent: List<InviteDto>)

@Serializable
data class PersonDto(
    val id: String,
    val email: String,
    val role: String,
    /** you, manages_you, you_manage, equal, none */
    val relation: String,
)

@Serializable
data class OrgResponse(val people: List<PersonDto>)

// ---------------------------------------------------------------- helpers

enum class Compatibility { OK, APP_TOO_OLD, SERVER_TOO_OLD }

fun checkCompatibility(server: HealthResponse): Compatibility = when {
    Protocol.API_VERSION < server.minClientApiVersion -> Compatibility.APP_TOO_OLD
    server.apiVersion < Protocol.MIN_SERVER_API_VERSION -> Compatibility.SERVER_TOO_OLD
    else -> Compatibility.OK
}
