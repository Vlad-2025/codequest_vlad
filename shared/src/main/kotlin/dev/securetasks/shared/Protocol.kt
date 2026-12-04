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
}

/** Policy constants. Later milestones make most of these admin-configurable. */
object Policy {
    const val MAX_DELEGATION_DEPTH = 3
}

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

@Serializable
data class ErrorResponse(val error: String)

enum class Compatibility { OK, APP_TOO_OLD, SERVER_TOO_OLD }

fun checkCompatibility(server: HealthResponse): Compatibility = when {
    Protocol.API_VERSION < server.minClientApiVersion -> Compatibility.APP_TOO_OLD
    server.apiVersion < Protocol.MIN_SERVER_API_VERSION -> Compatibility.SERVER_TOO_OLD
    else -> Compatibility.OK
}
