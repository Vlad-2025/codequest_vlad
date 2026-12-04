package dev.securetasks.server

import dev.securetasks.shared.AssistantRequest
import dev.securetasks.shared.AttestationRequest
import dev.securetasks.shared.BusyBlockDto
import dev.securetasks.shared.IdRequest
import dev.securetasks.shared.WorkHoursDto
import dev.securetasks.shared.CertifyRequest
import dev.securetasks.shared.CreateInviteRequest
import dev.securetasks.shared.EnrollFinishRequest
import dev.securetasks.shared.EnrollStartRequest
import dev.securetasks.shared.GroupChangeRequest
import dev.securetasks.shared.ErrorResponse
import dev.securetasks.shared.HealthResponse
import dev.securetasks.shared.LoginRequest
import dev.securetasks.shared.OkResponse
import dev.securetasks.shared.Protocol
import dev.securetasks.shared.PublishPolicyRequest
import dev.securetasks.shared.RegisterEncryptionKeyRequest
import dev.securetasks.shared.RegisterIdentityRequest
import dev.securetasks.shared.TaskActionRequest
import dev.securetasks.shared.UserDto
import dev.securetasks.shared.WhoAmIResponse
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.createApplicationPlugin
import io.ktor.server.application.install
import io.ktor.server.plugins.BadRequestException
import io.ktor.server.plugins.calllogging.CallLogging
import io.ktor.server.plugins.contentnegotiation.ContentNegotiation
import io.ktor.server.plugins.statuspages.StatusPages
import io.ktor.server.request.receive
import io.ktor.server.response.respond
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.ktor.server.websocket.WebSockets
import io.ktor.server.websocket.pingPeriod
import io.ktor.server.websocket.timeout
import io.ktor.server.websocket.webSocket
import io.ktor.websocket.CloseReason
import io.ktor.websocket.close
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import org.slf4j.LoggerFactory
import javax.sql.DataSource

private val log = LoggerFactory.getLogger("Routes")

/** Every response carries the API version so the app can say "server too old / app too old". */
private val ApiVersionHeader = createApplicationPlugin("ApiVersionHeader") {
    onCall { call ->
        call.response.headers.append(Protocol.HEADER_API_VERSION, Protocol.API_VERSION.toString())
    }
}

/** A real SHA-256 fingerprint: exactly 64 lower-case hex characters. */
private val FINGERPRINT = Regex("^[0-9a-f]{64}$")

/** SHA-256 of zero bytes: what Caddy sends when the connection has NO client certificate. */
private const val SHA256_OF_NOTHING = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

/**
 * Fingerprint of the client certificate Caddy verified on this connection, or null if none.
 * Trustworthy only because the API has no published port: Caddy is the sole entry point and
 * overwrites this header on every request. Without a certificate Caddy sends either its
 * placeholder text or the hash of nothing, so both count as "no certificate".
 */
private fun ApplicationCall.clientCert(): String? =
    request.headers[Protocol.HEADER_CLIENT_CERT_SHA256]?.trim()?.lowercase()
        ?.takeIf { FINGERPRINT.matches(it) && it != SHA256_OF_NOTHING }

private fun ApplicationCall.bearerToken(): String? =
    request.headers[HttpHeaders.Authorization]
        ?.takeIf { it.startsWith("Bearer ") }
        ?.removePrefix("Bearer ")?.trim()?.takeIf { it.isNotEmpty() }

fun Application.module(
    ds: DataSource, accounts: Accounts, org: Org, memberships: Memberships, tasks: Tasks, groups: GroupService,
    policies: PolicyService, attestation: Attestation, dashboard: Dashboard,
    availability: Availability, assistant: Assistant,
) {

    /** The signed-in user: valid session token AND the certificate it was issued to. */
    suspend fun ApplicationCall.user(): UserDto {
        val fp = clientCert()
        val token = bearerToken()
        return withContext(Dispatchers.IO) { accounts.sessionUser(fp, token) }
    }

    install(ContentNegotiation) { json(Json { encodeDefaults = true; ignoreUnknownKeys = true }) }
    install(CallLogging) // method, path, status only: no headers or bodies (passwords, codes) in logs
    install(ApiVersionHeader)
    install(WebSockets) {
        pingPeriod = 20.seconds // keeps the connection alive through Caddy and adb reverse
        timeout = 40.seconds
        maxFrameSize = 64 * 1024L
    }
    install(StatusPages) {
        exception<ApiException> { call, e ->
            call.respond(e.status, ErrorResponse(e.code, e.message))
        }
        exception<BadRequestException> { call, _ ->
            call.respond(HttpStatusCode.BadRequest, ErrorResponse("bad_request", "The request was malformed."))
        }
        exception<Throwable> { call, cause ->
            log.error("Unhandled error", cause)
            // Never leak stack traces or internal messages to clients.
            call.respond(HttpStatusCode.InternalServerError, ErrorResponse("internal_error", "Server error."))
        }
    }

    routing {
        // Laptop-only, read-only web dashboard (https://localhost:8444/dashboard).
        dashboard.routes(this)

        route(Protocol.API_PREFIX) {

            // ---- open to phones without a certificate yet (TLS 1.3 still required by Caddy)

            get("/health") {
                val (dbUp, claimed) = withContext(Dispatchers.IO) {
                    val up = Db.isUp(ds)
                    up to (up && SetupCode.isAdminClaimed(ds))
                }
                call.respond(
                    HealthResponse(
                        status = if (dbUp) "ok" else "degraded",
                        apiVersion = Protocol.API_VERSION,
                        minClientApiVersion = Protocol.MIN_CLIENT_API_VERSION,
                        serverTimeMillis = System.currentTimeMillis(),
                        database = if (dbUp) "up" else "down",
                        adminClaimed = claimed,
                    ),
                )
            }

            post("/enroll/start") {
                val req = call.receive<EnrollStartRequest>()
                call.respond(withContext(Dispatchers.IO) { accounts.start(req) })
            }

            post("/enroll/finish") {
                val req = call.receive<EnrollFinishRequest>()
                call.respond(withContext(Dispatchers.IO) { accounts.finish(req) })
            }

            // ---- need this phone's certificate

            get("/whoami") {
                val fp = call.clientCert()
                    ?: throw ApiException.unauthorized("no_client_certificate", "No client certificate on this connection.")
                call.respond(
                    WhoAmIResponse(
                        clientCertSha256 = fp,
                        clientCertSubject = call.request.headers[Protocol.HEADER_CLIENT_CERT_SUBJECT].orEmpty(),
                    ),
                )
            }

            post("/auth/login") {
                val req = call.receive<LoginRequest>()
                val fp = call.clientCert()
                call.respond(withContext(Dispatchers.IO) { accounts.login(fp, req.password) })
            }

            // ---- need certificate + session token (and they must belong together)

            get("/me") {
                call.respond(call.user())
            }

            // ---- organisation (milestone 3)

            post("/invites") {
                val me = call.user()
                val req = call.receive<CreateInviteRequest>()
                call.respond(withContext(Dispatchers.IO) { org.createInvite(me, req) })
            }

            get("/invites") {
                val me = call.user()
                call.respond(withContext(Dispatchers.IO) { org.invites(me) })
            }

            post("/invites/{id}/accept") {
                val me = call.user()
                val id = call.parameters["id"].orEmpty()
                call.respond(withContext(Dispatchers.IO) { org.respond(me, id, accept = true) })
            }

            post("/invites/{id}/decline") {
                val me = call.user()
                val id = call.parameters["id"].orEmpty()
                call.respond(withContext(Dispatchers.IO) { org.respond(me, id, accept = false) })
            }

            get("/org") {
                val me = call.user()
                call.respond(withContext(Dispatchers.IO) { org.org(me) })
            }

            // ---- signing keys and signed approvals (milestone 3b)

            post("/identity") {
                val me = call.user()
                val req = call.receive<RegisterIdentityRequest>()
                call.respond(withContext(Dispatchers.IO) { memberships.registerIdentity(me, req) })
            }

            post("/encryption-key") {
                val me = call.user()
                val req = call.receive<RegisterEncryptionKeyRequest>()
                call.respond(withContext(Dispatchers.IO) { memberships.registerEncryptionKey(me, req) })
            }

            get("/approvals") {
                val me = call.user()
                call.respond(withContext(Dispatchers.IO) { memberships.waitingForMe(me) })
            }

            post("/approvals") {
                val me = call.user()
                val req = call.receive<CertifyRequest>()
                val fp = call.clientCert()
                call.respond(withContext(Dispatchers.IO) { memberships.certify(me, req, fp) })
            }

            // ---- audit log (milestone 4b)

            get("/audit/mine") {
                val me = call.user()
                call.respond(withContext(Dispatchers.IO) { AuditLog.mine(ds, me) })
            }

            get("/audit/chain") {
                val me = call.user()
                call.respond(withContext(Dispatchers.IO) { AuditLog.chain(ds, me) })
            }

            // ---- live events (milestone 8): needs certificate + session, like every other private route

            webSocket("/events") {
                val me = try {
                    call.user()
                } catch (e: ApiException) {
                    close(CloseReason(CloseReason.Codes.VIOLATED_POLICY, "not signed in"))
                    return@webSocket
                }
                Events.register(me.id, this)
                try {
                    for (frame in incoming) { /* clients don't send anything */ }
                } finally {
                    Events.unregister(me.id, this)
                }
            }

            // ---- policy, attestation, admin (milestone 10)

            get("/policy") {
                call.user()
                call.respond(withContext(Dispatchers.IO) { policies.get() })
            }

            post("/policy") {
                val me = call.user()
                val req = call.receive<PublishPolicyRequest>()
                call.respond(withContext(Dispatchers.IO) { policies.publish(me, req) })
            }

            get("/attestation/challenge") {
                val me = call.user()
                call.respond(withContext(Dispatchers.IO) { attestation.challenge(me) })
            }

            post("/attestation") {
                val me = call.user()
                val req = call.receive<AttestationRequest>()
                val fp = call.clientCert()
                call.respond(withContext(Dispatchers.IO) { attestation.verify(me, fp, req.chainPem) })
            }

            // ---- availability + assistant

            get("/availability/me") {
                val me = call.user()
                call.respond(withContext(Dispatchers.IO) { availability.mine(me) })
            }
            post("/availability/hours") {
                val me = call.user()
                val req = call.receive<WorkHoursDto>()
                call.respond(withContext(Dispatchers.IO) { availability.setHours(me, req) })
            }
            post("/availability/blocks") {
                val me = call.user()
                val req = call.receive<BusyBlockDto>()
                call.respond(withContext(Dispatchers.IO) { availability.addBlock(me, req) })
            }
            post("/availability/blocks/delete") {
                val me = call.user()
                val req = call.receive<IdRequest>()
                call.respond(withContext(Dispatchers.IO) { availability.deleteBlock(me, req.id) })
            }
            get("/assistant/status") {
                call.user()
                call.respond(withContext(Dispatchers.IO) { assistant.status() })
            }
            post("/assistant/chat") {
                val me = call.user()
                val req = call.receive<AssistantRequest>()
                call.respond(withContext(Dispatchers.IO) { assistant.chat(me, req) })
            }

            get("/admin/users") {
                val me = call.user()
                call.respond(withContext(Dispatchers.IO) { policies.users(me) })
            }

            // ---- groups (milestone 6)

            get("/groups") {
                call.user()
                call.respond(withContext(Dispatchers.IO) { groups.list() })
            }

            post("/groups/changes") {
                val me = call.user()
                val req = call.receive<GroupChangeRequest>()
                val fp = call.clientCert()
                call.respond(withContext(Dispatchers.IO) { groups.change(me, req, fp) })
            }

            // ---- end-to-end encrypted tasks (milestone 4a)

            get("/tasks") {
                val me = call.user()
                call.respond(withContext(Dispatchers.IO) { tasks.list(me) })
            }

            post("/tasks/actions") {
                val me = call.user()
                val req = call.receive<TaskActionRequest>()
                val fp = call.clientCert()
                call.respond(withContext(Dispatchers.IO) { tasks.apply(me, req, fp) })
            }

            post("/auth/logout") {
                val token = call.bearerToken()
                withContext(Dispatchers.IO) { accounts.logout(token) }
                call.respond(OkResponse())
            }
        }
    }
}
