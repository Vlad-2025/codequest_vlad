package dev.securetasks.server

import dev.securetasks.shared.ErrorResponse
import dev.securetasks.shared.HealthResponse
import dev.securetasks.shared.Protocol
import dev.securetasks.shared.WhoAmIResponse
import io.ktor.http.HttpStatusCode
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.application.Application
import io.ktor.server.application.createApplicationPlugin
import io.ktor.server.application.install
import io.ktor.server.plugins.calllogging.CallLogging
import io.ktor.server.plugins.contentnegotiation.ContentNegotiation
import io.ktor.server.plugins.statuspages.StatusPages
import io.ktor.server.response.respond
import io.ktor.server.routing.get
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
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

fun Application.module(ds: DataSource) {
    install(ContentNegotiation) { json(Json { encodeDefaults = true }) }
    install(CallLogging) // method, path, status only: no headers or bodies in logs
    install(ApiVersionHeader)
    install(StatusPages) {
        exception<Throwable> { call, cause ->
            log.error("Unhandled error", cause)
            // Never leak stack traces or internal messages to clients.
            call.respond(HttpStatusCode.InternalServerError, ErrorResponse("internal_error"))
        }
    }

    routing {
        route(Protocol.API_PREFIX) {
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

            // Shows which client certificate Caddy verified for this request.
            // Safe only because the API has no published port: Caddy is the sole entry point
            // and overwrites these headers on every request.
            get("/whoami") {
                val fp = call.request.headers[Protocol.HEADER_CLIENT_CERT_SHA256]
                if (fp.isNullOrBlank()) {
                    call.respond(HttpStatusCode.Unauthorized, ErrorResponse("no_client_certificate"))
                    return@get
                }
                call.respond(
                    WhoAmIResponse(
                        clientCertSha256 = fp.lowercase(),
                        clientCertSubject = call.request.headers[Protocol.HEADER_CLIENT_CERT_SUBJECT].orEmpty(),
                    ),
                )
            }
        }
    }
}
