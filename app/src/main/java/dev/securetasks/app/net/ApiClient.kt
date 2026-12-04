package dev.securetasks.app.net

import dev.securetasks.shared.AssistantRequest
import dev.securetasks.shared.AssistantResponse
import dev.securetasks.shared.AssistantStatusDto
import dev.securetasks.shared.BusyBlockDto
import dev.securetasks.shared.IdRequest
import dev.securetasks.shared.MyAvailabilityDto
import dev.securetasks.shared.WorkHoursDto
import dev.securetasks.app.account.AccountStore
import dev.securetasks.shared.AdminUsersResponse
import dev.securetasks.shared.ApprovalsResponse
import dev.securetasks.shared.AttestationReportDto
import dev.securetasks.shared.AttestationRequest
import dev.securetasks.shared.ChallengeDto
import dev.securetasks.shared.PolicyDto
import dev.securetasks.shared.PublishPolicyRequest
import dev.securetasks.shared.AuditResponse
import dev.securetasks.shared.CertifyRequest
import dev.securetasks.shared.CreateInviteRequest
import dev.securetasks.shared.EnrollFinishRequest
import dev.securetasks.shared.EnrollFinishResponse
import dev.securetasks.shared.EnrollStartRequest
import dev.securetasks.shared.EnrollStartResponse
import dev.securetasks.shared.ErrorResponse
import dev.securetasks.shared.EventDto
import dev.securetasks.shared.GroupChangeRequest
import dev.securetasks.shared.GroupsResponse
import dev.securetasks.shared.HealthResponse
import dev.securetasks.shared.InviteDto
import dev.securetasks.shared.InvitesResponse
import dev.securetasks.shared.LoginRequest
import dev.securetasks.shared.LoginResponse
import dev.securetasks.shared.OkResponse
import dev.securetasks.shared.OrgResponse
import dev.securetasks.shared.Protocol
import dev.securetasks.shared.RegisterEncryptionKeyRequest
import dev.securetasks.shared.RegisterIdentityRequest
import dev.securetasks.shared.TaskActionRequest
import dev.securetasks.shared.TasksResponse
import dev.securetasks.shared.UserDto
import dev.securetasks.shared.WhoAmIResponse
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import okhttp3.CertificatePinner
import okhttp3.ConnectionSpec
import okhttp3.Handshake
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.TlsVersion
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import java.io.IOException
import java.net.URI
import java.util.Base64
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext

/**
 * Talks to one company server. Three independent locks on the door:
 *  1. TLS 1.3 only (ConnectionSpec),
 *  2. our trust manager accepts only the pinned company CA,
 *  3. OkHttp's CertificatePinner checks the same pin again on the verified chain.
 * Plus mutual TLS: once the phone has its certificate, it's presented on every connection.
 *
 * Create a NEW ApiClient after installing a certificate: an existing client may reuse a
 * connection that was opened without one.
 */
class ApiClient(account: AccountStore.Account, store: AccountStore) {

    /** Error from the server, with a sentence that can be shown to the user. */
    class ApiError(val code: String, message: String, val httpStatus: Int) : IOException(message)

    private val baseUrl = account.serverUrl.trimEnd('/')
    private val host = URI(baseUrl).host
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    private val jsonType = "application/json".toMediaType()

    private val trustManager = PinnedCaTrustManager(
        pinSha256 = account.caPinSha256,
        initialCa = account.caCert,
        onCaLearned = store::saveCaCert,
    )

    private val client: OkHttpClient = run {
        val ssl = SSLContext.getInstance("TLS").apply {
            init(arrayOf(KeystoreKeyManager(store.identity.tlsAlias)), arrayOf(trustManager), null)
        }
        val tls13Only = ConnectionSpec.Builder(ConnectionSpec.RESTRICTED_TLS)
            .tlsVersions(TlsVersion.TLS_1_3)
            .build()
        val pinner = CertificatePinner.Builder()
            .add(host, "sha256/" + Base64.getEncoder().encodeToString(account.caPinSha256))
            .build()
        OkHttpClient.Builder()
            .sslSocketFactory(ssl.socketFactory, trustManager)
            .connectionSpecs(listOf(tls13Only))
            .certificatePinner(pinner)
            .connectTimeout(5, TimeUnit.SECONDS)
            .callTimeout(20, TimeUnit.SECONDS) // registration sends an email; allow a little time
            .retryOnConnectionFailure(false)
            .build()
    }

    @Volatile
    var lastHandshake: Handshake? = null
        private set

    // ---------------------------------------------------------------- endpoints

    suspend fun health(): HealthResponse = get("/health")

    suspend fun whoAmI(): WhoAmIResponse = get("/whoami")

    suspend fun enrollStart(req: EnrollStartRequest): EnrollStartResponse = post("/enroll/start", req)

    suspend fun enrollFinish(req: EnrollFinishRequest): EnrollFinishResponse = post("/enroll/finish", req)

    suspend fun login(password: String): LoginResponse = post("/auth/login", LoginRequest(password))

    suspend fun me(token: String): UserDto = get("/me", token)

    suspend fun logout(token: String): OkResponse = post("/auth/logout", OkResponse(), token)

    suspend fun createInvite(token: String, email: String, relationship: String): InviteDto =
        post("/invites", CreateInviteRequest(email, relationship), token)

    suspend fun invites(token: String): InvitesResponse = get("/invites", token)

    suspend fun respondInvite(token: String, inviteId: String, accept: Boolean): OkResponse =
        post("/invites/$inviteId/" + (if (accept) "accept" else "decline"), OkResponse(), token)

    suspend fun org(token: String): OrgResponse = get("/org", token)

    suspend fun registerIdentity(token: String, publicKeyBase64: String): OkResponse =
        post("/identity", RegisterIdentityRequest(publicKeyBase64), token)

    suspend fun registerEncryptionKey(token: String, bundle: String, signature: String): OkResponse =
        post("/encryption-key", RegisterEncryptionKeyRequest(bundle, signature), token)

    suspend fun approvals(token: String): ApprovalsResponse = get("/approvals", token)

    suspend fun approve(token: String, req: CertifyRequest): OkResponse = post("/approvals", req, token)

    suspend fun tasks(token: String): TasksResponse = get("/tasks", token)

    suspend fun groups(token: String): GroupsResponse = get("/groups", token)

    suspend fun policy(token: String): PolicyDto = get("/policy", token)

    suspend fun publishPolicy(token: String, statement: String, signature: String): OkResponse =
        post("/policy", PublishPolicyRequest(statement, signature), token)

    suspend fun attestationChallenge(token: String): ChallengeDto = get("/attestation/challenge", token)

    suspend fun attest(token: String, chainPem: List<String>): AttestationReportDto =
        post("/attestation", AttestationRequest(chainPem), token)

    suspend fun adminUsers(token: String): AdminUsersResponse = get("/admin/users", token)

    suspend fun groupChange(token: String, statement: String, signature: String): OkResponse =
        post("/groups/changes", GroupChangeRequest(statement, signature), token)

    suspend fun auditMine(token: String): AuditResponse = get("/audit/mine", token)

    suspend fun auditChain(token: String): AuditResponse = get("/audit/chain", token)

    suspend fun taskAction(token: String, req: TaskActionRequest): OkResponse = post("/tasks/actions", req, token)

    suspend fun myAvailability(token: String): MyAvailabilityDto = get("/availability/me", token)

    suspend fun setWorkHours(token: String, h: WorkHoursDto): OkResponse = post("/availability/hours", h, token)

    suspend fun addBusy(token: String, b: BusyBlockDto): BusyBlockDto = post("/availability/blocks", b, token)

    suspend fun deleteBusy(token: String, id: String): OkResponse = post("/availability/blocks/delete", IdRequest(id), token)

    suspend fun assistantStatus(token: String): AssistantStatusDto = get("/assistant/status", token)

    /** The model runs on the server's CPU: allow up to 3 minutes for an answer. */
    suspend fun ask(token: String, req: AssistantRequest): AssistantResponse =
        exchange("/assistant/chat", json.encodeToString(req), token, slow = true)

    /**
     * Opens the live event connection (WebSocket, same TLS 1.3 + pinning + client certificate).
     * [received] gets content-free events; [ended] is called when the connection ends.
     */
    fun openEvents(token: String, opened: () -> Unit, received: (EventDto) -> Unit, ended: () -> Unit): WebSocket {
        val request = Request.Builder()
            .url(baseUrl + Protocol.API_PREFIX + "/events")
            .header("Authorization", "Bearer $token")
            .build()
        val wsClient = client.newBuilder().pingInterval(20, TimeUnit.SECONDS).build()
        return wsClient.newWebSocket(request, object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) = opened()
            override fun onMessage(webSocket: WebSocket, text: String) {
                runCatching { json.decodeFromString(EventDto.serializer(), text) }.getOrNull()?.let(received)
            }
            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) = ended()
            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) = ended()
        })
    }

    // ---------------------------------------------------------------- plumbing

    private suspend inline fun <reified T> get(path: String, token: String? = null): T =
        exchange(path, null, token)

    private suspend inline fun <reified B, reified T> post(path: String, body: B, token: String? = null): T =
        exchange(path, json.encodeToString(body), token)

    private val slowClient: OkHttpClient by lazy {
        client.newBuilder().callTimeout(180, TimeUnit.SECONDS).readTimeout(180, TimeUnit.SECONDS).build()
    }

    private suspend inline fun <reified T> exchange(path: String, jsonBody: String?, token: String?, slow: Boolean = false): T =
        withContext(Dispatchers.IO) {
            val builder = Request.Builder().url(baseUrl + Protocol.API_PREFIX + path)
            if (jsonBody != null) builder.post(jsonBody.toRequestBody(jsonType))
            if (token != null) builder.header("Authorization", "Bearer $token")
            (if (slow) slowClient else client).newCall(builder.build()).execute().use { response ->
                lastHandshake = response.handshake
                val text = response.body.string()
                if (!response.isSuccessful) {
                    val err = runCatching { json.decodeFromString<ErrorResponse>(text) }.getOrNull()
                    throw ApiError(
                        code = err?.error ?: "http_${response.code}",
                        message = err?.message?.takeIf { it.isNotBlank() } ?: "Server answered HTTP ${response.code}",
                        httpStatus = response.code,
                    )
                }
                json.decodeFromString<T>(text)
            }
        }
}
