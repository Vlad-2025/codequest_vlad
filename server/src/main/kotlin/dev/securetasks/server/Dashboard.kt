package dev.securetasks.server

import dev.securetasks.shared.Audit
import dev.securetasks.shared.Membership
import dev.securetasks.shared.OkResponse
import dev.securetasks.shared.OrgPolicy
import io.ktor.http.ContentType
import io.ktor.http.Cookie
import io.ktor.http.HttpStatusCode
import io.ktor.http.withCharset
import io.ktor.server.application.ApplicationCall
import io.ktor.server.request.receive
import io.ktor.server.response.respond
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.route
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import org.slf4j.LoggerFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.sql.Connection
import java.sql.ResultSet
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import javax.sql.DataSource

// ------------------------------------------------------------------ what the dashboard shows

@Serializable data class DashLogin(val password: String)

@Serializable data class DashOverview(
    val serverUrl: String,
    val database: String,
    val people: Int, val certified: Int, val pending: Int,
    val activeDevices: Int, val activeSessions: Int,
    val tasksOpen: Int, val tasksInProgress: Int, val tasksDone: Int,
    val groups: Int,
    val policy: DashPolicy,
    val audit: DashAuditSummary,
)

@Serializable data class DashPolicy(
    val published: Boolean, val version: Int, val signatureOk: Boolean?, val updatedAtMillis: Long?,
    val screenCapture: String, val usbDebugging: String, val attestation: String,
    val minPatch: String, val inviteDays: Int, val inactivityDays: Int, val appDigest: String,
)

@Serializable data class DashAuditSummary(
    val entries: Int, val chainOk: Boolean, val chainProblem: String?,
    val signedHeads: Int, val headsOk: Boolean, val blockedOrReported: Int,
)

@Serializable data class DashPerson(
    val email: String, val role: String, val membership: String, val keyCode: String?,
    val activeDevices: Int, val lastLoginMillis: Long?, val lockedUntilMillis: Long?,
    val deviceCheck: Boolean?, val deviceCheckDetail: String, val createdMillis: Long,
)

@Serializable data class DashTask(
    val id: String, val status: String, val creator: String, val recipients: Int, val maxDepth: Int,
    val parentId: String?, val subtasks: Int, val subtasksDone: Int, val autoDone: Boolean,
    val ciphertextBytes: Int, val version: Int, val updatedMillis: Long,
)

@Serializable data class DashGroup(val name: String, val leader: String, val members: List<String>, val createdMillis: Long)

@Serializable data class DashDevice(
    val fingerprint: String, val owner: String, val subject: String, val notAfterMillis: Long,
    val revoked: Boolean, val attestOk: Boolean?, val attestDetail: String, val attestAtMillis: Long?, val createdMillis: Long,
)

@Serializable data class DashAuditEntry(
    val seq: Long, val atMillis: Long, val actor: String, val action: String, val target: String,
    val statementHash: String, val entryHash: String, val ok: Boolean, val signedHead: Boolean?,
)

@Serializable data class DashAudit(val summary: DashAuditSummary, val entries: List<DashAuditEntry>)

/**
 * Read-only web dashboard for the laptop that runs the server (https://localhost:8444).
 *
 * Why it is safe:
 *  - Caddy publishes 8444 on 127.0.0.1 only, and the phone port (8443) answers 404 for /dashboard.
 *    Caddy marks requests from 8444 with a header it overwrites; anything without it gets 404.
 *  - READ-ONLY. Every change (policy, approvals, tasks) still needs a signature from a phone,
 *    so a stolen dashboard password can't weaken anything.
 *  - Task titles/contents aren't shown because the server can't read them (end-to-end encrypted).
 *  - Password from infra/secrets/dashboard_password (same laptop as the database: no new weak spot);
 *    5 wrong tries -> locked 60 s; sessions: random cookie, HttpOnly, Secure, SameSite=Strict, 30 min idle.
 *  - Logins and failed logins go into the audit log.
 */
class Dashboard(private val ds: DataSource, private val serverUrl: String, private val password: String?) {
    private val log = LoggerFactory.getLogger(Dashboard::class.java)
    private val random = SecureRandom()
    private val sessions = ConcurrentHashMap<String, Long>() // sha256(token) -> expires at
    @Volatile private var failures = 0
    @Volatile private var lockedUntil = 0L

    private fun sha256(s: String): ByteArray = MessageDigest.getInstance("SHA-256").digest(s.toByteArray())
    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    // ---------------------------------------------------------------- auth

    @Synchronized
    fun login(given: String): String {
        val now = System.currentTimeMillis()
        if (password == null) throw ApiException(HttpStatusCode.ServiceUnavailable, "no_password", "Dashboard password not configured (run dev-up.sh).")
        if (now < lockedUntil) throw ApiException(HttpStatusCode.TooManyRequests, "locked", "Too many wrong passwords. Wait a minute.")
        if (!MessageDigest.isEqual(sha256(given), sha256(password))) {
            failures++
            if (failures >= 5) { lockedUntil = now + 60_000; failures = 0 }
            AuditLog.append(ds, null, "dashboard_login_failed", "laptop dashboard")
            throw ApiException.unauthorized("bad_password", "Wrong password.")
        }
        failures = 0
        val token = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32).also(random::nextBytes))
        sessions.entries.removeIf { it.value < now }
        sessions[hex(sha256(token))] = now + IDLE_MILLIS
        AuditLog.append(ds, null, "dashboard_login", "laptop dashboard")
        log.info("Dashboard login")
        return token
    }

    fun logout(token: String?) { if (token != null) sessions.remove(hex(sha256(token))) }

    fun check(token: String?) {
        val key = token?.let { hex(sha256(it)) }
        val now = System.currentTimeMillis()
        val exp = key?.let { sessions[it] }
        if (key == null || exp == null || exp < now) {
            key?.let(sessions::remove)
            throw ApiException.unauthorized("dashboard_login", "Sign in to the dashboard.")
        }
        sessions[key] = now + IDLE_MILLIS // sliding idle timeout
    }

    // ---------------------------------------------------------------- data (read-only)

    private fun <T> query(c: Connection, sql: String, map: (ResultSet) -> T): List<T> =
        c.prepareStatement(sql).use { ps -> ps.executeQuery().use { rs -> buildList { while (rs.next()) add(map(rs)) } } }

    private fun count(c: Connection, sql: String): Int = query(c, sql) { it.getInt(1) }.first()

    fun overview(): DashOverview = ds.connection.use { c ->
        val status = query(c, "SELECT status, count(*) FROM tasks WHERE NOT deleted GROUP BY status") { it.getString(1) to it.getInt(2) }.toMap()
        DashOverview(
            serverUrl = serverUrl,
            database = if (Db.isUp(ds)) "up" else "down",
            people = count(c, "SELECT count(*) FROM users"),
            certified = count(c, "SELECT count(*) FROM users WHERE membership = 'certified'"),
            pending = count(c, "SELECT count(*) FROM users WHERE membership = 'pending'"),
            activeDevices = count(c, "SELECT count(*) FROM devices WHERE revoked_at IS NULL AND not_after > now()"),
            activeSessions = count(c, "SELECT count(*) FROM sessions WHERE expires_at > now()"),
            tasksOpen = status["open"] ?: 0, tasksInProgress = status["in_progress"] ?: 0, tasksDone = status["done"] ?: 0,
            groups = count(c, "SELECT count(*) FROM groups"),
            policy = policy(c),
            audit = auditCheck(c).first,
        )
    }

    private fun policy(c: Connection): DashPolicy {
        val row = query(c, "SELECT statement, signature, updated_at FROM org_policy WHERE id = 1") {
            Triple(it.getString(1), it.getBytes(2), it.getTimestamp(3).time)
        }.firstOrNull()
        val p = row?.let { runCatching { OrgPolicy.parse(it.first).first }.getOrNull() } ?: OrgPolicy.DEFAULT
        // Re-check the admin's signature now (not only when it was published).
        val sigOk = row?.let { (statement, sig, _) ->
            val key = query(c, "SELECT identity_key FROM users WHERE role = 'admin' AND identity_key IS NOT NULL") { it.getBytes(1) }.firstOrNull()
            key != null && Membership.verify(Base64.getEncoder().encodeToString(key), statement, Base64.getEncoder().encodeToString(sig))
        }
        return DashPolicy(row != null, p.version, sigOk, row?.third, p.screenCapture, p.usbDebugging, p.attestation,
            p.minPatch, p.inviteDays, p.inactivityDays, p.appDigest)
    }

    fun people(): List<DashPerson> = ds.connection.use { c ->
        query(c, """
            SELECT u.email, u.role, u.membership, u.identity_key, u.locked_until, u.created_at,
                   (SELECT count(*) FROM devices d WHERE d.user_id = u.id AND d.revoked_at IS NULL AND d.not_after > now()),
                   (SELECT max(s.created_at) FROM sessions s WHERE s.user_id = u.id),
                   d.attest_ok, d.attest_report
            FROM users u
            LEFT JOIN LATERAL (
                SELECT attest_ok, attest_report FROM devices
                WHERE user_id = u.id AND revoked_at IS NULL AND not_after > now()
                ORDER BY attest_at DESC NULLS LAST LIMIT 1
            ) d ON true
            ORDER BY u.role, u.email
        """.trimIndent()) { rs ->
            DashPerson(
                email = rs.getString(1), role = rs.getString(2), membership = rs.getString(3),
                keyCode = rs.getBytes(4)?.let { Membership.safetyCode(Base64.getEncoder().encodeToString(it)) },
                lockedUntilMillis = rs.getTimestamp(5)?.time?.takeIf { it > System.currentTimeMillis() },
                createdMillis = rs.getTimestamp(6).time,
                activeDevices = rs.getInt(7),
                lastLoginMillis = rs.getTimestamp(8)?.time,
                deviceCheck = rs.getObject(9) as Boolean?,
                deviceCheckDetail = rs.getString(10).orEmpty(),
            )
        }
    }

    fun tasks(): List<DashTask> = ds.connection.use { c ->
        query(c, """
            SELECT t.id, t.status, u.email,
                   (SELECT count(*) FROM task_recipients r WHERE r.task_id = t.id),
                   coalesce((SELECT max(depth) FROM task_recipients r WHERE r.task_id = t.id), 0),
                   t.parent_id,
                   (SELECT count(*) FROM tasks s WHERE s.parent_id = t.id AND NOT s.deleted),
                   (SELECT count(*) FROM tasks s WHERE s.parent_id = t.id AND NOT s.deleted AND s.status = 'done'),
                   t.auto_done, octet_length(t.ciphertext), t.version, t.updated_at
            FROM tasks t JOIN users u ON u.id = t.creator_id
            WHERE NOT t.deleted
            ORDER BY t.updated_at DESC LIMIT 500
        """.trimIndent()) { rs ->
            DashTask(rs.getString(1), rs.getString(2), rs.getString(3), rs.getInt(4), rs.getInt(5), rs.getString(6),
                rs.getInt(7), rs.getInt(8), rs.getBoolean(9), rs.getInt(10), rs.getInt(11), rs.getTimestamp(12).time)
        }
    }

    fun groups(): List<DashGroup> = ds.connection.use { c ->
        query(c, """
            SELECT g.name, l.email, g.created_at,
                   coalesce(string_agg(m.email || ' (' || gm.role || ')', '|' ORDER BY gm.role, m.email), '')
            FROM groups g
            JOIN users l ON l.id = g.leader_id
            LEFT JOIN group_members gm ON gm.group_id = g.id
            LEFT JOIN users m ON m.id = gm.user_id
            GROUP BY g.id, g.name, l.email, g.created_at
            ORDER BY g.name
        """.trimIndent()) { rs ->
            DashGroup(rs.getString(1), rs.getString(2), rs.getString(4).split('|').filter { it.isNotBlank() }, rs.getTimestamp(3).time)
        }
    }

    fun devices(): List<DashDevice> = ds.connection.use { c ->
        query(c, """
            SELECT d.cert_sha256, u.email, d.subject, d.not_after, d.revoked_at IS NOT NULL,
                   d.attest_ok, d.attest_report, d.attest_at, d.created_at
            FROM devices d JOIN users u ON u.id = d.user_id
            ORDER BY d.created_at DESC
        """.trimIndent()) { rs ->
            DashDevice(rs.getString(1), rs.getString(2), rs.getString(3), rs.getTimestamp(4).time, rs.getBoolean(5),
                rs.getObject(6) as Boolean?, rs.getString(7).orEmpty(), rs.getTimestamp(8)?.time, rs.getTimestamp(9).time)
        }
    }

    fun audit(): DashAudit = ds.connection.use { c -> auditCheck(c).let { (s, e) -> DashAudit(s, e.asReversed().take(2000)) } }

    /**
     * Re-verifies the WHOLE chain from the database rows: every hash, every link, and the server's
     * signature on every head. Someone editing rows directly in PostgreSQL shows up here in red.
     */
    private fun auditCheck(c: Connection): Pair<DashAuditSummary, List<DashAuditEntry>> {
        val rows = query(c, """
            SELECT a.seq, a.at_millis, a.actor, a.action, a.target, a.statement_hash, a.prev_hash, a.entry_hash, u.email
            FROM audit_log a LEFT JOIN users u ON u.id::text = a.actor
            ORDER BY a.seq
        """.trimIndent()) { rs ->
            listOf(rs.getLong(1), rs.getLong(2), rs.getString(3), rs.getString(4), rs.getString(5),
                rs.getString(6), rs.getString(7), rs.getString(8), rs.getString(9))
        }
        val heads = query(c, "SELECT seq, entry_hash, at_millis, signature FROM audit_heads") { rs ->
            rs.getLong(1) to AuditLog.verifyHead(rs.getLong(1), rs.getString(2), rs.getLong(3), rs.getBytes(4))
        }.toMap()
        var prev = Audit.GENESIS
        var expectSeq = 1L
        var problem: String? = null
        val out = rows.map { r ->
            val seq = r[0] as Long; val at = r[1] as Long; val actor = r[2] as String; val action = r[3] as String
            val target = r[4] as String; val st = r[5] as String; val prevHash = r[6] as String; val hash = r[7] as String
            val ok = seq == expectSeq && prevHash == prev && Audit.entryHash(prevHash, seq, at, actor, action, target, st) == hash
            if (!ok && problem == null) problem = when {
                seq != expectSeq -> "entry $expectSeq is missing"
                prevHash != prev -> "link broken at entry $seq"
                else -> "entry $seq was altered"
            }
            // A head must also sign exactly the hash this entry has now.
            val head = heads[seq]
            prev = hash; expectSeq = seq + 1
            DashAuditEntry(seq, at, (r[8] as String?) ?: if (actor == "-") "server" else actor, action, target, st, hash, ok, head)
        }
        val headsOk = heads.values.all { it } &&
            query(c, "SELECT h.seq FROM audit_heads h JOIN audit_log a ON a.seq = h.seq WHERE a.entry_hash <> h.entry_hash") { it.getLong(1) }.isEmpty()
        val summary = DashAuditSummary(
            entries = out.size, chainOk = problem == null, chainProblem = problem,
            signedHeads = heads.size, headsOk = headsOk,
            blockedOrReported = out.count { it.action.startsWith("would_have_blocked") || it.action.contains("refused") || it.action.endsWith("_failed") },
        )
        return summary to out
    }

    // ---------------------------------------------------------------- routes

    fun routes(root: Route) = with(root) {
        route("/dashboard") {
            get { call.respondPage("index.html", ContentType.Text.Html) }
            get("/app.js") { call.respondPage("app.js", ContentType.Text.JavaScript) }
            get("/app.css") { call.respondPage("app.css", ContentType.Text.CSS) }

            post("/login") {
                call.fromDashboardPort()
                val req = call.receive<DashLogin>()
                val token = withContext(Dispatchers.IO) { login(req.password) }
                call.response.cookies.append(Cookie(COOKIE, token, maxAge = (IDLE_MILLIS / 1000).toInt(), path = "/dashboard",
                    secure = true, httpOnly = true, extensions = mapOf("SameSite" to "Strict")))
                call.respond(OkResponse())
            }
            post("/logout") {
                call.fromDashboardPort()
                logout(call.request.cookies[COOKIE])
                call.response.cookies.append(Cookie(COOKIE, "", maxAge = 0, path = "/dashboard", secure = true, httpOnly = true,
                    extensions = mapOf("SameSite" to "Strict")))
                call.respond(OkResponse())
            }
            route("/api") {
                get("/overview") { call.authed(); call.respond(withContext(Dispatchers.IO) { overview() }) }
                get("/people") { call.authed(); call.respond(withContext(Dispatchers.IO) { people() }) }
                get("/tasks") { call.authed(); call.respond(withContext(Dispatchers.IO) { tasks() }) }
                get("/groups") { call.authed(); call.respond(withContext(Dispatchers.IO) { groups() }) }
                get("/devices") { call.authed(); call.respond(withContext(Dispatchers.IO) { devices() }) }
                get("/audit") { call.authed(); call.respond(withContext(Dispatchers.IO) { audit() }) }
            }
        }
    }

    /** Only requests that came in through Caddy's laptop-only port 8444 (Caddy sets and overwrites this header). */
    private fun ApplicationCall.fromDashboardPort() {
        if (request.headers[LISTENER_HEADER] != "8444") throw ApiException(HttpStatusCode.NotFound, "not_found", "Not found.")
    }

    private fun ApplicationCall.authed() {
        fromDashboardPort()
        check(request.cookies[COOKIE])
    }

    private suspend fun ApplicationCall.respondPage(name: String, type: ContentType) {
        fromDashboardPort()
        val text = Dashboard::class.java.getResourceAsStream("/dashboard/$name")?.use { it.readBytes().decodeToString() }
            ?: throw ApiException(HttpStatusCode.NotFound, "not_found", "Not found.")
        respondText(text, type.withCharset(Charsets.UTF_8))
    }

    companion object {
        const val COOKIE = "st_dash"
        const val LISTENER_HEADER = "X-SecureTasks-Listener"
        private const val IDLE_MILLIS = 30 * 60 * 1000L
    }
}
