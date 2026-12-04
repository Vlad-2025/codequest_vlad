package dev.securetasks.app.account

import android.content.Context
import dev.securetasks.app.identity.DeviceIdentity
import dev.securetasks.app.identity.SigningKey
import dev.securetasks.app.storage.Vault
import dev.securetasks.shared.Audit
import dev.securetasks.shared.AuditEntryDto
import dev.securetasks.shared.EnrollmentLink
import dev.securetasks.shared.LoginResponse
import dev.securetasks.shared.OrgPolicy
import dev.securetasks.shared.TaskCrypto
import dev.securetasks.shared.UserDto
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64

/**
 * One account's settings and session, stored in that account's encrypted database (see Vault),
 * plus its own TLS key (see DeviceIdentity). Accounts never share anything.
 */
class AccountStore(context: Context, val accountId: String) {

    class Account(
        val serverUrl: String,
        val caPinSha256: ByteArray,
        val caCert: X509Certificate?,
        /** Set once this account is registered on the server. */
        val email: String?,
        val role: String?,
        /** From the invite link this account was added with; sent once when registering. */
        val inviteToken: String?,
    )

    private val app = context.applicationContext
    private val vault = Vault.of(accountId)
    val identity = DeviceIdentity(accountId)
    val signingKey = SigningKey(accountId)

    /** Where this account's database key lives, for the status screen. */
    val databaseKeyLocation: String? get() = vault.keyLocation

    init {
        if (accountId == "default") migrateFromPlainSettings()
    }

    private fun db() = vault.db(app)

    fun load(): Account? {
        db().query("SELECT server_url, ca_pin, ca_cert, email, role, invite_token FROM account WHERE id = 1").use { c ->
            if (!c.moveToFirst()) return null
            val ca = if (c.isNull(2)) null else CertificateFactory.getInstance("X.509")
                .generateCertificate(ByteArrayInputStream(c.getBlob(2))) as X509Certificate
            return Account(
                serverUrl = c.getString(0),
                caPinSha256 = c.getBlob(1),
                caCert = ca,
                email = if (c.isNull(3)) null else c.getString(3),
                role = if (c.isNull(4)) null else c.getString(4),
                inviteToken = if (c.isNull(5)) null else c.getString(5),
            )
        }
    }

    fun saveEnrollment(link: EnrollmentLink) {
        val db = db()
        db.execSQL("DELETE FROM session")
        db.execSQL("DELETE FROM account")
        db.execSQL(
            "INSERT INTO account (id, server_url, ca_pin, invite_token) VALUES (1, ?, ?, ?)",
            arrayOf<Any?>(link.serverUrl, link.caSpkiSha256, link.inviteToken),
        )
    }

    fun saveCaCert(cert: X509Certificate) {
        db().execSQL("UPDATE account SET ca_cert = ? WHERE id = 1", arrayOf<Any?>(cert.encoded))
    }

    fun saveUser(user: UserDto) {
        // The invite token has done its job once the account exists.
        db().execSQL("UPDATE account SET email = ?, role = ?, invite_token = NULL WHERE id = 1", arrayOf<Any?>(user.email, user.role))
    }

    // ------------------------------------------------------------------ task encryption keys

    /** This account's encryption key pair (created once, kept only in the encrypted database). */
    fun encryptionKeys(): TaskCrypto.KeyPair {
        db().query("SELECT x25519_private, mlkem_private FROM enc_keys WHERE id = 1").use { c ->
            if (c.moveToFirst()) return TaskCrypto.KeyPair(c.getBlob(0), c.getBlob(1))
        }
        val kp = TaskCrypto.generateKeyPair()
        db().execSQL("INSERT INTO enc_keys (id, x25519_private, mlkem_private) VALUES (1, ?, ?)", arrayOf<Any?>(kp.x25519Private, kp.mlkemPrivate))
        return kp
    }

    fun cachedTaskKey(taskId: String): ByteArray? =
        db().query("SELECT task_key FROM task_keys WHERE task_id = ?", arrayOf<Any?>(taskId)).use { c -> if (c.moveToFirst()) c.getBlob(0) else null }

    fun cacheTaskKey(taskId: String, key: ByteArray) {
        db().execSQL("INSERT OR REPLACE INTO task_keys (task_id, task_key) VALUES (?, ?)", arrayOf<Any?>(taskId, key))
    }

    /** Crypto-shredding on the phone: without this key the task can never be decrypted here again. */
    fun forgetTaskKey(taskId: String) {
        db().execSQL("DELETE FROM task_keys WHERE task_id = ?", arrayOf<Any?>(taskId))
    }

    /** Counter for signed statements: always higher than the last one, even after a clock change. */
    @Synchronized
    fun nextSeq(): Long {
        val last = db().query("SELECT value FROM meta WHERE name = 'seq'").use { c -> if (c.moveToFirst()) c.getLong(0) else 0L }
        val next = maxOf(last + 1, System.currentTimeMillis())
        db().execSQL("INSERT OR REPLACE INTO meta (name, value) VALUES ('seq', ?)", arrayOf<Any?>(next))
        return next
    }

    // ------------------------------------------------------------------ local audit log

    /** Appends to this account's hash-chained log on the phone. */
    @Synchronized
    fun audit(action: String, target: String, statementHash: String? = null) {
        val db = db()
        val (lastSeq, lastHash) = db.query("SELECT seq, entry_hash FROM audit ORDER BY seq DESC LIMIT 1").use { c ->
            if (c.moveToFirst()) c.getLong(0) to c.getString(1) else 0L to Audit.GENESIS
        }
        val seq = lastSeq + 1
        val at = System.currentTimeMillis()
        val actor = Session.user?.id ?: "-"
        val st = statementHash ?: "-"
        val hash = Audit.entryHash(lastHash, seq, at, actor, action, target, st)
        db.execSQL(
            "INSERT INTO audit (seq, at_millis, actor, action, target, statement_hash, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            arrayOf<Any?>(seq, at, actor, action, target, st, lastHash, hash),
        )
    }

    fun auditEntries(): List<AuditEntryDto> =
        db().query("SELECT seq, at_millis, actor, action, target, statement_hash, prev_hash, entry_hash FROM audit ORDER BY seq").use { c ->
            val out = ArrayList<AuditEntryDto>()
            while (c.moveToNext()) {
                out += AuditEntryDto(c.getLong(0), c.getLong(1), c.getString(2), c.getString(3), c.getString(4),
                    c.getString(5), c.getString(6), c.getString(7))
            }
            out
        }

    // ------------------------------------------------------------------ trust decisions

    /** SHA-256 of the admin's signing key, remembered the first time this phone saw it. */
    fun trustedAdminKey(): String? =
        db().query("SELECT value FROM trust WHERE name = 'admin_key_sha256'").use { c -> if (c.moveToFirst()) c.getString(0) else null }

    /** The server's audit-signing key, remembered the first time this phone saw it. */
    fun trustedServerAuditKey(): String? =
        db().query("SELECT value FROM trust WHERE name = 'server_audit_key'").use { c -> if (c.moveToFirst()) c.getString(0) else null }

    fun rememberServerAuditKey(base64: String) {
        db().execSQL("INSERT OR IGNORE INTO trust (name, value) VALUES ('server_audit_key', ?)", arrayOf<Any?>(base64))
    }

    fun rememberAdminKey(sha256Hex: String) {
        db().execSQL("INSERT OR IGNORE INTO trust (name, value) VALUES ('admin_key_sha256', ?)", arrayOf<Any?>(sha256Hex))
    }

    // ------------------------------------------------------------------ session

    /** Signs in: in memory for the screens, and in the encrypted database for the next app start. */
    fun startSession(r: LoginResponse) {
        Session.start(r.token, r.user, r.expiresAtMillis)
        touch()
        db().execSQL(
            "INSERT OR REPLACE INTO session (id, token, user_id, email, role, expires_at) VALUES (1, ?, ?, ?, ?, ?)",
            arrayOf<Any?>(r.token, r.user.id, r.user.email, r.user.role, r.expiresAtMillis),
        )
    }

    /** Called when the app starts or switches to this account: brings back a session that hasn't expired. */
    fun restoreSession() {
        Session.clear()
        db().query("SELECT token, user_id, email, role, expires_at FROM session WHERE id = 1").use { c ->
            if (!c.moveToFirst()) return
            val expires = c.getLong(4)
            if (expires > System.currentTimeMillis()) {
                Session.start(c.getString(0), UserDto(c.getString(1), c.getString(2), c.getString(3)), expires)
                touch()
            } else {
                endSession()
            }
        }
    }

    /** The saved session without touching the screen's Session (for the background check). */
    fun storedSession(): Pair<String, UserDto>? =
        db().query("SELECT token, user_id, email, role, expires_at FROM session WHERE id = 1").use { c ->
            if (!c.moveToFirst() || c.getLong(4) <= System.currentTimeMillis()) null
            else c.getString(0) to UserDto(c.getString(1), c.getString(2), c.getString(3))
        }

    fun seenStatuses(): Map<String, String> =
        db().query("SELECT task_id, status FROM seen_status").use { c ->
            buildMap { while (c.moveToNext()) put(c.getString(0), c.getString(1)) }
        }

    fun setSeen(taskId: String, status: String) {
        db().execSQL("INSERT OR REPLACE INTO seen_status (task_id, status) VALUES (?, ?)", arrayOf<Any?>(taskId, status))
    }

    /** False until the first sync: then we only record what exists, without a flood of notifications. */
    fun watchStarted(): Boolean =
        db().query("SELECT value FROM meta WHERE name = 'watch_started'").use { c -> c.moveToFirst() }

    fun markWatchStarted() {
        db().execSQL("INSERT OR REPLACE INTO meta (name, value) VALUES ('watch_started', 1)")
    }

    // ------------------------------------------------------------------ policy + inactivity

    /** The last admin-signed policy this phone verified (statement text), kept for offline use. */
    fun localPolicy(): OrgPolicy? =
        db().query("SELECT value FROM trust WHERE name = 'policy'").use { c ->
            if (c.moveToFirst()) runCatching { OrgPolicy.parse(c.getString(0)).first }.getOrNull() else null
        }

    fun saveLocalPolicy(statement: String) {
        db().execSQL("INSERT OR REPLACE INTO trust (name, value) VALUES ('policy', ?)", arrayOf<Any?>(statement))
    }

    /** Remembers that the account was just used (for the inactivity wipe). */
    fun touch() {
        db().execSQL("INSERT OR REPLACE INTO meta (name, value) VALUES ('last_used', ?)", arrayOf<Any?>(System.currentTimeMillis()))
    }

    fun lastUsed(): Long? =
        db().query("SELECT value FROM meta WHERE name = 'last_used'").use { c -> if (c.moveToFirst()) c.getLong(0) else null }

    fun endSession() {
        Session.clear()
        db().execSQL("DELETE FROM session")
    }

    /** Remove this account from the phone: destroy its keys and its encrypted database. */
    fun destroy() {
        Session.clear()
        identity.deleteKey()
        signingKey.delete()
        vault.wipe(app)
    }

    // ------------------------------------------------------------------ migration

    /** Milestones 1-2a kept the single account in plain settings: move it in once, then delete them. */
    private fun migrateFromPlainSettings() {
        val old = app.getSharedPreferences("account_default", Context.MODE_PRIVATE)
        val url = old.getString("server_url", null) ?: return
        val pin = old.getString("ca_pin_sha256", null)?.let { Base64.getDecoder().decode(it) }
        if (pin != null) {
            val db = db()
            db.execSQL("DELETE FROM account")
            db.execSQL(
                "INSERT INTO account (id, server_url, ca_pin, ca_cert, email, role) VALUES (1, ?, ?, ?, ?, ?)",
                arrayOf<Any?>(
                    url,
                    pin,
                    old.getString("ca_cert_der", null)?.let { Base64.getDecoder().decode(it) },
                    old.getString("email", null),
                    old.getString("role", null),
                ),
            )
        }
        old.edit().clear().commit()
        app.deleteSharedPreferences("account_default")
    }
}
