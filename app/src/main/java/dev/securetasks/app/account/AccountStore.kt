package dev.securetasks.app.account

import android.content.Context
import dev.securetasks.app.identity.DeviceIdentity
import dev.securetasks.app.identity.SigningKey
import dev.securetasks.app.storage.Vault
import dev.securetasks.shared.EnrollmentLink
import dev.securetasks.shared.LoginResponse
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

    // ------------------------------------------------------------------ trust decisions

    /** SHA-256 of the admin's signing key, remembered the first time this phone saw it. */
    fun trustedAdminKey(): String? =
        db().query("SELECT value FROM trust WHERE name = 'admin_key_sha256'").use { c -> if (c.moveToFirst()) c.getString(0) else null }

    fun rememberAdminKey(sha256Hex: String) {
        db().execSQL("INSERT OR IGNORE INTO trust (name, value) VALUES ('admin_key_sha256', ?)", arrayOf<Any?>(sha256Hex))
    }

    // ------------------------------------------------------------------ session

    /** Signs in: in memory for the screens, and in the encrypted database for the next app start. */
    fun startSession(r: LoginResponse) {
        Session.start(r.token, r.user, r.expiresAtMillis)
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
            } else {
                endSession()
            }
        }
    }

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
