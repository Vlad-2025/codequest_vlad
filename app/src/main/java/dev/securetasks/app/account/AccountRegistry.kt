package dev.securetasks.app.account

import android.content.Context
import java.security.SecureRandom

/**
 * The list of accounts on this phone (for the account switcher). Each account = one person on one
 * company server, with its OWN Keystore keys, certificate, encrypted database and session.
 *
 * Only the list itself lives here, in plain settings: an id, a label (email once registered) and a
 * colour. Everything sensitive stays in that account's encrypted database.
 */
class AccountRegistry(context: Context) {

    data class Entry(val id: String, val label: String, val colorIndex: Int)

    private val app = context.applicationContext
    private val prefs = app.getSharedPreferences("accounts", Context.MODE_PRIVATE)

    init {
        migrateSingleAccount()
    }

    fun list(): List<Entry> = ids().map { id ->
        Entry(id, prefs.getString("label_$id", null) ?: "new account", prefs.getInt("color_$id", 0))
    }

    var activeId: String?
        get() = prefs.getString("active", null)?.takeIf { it in ids() } ?: ids().firstOrNull()
        set(value) { prefs.edit().putString("active", value).commit() }

    fun add(label: String): Entry {
        val id = ByteArray(4).also { SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it) }
        val color = (ids().maxOfOrNull { prefs.getInt("color_$it", 0) } ?: -1) + 1
        prefs.edit()
            .putString("ids", (ids() + id).joinToString(","))
            .putString("label_$id", label)
            .putInt("color_$id", color)
            .commit()
        return Entry(id, label, color)
    }

    fun setLabel(id: String, label: String) {
        prefs.edit().putString("label_$id", label).commit()
    }

    fun remove(id: String) {
        prefs.edit()
            .putString("ids", (ids() - id).joinToString(","))
            .remove("label_$id")
            .remove("color_$id")
            .commit()
        if (prefs.getString("active", null) == id) activeId = ids().firstOrNull()
    }

    private fun ids(): List<String> =
        prefs.getString("ids", "").orEmpty().split(',').filter { it.isNotBlank() }

    /** Before the switcher there was exactly one account, stored under the id "default". */
    private fun migrateSingleAccount() {
        if (ids().isNotEmpty()) return
        val hadDb = app.getDatabasePath("acct_default.db").exists()
        val hadPlain = app.getSharedPreferences("account_default", Context.MODE_PRIVATE).contains("server_url")
        if (hadDb || hadPlain) {
            prefs.edit()
                .putString("ids", "default")
                .putString("label_default", "account")
                .putInt("color_default", 0)
                .putString("active", "default")
                .commit()
        }
    }
}
