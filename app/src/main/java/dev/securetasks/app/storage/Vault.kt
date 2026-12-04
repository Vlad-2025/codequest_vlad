package dev.securetasks.app.storage

import android.app.KeyguardManager
import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Log
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.sqlite.db.SupportSQLiteOpenHelper
import net.zetetic.database.sqlcipher.SupportOpenHelperFactory
import java.security.KeyStore
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * One account's encrypted local database (SQLCipher, AES-256). Every account has its own.
 *
 * - The database key is 32 random bytes, used directly (no password, so no slow key derivation).
 * - That key is stored only encrypted ("wrapped") by an AES-256-GCM key inside the Keystore,
 *   StrongBox if available. The Keystore key works only while the phone is unlocked.
 * - wipe() destroys the Keystore key: even a copy of the database file becomes unreadable.
 */
class Vault private constructor(accountId: String) {

    private val dbName = "acct_$accountId.db"
    private val wrapAlias = "acct_$accountId.db_wrap"
    private val prefsName = "acct_$accountId.vault"

    private var helper: SupportSQLiteOpenHelper? = null

    /** Where the wrapping key lives, for the status screen. */
    @Volatile
    var keyLocation: String? = null
        private set

    @Synchronized
    fun db(context: Context): SupportSQLiteDatabase {
        helper?.let { return it.writableDatabase }
        val app = context.applicationContext
        System.loadLibrary("sqlcipher")
        val passphrase = loadOrCreateKey(app)
        val config = SupportSQLiteOpenHelper.Configuration.builder(app)
            .name(dbName)
            .callback(Schema)
            .build()
        val h = SupportOpenHelperFactory(passphrase).create(config)
        helper = h
        return h.writableDatabase
    }

    /** Crypto-shredding: close, destroy the Keystore key, delete the file and the wrapped key. */
    @Synchronized
    fun wipe(context: Context) {
        val app = context.applicationContext
        runCatching { helper?.close() }
        helper = null
        runCatching { keyStore().deleteEntry(wrapAlias) }
        app.deleteDatabase(dbName)
        app.getSharedPreferences(prefsName, Context.MODE_PRIVATE).edit().clear().commit()
        app.deleteSharedPreferences(prefsName)
        keyLocation = null
    }

    // ------------------------------------------------------------------ key handling

    private fun loadOrCreateKey(app: Context): ByteArray {
        val prefs = app.getSharedPreferences(prefsName, Context.MODE_PRIVATE)
        val stored = prefs.getString(PREF_WRAPPED, null)

        val raw: ByteArray = if (stored != null) {
            try {
                unwrap(stored)
            } catch (e: Exception) {
                // NEVER throw the data away because the key is merely unusable right now (phone locked,
                // e.g. a background run or an app start behind the lock screen). Only a key that is
                // really gone (or permanently invalidated, e.g. screen lock removed) means the data is lost.
                val locked = app.getSystemService(KeyguardManager::class.java)?.isDeviceLocked == true
                val keyGone = runCatching { !keyStore().containsAlias(wrapAlias) }.getOrDefault(false)
                if (locked || !(keyGone || e is KeyPermanentlyInvalidatedException)) {
                    throw VaultLockedException(e)
                }
                Log.w(TAG, "Database key destroyed, the old data can't be read: starting with an empty database", e)
                runCatching { keyStore().deleteEntry(wrapAlias) }
                app.deleteDatabase(dbName)
                createAndStore(prefs)
            }
        } else {
            app.deleteDatabase(dbName) // a file without its key is useless
            createAndStore(prefs)
        }
        keyLocation = describeKey()

        // SQLCipher raw-key format x'<64 hex>': used as the AES key directly.
        val hex = raw.joinToString("") { "%02x".format(it) }
        raw.fill(0)
        return "x'$hex'".toByteArray(Charsets.US_ASCII)
    }

    private fun createAndStore(prefs: SharedPreferences): ByteArray {
        val raw = ByteArray(32).also { SecureRandom().nextBytes(it) }
        createWrapKey()
        prefs.edit().putString(PREF_WRAPPED, wrap(raw)).commit()
        return raw
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private fun createWrapKey() {
        runCatching { keyStore().deleteEntry(wrapAlias) }
        fun generate(strongBox: Boolean) {
            val spec = KeyGenParameterSpec.Builder(wrapAlias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUnlockedDeviceRequired(true)
                .setIsStrongBoxBacked(strongBox)
                .build()
            KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE).run {
                init(spec)
                generateKey()
            }
        }
        try {
            generate(strongBox = true)
        } catch (e: Exception) {
            Log.i(TAG, "StrongBox not usable for the database key, using the secure environment: ${e.javaClass.simpleName}")
            generate(strongBox = false)
        }
    }

    private fun wrapKey(): SecretKey = keyStore().getKey(wrapAlias, null) as SecretKey

    /** Returns "<iv b64>:<ciphertext b64>". The Keystore picks a fresh random IV. */
    private fun wrap(raw: ByteArray): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, wrapKey())
        val ct = cipher.doFinal(raw)
        val b64 = Base64.getEncoder()
        return b64.encodeToString(cipher.iv) + ":" + b64.encodeToString(ct)
    }

    private fun unwrap(stored: String): ByteArray {
        val (iv, ct) = stored.split(':').map { Base64.getDecoder().decode(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, wrapKey(), GCMParameterSpec(128, iv))
        return cipher.doFinal(ct)
    }

    private fun describeKey(): String = runCatching {
        val key = wrapKey()
        val info = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE).getKeySpec(key, KeyInfo::class.java) as KeyInfo
        if (Build.VERSION.SDK_INT >= 31) {
            when (info.securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox"
                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "secure environment (TEE)"
                else -> "software"
            }
        } else {
            @Suppress("DEPRECATION")
            if (info.isInsideSecureHardware) "secure hardware" else "software"
        }
    }.getOrDefault("unknown")

    // ------------------------------------------------------------------ schema

    private object Schema : SupportSQLiteOpenHelper.Callback(5) {
        override fun onCreate(db: SupportSQLiteDatabase) {
            db.execSQL(
                """
                CREATE TABLE account (
                    id           INTEGER PRIMARY KEY CHECK (id = 1),
                    server_url   TEXT NOT NULL,
                    ca_pin       BLOB NOT NULL,
                    ca_cert      BLOB,
                    email        TEXT,
                    role         TEXT,
                    invite_token TEXT
                )
                """.trimIndent(),
            )
            db.execSQL(
                """
                CREATE TABLE session (
                    id         INTEGER PRIMARY KEY CHECK (id = 1),
                    token      TEXT    NOT NULL,
                    user_id    TEXT    NOT NULL,
                    email      TEXT    NOT NULL,
                    role       TEXT    NOT NULL,
                    expires_at INTEGER NOT NULL
                )
                """.trimIndent(),
            )
            createTrust(db)
            createTaskTables(db)
            createAudit(db)
            createSeen(db)
        }

        override fun onUpgrade(db: SupportSQLiteDatabase, oldVersion: Int, newVersion: Int) {
            if (oldVersion < 2) {
                db.execSQL("ALTER TABLE account ADD COLUMN invite_token TEXT")
                createTrust(db)
            }
            if (oldVersion < 3) createTaskTables(db)
            if (oldVersion < 4) createAudit(db)
            if (oldVersion < 5) createSeen(db)
        }

        /** Last status this phone saw per task, to notify only about real changes. */
        private fun createSeen(db: SupportSQLiteDatabase) {
            db.execSQL("CREATE TABLE seen_status (task_id TEXT PRIMARY KEY, status TEXT NOT NULL)")
        }

        /** This account's own hash-chained audit log (same rules as the server's). */
        private fun createAudit(db: SupportSQLiteDatabase) {
            db.execSQL(
                """
                CREATE TABLE audit (
                    seq            INTEGER PRIMARY KEY,
                    at_millis      INTEGER NOT NULL,
                    actor          TEXT    NOT NULL,
                    action         TEXT    NOT NULL,
                    target         TEXT    NOT NULL,
                    statement_hash TEXT    NOT NULL,
                    prev_hash      TEXT    NOT NULL,
                    entry_hash     TEXT    NOT NULL
                )
                """.trimIndent(),
            )
        }

        /**
         * enc_keys:  this account's X25519 + ML-KEM-768 private keys (never leave this database).
         * task_keys: unwrapped task keys, kept here instead of the post-quantum unwrap each time; the
         *            database itself is locked by the unlocked-device-only Keystore key. Deleted with the task.
         * meta:      small counters, e.g. the signed-statement sequence number.
         */
        private fun createTaskTables(db: SupportSQLiteDatabase) {
            db.execSQL("CREATE TABLE enc_keys (id INTEGER PRIMARY KEY CHECK (id = 1), x25519_private BLOB NOT NULL, mlkem_private BLOB NOT NULL)")
            db.execSQL("CREATE TABLE task_keys (task_id TEXT PRIMARY KEY, task_key BLOB NOT NULL)")
            db.execSQL("CREATE TABLE meta (name TEXT PRIMARY KEY, value INTEGER NOT NULL)")
        }

        /** Things this phone decided to trust, e.g. the admin's signing key the first time it saw it. */
        private fun createTrust(db: SupportSQLiteDatabase) {
            db.execSQL("CREATE TABLE trust (name TEXT PRIMARY KEY, value TEXT NOT NULL)")
        }
    }

    /** The database key can't be used right now (usually: the phone is locked). Nothing was deleted. */
    class VaultLockedException(cause: Throwable) :
        IllegalStateException("This account's database is locked: unlock the phone and try again.", cause)

    companion object {
        private const val TAG = "Vault"
        private const val PREF_WRAPPED = "wrapped_db_key"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private val open = HashMap<String, Vault>()

        /** One Vault object per account, so the database is opened only once. */
        @Synchronized
        fun of(accountId: String): Vault = open.getOrPut(accountId) { Vault(accountId) }
    }
}
