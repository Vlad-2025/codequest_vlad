package dev.securetasks.app.storage

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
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
 * The account's encrypted local database (SQLCipher, AES-256).
 *
 * - The database key is 32 random bytes, used directly (no password, so no slow key derivation).
 * - That key is stored only encrypted ("wrapped") by an AES-256-GCM key inside the Keystore,
 *   StrongBox if available. The Keystore key works only while the phone is unlocked.
 * - wipe() destroys the Keystore key: even a copy of the database file becomes unreadable.
 *
 * One account for now ("acct_default"); the account switcher adds one Vault per account.
 */
object Vault {
    private const val TAG = "Vault"
    private const val ACCOUNT = "acct_default"
    private const val DB_NAME = "$ACCOUNT.db"
    private const val WRAP_ALIAS = "$ACCOUNT.db_wrap"
    private const val PREFS = "$ACCOUNT.vault"
    private const val PREF_WRAPPED = "wrapped_db_key"
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"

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
            .name(DB_NAME)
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
        runCatching { keyStore().deleteEntry(WRAP_ALIAS) }
        app.deleteDatabase(DB_NAME)
        app.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().clear().commit()
        keyLocation = null
    }

    // ------------------------------------------------------------------ key handling

    private fun loadOrCreateKey(app: Context): ByteArray {
        val prefs = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val stored = prefs.getString(PREF_WRAPPED, null)

        val raw: ByteArray = if (stored != null) {
            try {
                unwrap(stored)
            } catch (e: Exception) {
                // Key gone or invalidated (e.g. screen lock removed): the old data can't be read anymore.
                Log.w(TAG, "Database key unusable, starting with an empty database", e)
                runCatching { keyStore().deleteEntry(WRAP_ALIAS) }
                app.deleteDatabase(DB_NAME)
                createAndStore(app, prefs)
            }
        } else {
            app.deleteDatabase(DB_NAME) // a file without its key is useless
            createAndStore(app, prefs)
        }
        keyLocation = describeKey()

        // SQLCipher raw-key format x'<64 hex>': used as the AES key directly.
        val hex = raw.joinToString("") { "%02x".format(it) }
        raw.fill(0)
        return "x'$hex'".toByteArray(Charsets.US_ASCII)
    }

    private fun createAndStore(app: Context, prefs: android.content.SharedPreferences): ByteArray {
        val raw = ByteArray(32).also { SecureRandom().nextBytes(it) }
        createWrapKey()
        prefs.edit().putString(PREF_WRAPPED, wrap(raw)).commit()
        return raw
    }

    private fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private fun createWrapKey() {
        runCatching { keyStore().deleteEntry(WRAP_ALIAS) }
        fun generate(strongBox: Boolean) {
            val spec = KeyGenParameterSpec.Builder(WRAP_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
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

    private fun wrapKey(): SecretKey = keyStore().getKey(WRAP_ALIAS, null) as SecretKey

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

    private object Schema : SupportSQLiteOpenHelper.Callback(1) {
        override fun onCreate(db: SupportSQLiteDatabase) {
            db.execSQL(
                """
                CREATE TABLE account (
                    id         INTEGER PRIMARY KEY CHECK (id = 1),
                    server_url TEXT NOT NULL,
                    ca_pin     BLOB NOT NULL,
                    ca_cert    BLOB,
                    email      TEXT,
                    role       TEXT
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
        }

        override fun onUpgrade(db: SupportSQLiteDatabase, oldVersion: Int, newVersion: Int) {
            // Versioned migrations arrive with the task tables (milestone 4).
        }
    }
}
