package dev.securetasks.app.net

import dev.securetasks.app.account.AccountStore
import dev.securetasks.app.identity.DeviceIdentity
import dev.securetasks.shared.Compatibility
import dev.securetasks.shared.HealthResponse
import dev.securetasks.shared.Protocol
import dev.securetasks.shared.WhoAmIResponse
import dev.securetasks.shared.checkCompatibility
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import okhttp3.CertificatePinner
import okhttp3.ConnectionSpec
import okhttp3.Handshake
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.TlsVersion
import java.io.IOException
import java.net.URI
import java.util.Base64
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext

/**
 * One OkHttp client per account. Three independent locks on the door:
 *  1. TLS 1.3 only (ConnectionSpec),
 *  2. our trust manager accepts only the pinned company CA,
 *  3. OkHttp's CertificatePinner checks the same pin again on the verified chain.
 * Plus mutual TLS: the Keystore client certificate is presented on every connection.
 */
class ApiClient(account: AccountStore.Account, store: AccountStore) {

    private val baseUrl = account.serverUrl.trimEnd('/')
    private val host = URI(baseUrl).host
    private val json = Json { ignoreUnknownKeys = true }

    private val trustManager = PinnedCaTrustManager(
        pinSha256 = account.caPinSha256,
        initialCa = account.caCert,
        onCaLearned = store::saveCaCert,
    )

    private val client: OkHttpClient = run {
        val ssl = SSLContext.getInstance("TLS").apply {
            init(arrayOf(KeystoreKeyManager(DeviceIdentity.TLS_KEY_ALIAS)), arrayOf(trustManager), null)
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
            .callTimeout(15, TimeUnit.SECONDS)
            .retryOnConnectionFailure(false)
            .build()
    }

    class Probe(
        val tlsVersion: String,
        val cipherSuite: String,
        val health: HealthResponse,
        val compatibility: Compatibility,
        val whoAmI: WhoAmIResponse,
    )

    suspend fun probe(): Probe = withContext(Dispatchers.IO) {
        val (health, handshake) = get<HealthResponse>("/health")
        val (who, _) = get<WhoAmIResponse>("/whoami")
        Probe(
            tlsVersion = handshake?.tlsVersion?.javaName ?: "?",
            cipherSuite = handshake?.cipherSuite?.javaName ?: "?",
            health = health,
            compatibility = checkCompatibility(health),
            whoAmI = who,
        )
    }

    private inline fun <reified T> get(path: String): Pair<T, Handshake?> {
        val request = Request.Builder().url(baseUrl + Protocol.API_PREFIX + path).build()
        client.newCall(request).execute().use { response ->
            if (!response.isSuccessful) throw IOException("HTTP ${response.code} for $path")
            return json.decodeFromString<T>(response.body.string()) to response.handshake
        }
    }
}
