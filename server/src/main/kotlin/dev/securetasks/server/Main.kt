package dev.securetasks.server

import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import java.nio.file.Files
import java.nio.file.Path

data class ServerConfig(
    val port: Int,
    val dbUrl: String,
    val dbUser: String,
    val dbPassword: String,
    val dataDir: Path,
    val caCertFile: Path,
    val caKeyFile: Path,
    val smtpHost: String,
    val smtpPort: Int,
    val smtpStartTls: Boolean,
    val smtpUser: String?,
    val smtpPassword: String?,
    val mailFrom: String,
    /** The address phones use to reach this server; goes into invite links. */
    val serverUrl: String,
    /** Google's attestation root certificates (downloaded by dev-up.sh). */
    val attestationRoots: Path?,
    /** Password for the laptop-only web dashboard (infra/secrets/dashboard_password). */
    val dashboardPassword: String?,
    /** Company time zone, for working hours and the assistant. */
    val timezone: String,
    /** Ollama on the company server (null = no assistant), and the model to use. */
    val aiUrl: String?,
    val aiModel: String,
) {
    companion object {
        fun fromEnv(): ServerConfig {
            fun env(name: String, default: String? = null): String =
                System.getenv(name) ?: default ?: error("Missing environment variable $name")

            // Secrets come from files (Docker secrets), never from environment variables
            // (env vars leak into `docker inspect` and crash reports).
            fun secretFile(name: String): String? =
                System.getenv(name)?.let { Files.readString(Path.of(it)).trim() }

            return ServerConfig(
                port = env("PORT", "8080").toInt(),
                dbUrl = env("DB_URL"),
                dbUser = env("DB_USER"),
                dbPassword = secretFile("DB_PASSWORD_FILE") ?: error("Missing DB_PASSWORD_FILE"),
                dataDir = Path.of(env("DATA_DIR", "/data")),
                caCertFile = Path.of(env("CA_CERT_FILE")),
                caKeyFile = Path.of(env("CA_KEY_FILE")),
                smtpHost = env("SMTP_HOST"),
                smtpPort = env("SMTP_PORT", "25").toInt(),
                smtpStartTls = env("SMTP_STARTTLS", "false").toBoolean(),
                smtpUser = System.getenv("SMTP_USER")?.takeIf { it.isNotBlank() },
                smtpPassword = secretFile("SMTP_PASSWORD_FILE"),
                mailFrom = env("MAIL_FROM"),
                serverUrl = env("SERVER_URL"),
                attestationRoots = System.getenv("ATTESTATION_ROOTS")?.let { Path.of(it) },
                dashboardPassword = secretFile("DASHBOARD_PASSWORD_FILE")?.takeIf { it.length >= 16 },
                timezone = env("ORG_TIMEZONE", "Europe/Bucharest"),
                aiUrl = System.getenv("AI_URL")?.trim()?.trimEnd('/')?.takeIf { it.isNotEmpty() },
                aiModel = env("AI_MODEL", "qwen2.5:3b"),
            )
        }
    }
}

fun main() {
    val config = ServerConfig.fromEnv()
    val dataSource = Db.connectAndMigrate(config)
    SetupCode.ensure(dataSource, config.dataDir)
    AuditLog.init(config.dataDir)
    AuditLog.append(dataSource, null, "server_started", "-")
    val ca = DeviceCa(config.caCertFile, config.caKeyFile)
    val mailer = Mailer(config)
    val accounts = Accounts(ds = dataSource, ca = ca, mailer = mailer)
    val org = Org(ds = dataSource, mailer = mailer, serverUrl = config.serverUrl, caSpkiSha256 = ca.caSpkiSha256)
    val memberships = Memberships(ds = dataSource, serverUrl = config.serverUrl)
    val tasks = Tasks(ds = dataSource, serverUrl = config.serverUrl)
    val groups = GroupService(ds = dataSource, serverUrl = config.serverUrl)
    val policies = PolicyService(ds = dataSource, serverUrl = config.serverUrl)
    val attestation = Attestation(ds = dataSource, rootsFile = config.attestationRoots)
    val availability = Availability(ds = dataSource, zone = java.time.ZoneId.of(config.timezone))
    val assistant = Assistant(ds = dataSource, availability = availability, baseUrl = config.aiUrl, model = config.aiModel)
    val dashboard = Dashboard(ds = dataSource, serverUrl = config.serverUrl, password = config.dashboardPassword)

    // Listens on plain HTTP inside the private Docker network only.
    // Caddy is the only way in: it terminates TLS 1.3 and checks client certificates.
    embeddedServer(CIO, host = "0.0.0.0", port = config.port) {
        module(dataSource, accounts, org, memberships, tasks, groups, policies, attestation, dashboard, availability, assistant)
    }.start(wait = true)
}
