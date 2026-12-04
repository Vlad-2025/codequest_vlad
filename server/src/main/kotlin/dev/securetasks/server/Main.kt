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
            )
        }
    }
}

fun main() {
    val config = ServerConfig.fromEnv()
    val dataSource = Db.connectAndMigrate(config)
    SetupCode.ensure(dataSource, config.dataDir)
    val accounts = Accounts(
        ds = dataSource,
        ca = DeviceCa(config.caCertFile, config.caKeyFile),
        mailer = Mailer(config),
    )

    // Listens on plain HTTP inside the private Docker network only.
    // Caddy is the only way in: it terminates TLS 1.3 and checks client certificates.
    embeddedServer(CIO, host = "0.0.0.0", port = config.port) {
        module(dataSource, accounts)
    }.start(wait = true)
}
