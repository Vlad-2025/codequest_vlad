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
) {
    companion object {
        fun fromEnv(): ServerConfig {
            fun env(name: String, default: String? = null): String =
                System.getenv(name) ?: default ?: error("Missing environment variable $name")

            // Password comes from a Docker secret file, never from an environment variable
            // (env vars leak into `docker inspect` and crash reports).
            val password = Files.readString(Path.of(env("DB_PASSWORD_FILE"))).trim()
            return ServerConfig(
                port = env("PORT", "8080").toInt(),
                dbUrl = env("DB_URL"),
                dbUser = env("DB_USER"),
                dbPassword = password,
                dataDir = Path.of(env("DATA_DIR", "/data")),
            )
        }
    }
}

fun main() {
    val config = ServerConfig.fromEnv()
    val dataSource = Db.connectAndMigrate(config)
    SetupCode.ensure(dataSource, config.dataDir)

    // Listens on plain HTTP inside the private Docker network only.
    // Caddy is the only way in: it terminates TLS 1.3 and checks the client certificate.
    embeddedServer(CIO, host = "0.0.0.0", port = config.port) {
        module(dataSource)
    }.start(wait = true)
}
