package dev.securetasks.server

import com.zaxxer.hikari.HikariConfig
import com.zaxxer.hikari.HikariDataSource
import org.flywaydb.core.Flyway
import javax.sql.DataSource

object Db {
    fun connectAndMigrate(config: ServerConfig): HikariDataSource {
        val ds = HikariDataSource(
            HikariConfig().apply {
                jdbcUrl = config.dbUrl
                username = config.dbUser
                password = config.dbPassword
                maximumPoolSize = 5 // small: one company, 8 GB laptop
                poolName = "api"
            },
        )
        // Schema changes are versioned SQL files in src/main/resources/db/migration.
        Flyway.configure()
            .dataSource(ds)
            .locations("classpath:db/migration")
            .load()
            .migrate()
        return ds
    }

    fun isUp(ds: DataSource): Boolean =
        runCatching { ds.connection.use { it.isValid(2) } }.getOrDefault(false)
}
