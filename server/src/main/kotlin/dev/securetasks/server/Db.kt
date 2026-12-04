package dev.securetasks.server

import com.zaxxer.hikari.HikariConfig
import com.zaxxer.hikari.HikariDataSource
import org.flywaydb.core.Flyway
import java.sql.Connection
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

/** Runs [block] in one transaction: commit if it returns, roll back if it throws. */
fun <T> DataSource.tx(block: (Connection) -> T): T = connection.use { c ->
    c.autoCommit = false
    try {
        val result = block(c)
        c.commit()
        result
    } catch (e: Throwable) {
        c.rollback()
        throw e
    }
}
