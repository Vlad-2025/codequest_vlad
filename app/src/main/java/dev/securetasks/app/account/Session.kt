package dev.securetasks.app.account

import dev.securetasks.shared.UserDto

/**
 * The signed-in session, kept in memory only: closing the app signs you out.
 * The token is useless without this phone's Keystore certificate, which can't be copied off it.
 */
object Session {
    @Volatile var token: String? = null
        private set

    @Volatile var user: UserDto? = null
        private set

    @Volatile var expiresAtMillis: Long = 0
        private set

    val isActive: Boolean get() = token != null && System.currentTimeMillis() < expiresAtMillis

    fun start(token: String, user: UserDto, expiresAtMillis: Long) {
        this.token = token
        this.user = user
        this.expiresAtMillis = expiresAtMillis
    }

    fun clear() {
        token = null
        user = null
        expiresAtMillis = 0
    }
}
