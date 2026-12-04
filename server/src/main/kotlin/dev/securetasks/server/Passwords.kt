package dev.securetasks.server

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/**
 * Argon2id password hashing (OWASP minimum: 19 MiB memory, 2 passes, 1 lane).
 * Slow and memory-hungry on purpose, so a stolen database can't be brute-forced cheaply.
 * Stored as: argon2id$v=19$m=19456,t=2,p=1$<salt b64>$<hash b64>
 */
object Passwords {
    private const val MEMORY_KB = 19456
    private const val ITERATIONS = 2
    private const val PARALLELISM = 1
    private const val HASH_BYTES = 32
    private val random = SecureRandom()
    private val b64 = Base64.getEncoder().withoutPadding()
    private val b64d = Base64.getDecoder()

    fun hash(password: String): String {
        val salt = ByteArray(16).also { random.nextBytes(it) }
        val out = derive(password, salt, MEMORY_KB, ITERATIONS, PARALLELISM)
        return "argon2id\$v=19\$m=$MEMORY_KB,t=$ITERATIONS,p=$PARALLELISM\$${b64.encodeToString(salt)}\$${b64.encodeToString(out)}"
    }

    fun verify(password: String, stored: String): Boolean {
        val parts = stored.split('$')
        if (parts.size != 5 || parts[0] != "argon2id" || parts[1] != "v=19") return false
        val params = parts[2].split(',').associate { it.substringBefore('=') to it.substringAfter('=').toInt() }
        val salt = b64d.decode(parts[3])
        val expected = b64d.decode(parts[4])
        val actual = derive(password, salt, params.getValue("m"), params.getValue("t"), params.getValue("p"))
        return MessageDigest.isEqual(actual, expected)
    }

    private fun derive(password: String, salt: ByteArray, memoryKb: Int, iterations: Int, parallelism: Int): ByteArray {
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withMemoryAsKB(memoryKb)
            .withIterations(iterations)
            .withParallelism(parallelism)
            .withSalt(salt)
            .build()
        val generator = Argon2BytesGenerator().apply { init(params) }
        val out = ByteArray(HASH_BYTES)
        generator.generateBytes(password.toByteArray(Charsets.UTF_8), out)
        return out
    }
}
