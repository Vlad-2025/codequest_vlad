package dev.securetasks.shared

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class EnrollmentLinkTest {
    private val pin = ByteArray(32) { it.toByte() }

    @Test
    fun roundTrip() {
        val link = EnrollmentLink("https://localhost:8443", pin, "tok-123")
        val parsed = EnrollmentLink.parse(link.toUri())
        assertEquals("https://localhost:8443", parsed.serverUrl)
        assertContentEquals(pin, parsed.caSpkiSha256)
        assertEquals("tok-123", parsed.inviteToken)
        assertEquals("localhost", parsed.serverHost)
    }

    @Test
    fun rejectsPlainHttp() {
        assertFailsWith<IllegalArgumentException> { EnrollmentLink("http://localhost:8443", pin) }
    }

    @Test
    fun rejectsShortPin() {
        assertFailsWith<IllegalArgumentException> { EnrollmentLink("https://localhost:8443", ByteArray(16)) }
    }

    @Test
    fun rejectsDuplicateServerParameter() {
        val good = EnrollmentLink("https://localhost:8443", pin).toUri()
        assertFailsWith<IllegalArgumentException> {
            EnrollmentLink.parse("$good&server=https%3A%2F%2Fevil.example")
        }
    }

    @Test
    fun rejectsOtherSchemes() {
        assertFailsWith<IllegalArgumentException> {
            EnrollmentLink.parse("https://enroll?v=1&server=https%3A%2F%2Flocalhost&ca=AAAA")
        }
    }
}
