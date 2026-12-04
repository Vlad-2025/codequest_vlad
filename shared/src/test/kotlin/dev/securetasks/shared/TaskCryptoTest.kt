package dev.securetasks.shared

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails

/** Run with ./gradlew :shared:test — proves the encryption works before it ever reaches the phone. */
class TaskCryptoTest {
    private val ana = TaskCrypto.generateKeyPair()
    private val bob = TaskCrypto.generateKeyPair()

    @Test
    fun bundleHasExpectedSize() {
        assertEquals(32 + 1184, ana.publicBundle.size)
    }

    @Test
    fun wrapUnwrapRoundTrip() {
        val key = TaskCrypto.newTaskKey()
        val aad = TaskActions.keyAad("t1", "ana")
        val wrapped = TaskCrypto.wrap(key, ana.publicBundle, aad)
        assertContentEquals(key, TaskCrypto.unwrap(wrapped, ana, aad))
    }

    @Test
    fun otherPersonCannotUnwrap() {
        val wrapped = TaskCrypto.wrap(TaskCrypto.newTaskKey(), ana.publicBundle, TaskActions.keyAad("t1", "ana"))
        assertFails { TaskCrypto.unwrap(wrapped, bob, TaskActions.keyAad("t1", "ana")) }
    }

    @Test
    fun wrappedKeyCannotBeMovedToAnotherTask() {
        val wrapped = TaskCrypto.wrap(TaskCrypto.newTaskKey(), ana.publicBundle, TaskActions.keyAad("t1", "ana"))
        assertFails { TaskCrypto.unwrap(wrapped, ana, TaskActions.keyAad("t2", "ana")) }
    }

    @Test
    fun contentRoundTripAndTamperDetection() {
        val key = TaskCrypto.newTaskKey()
        val blob = TaskCrypto.encrypt(key, "secret plan".toByteArray(), TaskActions.contentAad("t1"))
        assertEquals("secret plan", String(TaskCrypto.decrypt(key, blob, TaskActions.contentAad("t1"))))
        blob[blob.size - 1] = (blob[blob.size - 1].toInt() xor 1).toByte()
        assertFails { TaskCrypto.decrypt(key, blob, TaskActions.contentAad("t1")) }
    }

    @Test
    fun keyPairSurvivesStorage() {
        val restored = TaskCrypto.KeyPair(ana.x25519Private.copyOf(), ana.mlkemPrivate.copyOf())
        assertContentEquals(ana.publicBundle, restored.publicBundle)
    }

    @Test
    fun delegationStatementRoundTrip() {
        val s = TaskActions.Statement("https://x", "a", "delegate", "t", 2, "open", "c", "k", "p", 7, 8, target = "b", depth = 1)
        assertEquals(s, TaskActions.parse(s.encode()))
    }

    @Test
    fun subtaskStatementRoundTrip() {
        val s = TaskActions.Statement("https://x", "lead", "subtask", "sub", 1, "open", "c", "k", "0", 9, 10, target = "m", depth = 1, parent = "main")
        assertEquals(s, TaskActions.parse(s.encode()))
    }

    @Test
    fun v2FormatStillParses() {
        val s = TaskActions.Statement("https://x", "a", "delegate", "t", 2, "open", "c", "k", "p", 7, 8, target = "b", depth = 1)
        assertEquals(s, TaskActions.parse(s.encodeV2()))
    }

    @Test
    fun oldFormatStillParses() {
        val s = TaskActions.Statement("https://x", "a", "create", "t", 1, "open", "c", "k", "0", 5, 6)
        assertEquals(s, TaskActions.parse(s.encodeV1()))
    }

    @Test
    fun statementRoundTrip() {
        val s = TaskActions.Statement("https://x", "a", "create", "t", 1, "open", "c", "k", "0", 5, 6)
        assertEquals(s, TaskActions.parse(s.encode()))
    }
}
