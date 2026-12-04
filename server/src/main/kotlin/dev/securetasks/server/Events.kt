package dev.securetasks.server

import dev.securetasks.shared.EventDto
import io.ktor.websocket.DefaultWebSocketSession
import io.ktor.websocket.Frame
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.serialization.json.Json
import org.slf4j.LoggerFactory
import java.sql.Connection
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import javax.sql.DataSource

/**
 * Live, content-free events to open apps over WebSocket ("task X changed"). No third-party push
 * service: phones talk only to their own company server. Apps that aren't open catch up with a
 * periodic background check (WorkManager) instead.
 */
object Events {
    private val log = LoggerFactory.getLogger(Events::class.java)
    private val sessions = ConcurrentHashMap<String, MutableSet<DefaultWebSocketSession>>()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val json = Json { encodeDefaults = false }

    fun register(userId: String, s: DefaultWebSocketSession) {
        sessions.computeIfAbsent(userId) { ConcurrentHashMap.newKeySet() }.add(s)
    }

    fun unregister(userId: String, s: DefaultWebSocketSession) {
        sessions[userId]?.remove(s)
    }

    fun send(userIds: Collection<String>, event: EventDto) {
        val text = json.encodeToString(EventDto.serializer(), event)
        userIds.toSet().forEach { id ->
            sessions[id]?.forEach { s ->
                scope.launch { runCatching { s.send(Frame.Text(text)) }.onFailure { log.debug("event not delivered: {}", it.message) } }
            }
        }
    }

    /** Everyone who has a task: its creator and every recipient. */
    fun taskParticipants(ds: DataSource, taskId: UUID): List<String> = ds.connection.use { c -> taskParticipants(c, taskId) }

    private fun taskParticipants(c: Connection, taskId: UUID): List<String> =
        c.prepareStatement(
            "SELECT creator_id FROM tasks WHERE id = ? UNION SELECT user_id FROM task_recipients WHERE task_id = ?",
        ).use { ps ->
            ps.setObject(1, taskId); ps.setObject(2, taskId)
            ps.executeQuery().use { rs -> buildList { while (rs.next()) add(rs.getObject(1, UUID::class.java).toString()) } }
        }
}
