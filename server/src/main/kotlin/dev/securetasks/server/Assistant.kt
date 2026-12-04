package dev.securetasks.server

import dev.securetasks.shared.AssistantRequest
import dev.securetasks.shared.AssistantResponse
import dev.securetasks.shared.AssistantStatusDto
import dev.securetasks.shared.ToolRunDto
import dev.securetasks.shared.UserDto
import io.ktor.http.HttpStatusCode
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.slf4j.LoggerFactory
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration
import java.time.LocalDate
import java.time.LocalTime
import java.time.format.TextStyle
import java.util.Locale
import java.util.UUID
import java.util.concurrent.Semaphore
import java.util.concurrent.TimeUnit
import javax.sql.DataSource

/**
 * The company assistant: a small local model (Ollama, e.g. qwen2.5:3b) on the company's own server.
 *
 * The model never computes times itself. It only chooses the arguments of ONE read-only tool,
 * find_availability; the server computes the answer exactly ([Availability.find]) and the app shows
 * that computed result next to whatever the model writes.
 * What the model can see: names/emails of people and groups, and free/busy times. Never task content
 * (the server can't read it anyway: end-to-end encrypted).
 */
class Assistant(
    private val ds: DataSource,
    private val availability: Availability,
    private val baseUrl: String?,
    private val model: String,
) {
    private val log = LoggerFactory.getLogger(Assistant::class.java)
    private val http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()
    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    /** A small model on a laptop CPU: one question at a time, the rest wait. */
    private val oneAtATime = Semaphore(1)

    fun status(): AssistantStatusDto {
        if (baseUrl == null) return AssistantStatusDto(false, model, "No assistant configured on this server.")
        return runCatching {
            val res = http.send(HttpRequest.newBuilder(URI("$baseUrl/api/tags")).timeout(Duration.ofSeconds(5)).GET().build(),
                HttpResponse.BodyHandlers.ofString())
            val names = json.parseToJsonElement(res.body()).jsonObject["models"]?.jsonArray
                ?.mapNotNull { it.jsonObject["name"]?.jsonPrimitive?.contentOrNull }.orEmpty()
            if (names.any { it == model || it == "$model:latest" }) AssistantStatusDto(true, model)
            else AssistantStatusDto(false, model, "Model $model isn't downloaded on the server yet (run infra/scripts/ai-setup.sh).")
        }.getOrElse { AssistantStatusDto(false, model, "The assistant isn't running on the server.") }
    }

    fun chat(me: UserDto, req: AssistantRequest): AssistantResponse {
        if (baseUrl == null) throw ApiException(HttpStatusCode.ServiceUnavailable, "assistant_off", "No assistant configured on this server.")
        requireApproved(me)
        val history = req.messages.takeLast(10).map { it.copy(content = it.content.take(1000)) }
        val question = history.lastOrNull { it.role == "user" }?.content
            ?: throw ApiException.badRequest("empty", "Ask a question.")

        if (!oneAtATime.tryAcquire(90, TimeUnit.SECONDS)) {
            throw ApiException(HttpStatusCode.ServiceUnavailable, "assistant_busy", "The assistant is busy. Try again in a minute.")
        }
        try {
            val messages = ArrayList<JsonElement>()
            messages += msg("system", systemPrompt(me, req.selected))
            history.forEach { m -> messages += msg(if (m.role == "assistant") "assistant" else "user", m.content) }

            val runs = ArrayList<ToolRunDto>()
            var reply = ""
            var nudged = false
            for (round in 0 until 4) {
                val message = callModel(messages)
                val calls = message["tool_calls"]?.let { runCatching { it.jsonArray }.getOrNull() }.orEmpty()
                val text = message["content"]?.jsonPrimitive?.contentOrNull.orEmpty().trim()
                if (calls.isEmpty()) {
                    // Small models sometimes answer from "memory". For a scheduling question, insist once on the tool.
                    if (runs.isEmpty() && !nudged && looksLikeScheduling(question)) {
                        nudged = true
                        messages += msg("assistant", text)
                        messages += msg("user", "Use the find_availability tool to answer; do not guess times.")
                        continue
                    }
                    reply = text
                    break
                }
                messages += message
                for (call in calls.take(3)) {
                    val fn = call.jsonObject["function"]?.jsonObject ?: continue
                    val name = fn["name"]?.jsonPrimitive?.contentOrNull.orEmpty()
                    val args = fn["arguments"].asObject()
                    val run = runTool(me, name, args, req.selected)
                    runs += run
                    val toolContent = run.availability?.summary ?: ("Error: " + (run.error ?: "unknown"))
                    messages += buildJsonObject { put("role", "tool"); put("tool_name", name); put("content", toolContent) }
                }
            }
            if (reply.isBlank()) reply = runs.lastOrNull()?.availability?.summary ?: "I couldn't answer that. Try naming the people and the hours."
            AuditLog.append(ds, UUID.fromString(me.id), "assistant_question",
                runs.joinToString(",") { it.tool }.ifEmpty { "no tool" })
            return AssistantResponse(reply, runs, model)
        } finally {
            oneAtATime.release()
        }
    }

    // ---------------------------------------------------------------- tool

    private fun runTool(me: UserDto, name: String, args: JsonObject, selected: List<String>): ToolRunDto {
        if (name != TOOL) return ToolRunDto(name, args.toString(), error = "Unknown tool $name")
        return try {
            val today = LocalDate.now(availability.zone)
            fun str(k: String) = args[k]?.let { e -> (e as? JsonPrimitive)?.contentOrNull }
            val people = (args["people"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
                ?: str("people")?.split(',', ';')
                ?: emptyList()
            // "these people" with nothing named: use the people picked in the app.
            val who = people.filter { it.isNotBlank() && it.lowercase() !in setOf("these people", "them", "selected") }
                .ifEmpty { selected }
            val from = Availability.parseDate(str("date_from"), today) ?: today
            val to = (Availability.parseDate(str("date_to"), today) ?: from).let { if (it.isBefore(from)) from else it }
                .let { if (it.isAfter(from.plusDays(13))) from.plusDays(13) else it }
            val ws = Availability.parseTime(str("window_start")) ?: 0
            val we = Availability.parseTime(str("window_end")) ?: 1440
            val (startMin, endMin) = if (we > ws) ws to we else 0 to 1440
            val minMinutes = (args["min_minutes"]?.let { (it as? JsonPrimitive)?.intOrNull } ?: 30).coerceIn(5, 600)
            val q = Availability.Query(
                people = who, dateFrom = from, dateTo = to,
                windowStart = LocalTime.of(startMin / 60, startMin % 60),
                windowEnd = if (endMin >= 1440) null else LocalTime.of(endMin / 60, endMin % 60),
                minMinutes = minMinutes,
            )
            val clean = buildJsonObject {
                putJsonArray("people") { who.forEach { add(it) } }
                put("date_from", from.toString()); put("date_to", to.toString())
                put("window_start", Availability.fmtMin(startMin)); put("window_end", Availability.fmtMin(endMin))
                put("min_minutes", minMinutes)
            }
            if (who.isEmpty()) return ToolRunDto(name, clean.toString(), error = "No people given: name them, or pick them in the app.")
            ToolRunDto(name, clean.toString(), availability = availability.find(me, q))
        } catch (e: ApiException) {
            ToolRunDto(name, args.toString(), error = e.message)
        } catch (e: Exception) {
            log.warn("Tool failed", e)
            ToolRunDto(name, args.toString(), error = "Couldn't compute that.")
        }
    }

    // ---------------------------------------------------------------- model

    private fun callModel(messages: List<JsonElement>): JsonObject {
        val body = buildJsonObject {
            put("model", model)
            put("stream", false)
            put("keep_alive", "30m")
            putJsonObject("options") { put("temperature", 0); put("num_ctx", 4096) }
            put("messages", JsonArray(messages))
            putJsonArray("tools") { add(toolSchema) }
        }
        val res = try {
            http.send(
                HttpRequest.newBuilder(URI("$baseUrl/api/chat")).timeout(Duration.ofSeconds(120))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body.toString())).build(),
                HttpResponse.BodyHandlers.ofString(),
            )
        } catch (e: Exception) {
            log.warn("Assistant unreachable: {}", e.toString())
            throw ApiException(HttpStatusCode.ServiceUnavailable, "assistant_offline", "The assistant isn't running on the server.")
        }
        if (res.statusCode() != 200) {
            log.warn("Assistant answered HTTP {}: {}", res.statusCode(), res.body().take(300))
            throw ApiException(HttpStatusCode.ServiceUnavailable, "assistant_error",
                if (res.statusCode() == 404) "Model $model isn't downloaded on the server (run infra/scripts/ai-setup.sh)." else "The assistant failed.")
        }
        return json.parseToJsonElement(res.body()).jsonObject["message"]?.jsonObject
            ?: throw ApiException(HttpStatusCode.ServiceUnavailable, "assistant_error", "The assistant gave no answer.")
    }

    private fun systemPrompt(me: UserDto, selected: List<String>): String {
        val today = LocalDate.now(availability.zone)
        val (people, groups) = ds.connection.use { c ->
            val p = c.prepareStatement("SELECT email FROM users ORDER BY email LIMIT 60").use { ps ->
                ps.executeQuery().use { rs -> buildList { while (rs.next()) add(rs.getString(1)) } }
            }
            val g = c.prepareStatement("SELECT name FROM groups ORDER BY name LIMIT 30").use { ps ->
                ps.executeQuery().use { rs -> buildList { while (rs.next()) add(rs.getString(1)) } }
            }
            p to g
        }
        return """
            You are the scheduling assistant of a company task app. You answer questions about when people are free.
            Today is ${today.dayOfWeek.getDisplayName(TextStyle.FULL, Locale.ENGLISH)} $today. Time zone: ${availability.zone.id}.
            The user asking is ${me.email} ("me").
            People: ${people.joinToString(", ")}.
            Groups (a group name means all its members): ${groups.joinToString(", ").ifEmpty { "none" }}.
            People selected in the app: ${selected.joinToString(", ").ifEmpty { "none" }}. "These people", "them" or "they" means the selected people.
            Rules:
            - For any question about availability, free time, meetings or deadlines, call find_availability. Never guess or invent times.
            - Use 24-hour times like "12:00". "12-16" means window_start "12:00", window_end "16:00".
            - Dates as YYYY-MM-DD. No date given means today.
            - After the tool result, answer in one or two short sentences, using only the tool result.
            - You cannot see task contents and cannot change anything.
        """.trimIndent()
    }

    private fun msg(role: String, content: String) = buildJsonObject { put("role", role); put("content", content) }

    private fun JsonElement?.asObject(): JsonObject = when (this) {
        is JsonObject -> this
        // Some models send the arguments as a JSON string.
        is JsonPrimitive -> runCatching { json.parseToJsonElement(this.content).jsonObject }.getOrDefault(JsonObject(emptyMap()))
        else -> JsonObject(emptyMap())
    }

    private fun looksLikeScheduling(q: String): Boolean {
        val t = q.lowercase()
        return listOf("free", "available", "availability", "when", "busy", "meet", "slot", "liber", "disponibil", "cand", "când")
            .any { it in t } || Regex("""\d{1,2}\s*[-:]\s*\d{1,2}""").containsMatchIn(t)
    }

    private fun requireApproved(me: UserDto) {
        val ok = ds.connection.use { c ->
            c.prepareStatement("SELECT role = 'admin' OR membership = 'certified' FROM users WHERE id = ?").use { ps ->
                ps.setObject(1, UUID.fromString(me.id)); ps.executeQuery().use { rs -> rs.next() && rs.getBoolean(1) }
            }
        }
        if (!ok) throw ApiException.forbidden("not_approved", "The assistant is available once your membership is approved.")
    }

    companion object {
        const val TOOL = "find_availability"

        private val toolSchema: JsonObject = buildJsonObject {
            put("type", "function")
            putJsonObject("function") {
                put("name", TOOL)
                put("description", "Find when people are free, computed exactly from their working hours and busy periods.")
                putJsonObject("parameters") {
                    put("type", "object")
                    putJsonArray("required") { add("people") }
                    putJsonObject("properties") {
                        putJsonObject("people") {
                            put("type", "array"); putJsonObject("items") { put("type", "string") }
                            put("description", "Emails, names, group names, or \"me\". Use the selected people for \"these people\".")
                        }
                        putJsonObject("date_from") { put("type", "string"); put("description", "First day, YYYY-MM-DD. Default today.") }
                        putJsonObject("date_to") { put("type", "string"); put("description", "Last day, YYYY-MM-DD (max 14 days). Default = date_from.") }
                        putJsonObject("window_start") { put("type", "string"); put("description", "Start of the hours to check, HH:MM 24h.") }
                        putJsonObject("window_end") { put("type", "string"); put("description", "End of the hours to check, HH:MM 24h.") }
                        putJsonObject("min_minutes") { put("type", "integer"); put("description", "Shortest useful free slot in minutes. Default 30.") }
                    }
                }
            }
        }
    }
}
