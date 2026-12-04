package dev.securetasks.shared

import kotlinx.serialization.Serializable

// ------------------------------------------------------------------ availability (free/busy only)

/**
 * Working hours: [days] is a bitmask, bit 0 = Monday ... bit 6 = Sunday (31 = Monday to Friday).
 * Minutes after midnight in the company's time zone, e.g. 540 = 09:00.
 */
@Serializable
data class WorkHoursDto(val days: Int = 31, val startMin: Int = 9 * 60, val endMin: Int = 17 * 60)

/** A busy period. Only its time is stored: no title, no description. */
@Serializable
data class BusyBlockDto(val id: String = "", val startMillis: Long, val endMillis: Long)

@Serializable
data class MyAvailabilityDto(val timezone: String, val hours: WorkHoursDto, val blocks: List<BusyBlockDto>)

@Serializable
data class IdRequest(val id: String)

// ------------------------------------------------------------------ assistant

@Serializable
data class ChatMessageDto(
    /** "user" or "assistant" */
    val role: String,
    val content: String,
)

@Serializable
data class AssistantRequest(
    /** The conversation so far, oldest first; the last one is the new question. */
    val messages: List<ChatMessageDto>,
    /** People picked in the app ("these people"), by email. */
    val selected: List<String> = emptyList(),
)

@Serializable
data class SlotDto(val start: String, val end: String)

@Serializable
data class PersonFreeDto(val email: String, val free: List<SlotDto>, val note: String? = null)

@Serializable
data class DayAvailabilityDto(
    val date: String,
    val weekday: String,
    /** Times when EVERYONE asked about is free. */
    val common: List<SlotDto>,
    val people: List<PersonFreeDto>,
)

/** Output of the find_availability tool: computed exactly from working hours and busy periods. */
@Serializable
data class AvailabilityResultDto(
    val timezone: String,
    val windowStart: String,
    val windowEnd: String,
    val minMinutes: Int,
    val days: List<DayAvailabilityDto>,
    /** Names the tool couldn't match to anyone. */
    val unknown: List<String> = emptyList(),
    /** One-paragraph plain-text answer, built by code (not by the model). */
    val summary: String = "",
)

@Serializable
data class ToolRunDto(
    val tool: String,
    /** Arguments the model chose, after the server cleaned them up (JSON text). */
    val arguments: String,
    val availability: AvailabilityResultDto? = null,
    val error: String? = null,
)

@Serializable
data class AssistantResponse(
    val reply: String,
    val tools: List<ToolRunDto> = emptyList(),
    val model: String = "",
)

@Serializable
data class AssistantStatusDto(val available: Boolean, val model: String, val detail: String = "")
