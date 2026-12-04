package dev.securetasks.server

import dev.securetasks.shared.AvailabilityResultDto
import dev.securetasks.shared.BusyBlockDto
import dev.securetasks.shared.DayAvailabilityDto
import dev.securetasks.shared.MyAvailabilityDto
import dev.securetasks.shared.OkResponse
import dev.securetasks.shared.PersonFreeDto
import dev.securetasks.shared.SlotDto
import dev.securetasks.shared.UserDto
import dev.securetasks.shared.WorkHoursDto
import java.sql.Connection
import java.sql.Timestamp
import java.time.DayOfWeek
import java.time.Instant
import java.time.LocalDate
import java.time.LocalTime
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.TextStyle
import java.time.temporal.TemporalAdjusters
import java.util.Locale
import java.util.UUID
import javax.sql.DataSource

/**
 * Free/busy data and the deterministic "who is free when" calculation the assistant's tool uses.
 * The model only picks the arguments; every time it shows comes from [find].
 * Only times are stored and shared: no titles, no descriptions.
 */
class Availability(private val ds: DataSource, val zone: ZoneId) {

    // ---------------------------------------------------------------- my own data

    fun mine(me: UserDto): MyAvailabilityDto = ds.connection.use { c ->
        val id = UUID.fromString(me.id)
        MyAvailabilityDto(zone.id, hours(c, id), blocks(c, id, Instant.now().minusSeconds(86_400), Instant.now().plusSeconds(60L * 86_400)))
    }

    fun setHours(me: UserDto, h: WorkHoursDto): OkResponse {
        if (h.days !in 0..127 || h.startMin !in 0..1439 || h.endMin !in 1..1440 || h.startMin >= h.endMin) {
            throw ApiException.badRequest("bad_hours", "Working hours must start before they end.")
        }
        ds.tx { c ->
            c.prepareStatement(
                """
                INSERT INTO work_hours (user_id, days, start_min, end_min) VALUES (?, ?, ?, ?)
                ON CONFLICT (user_id) DO UPDATE SET days = EXCLUDED.days, start_min = EXCLUDED.start_min, end_min = EXCLUDED.end_min
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, UUID.fromString(me.id)); ps.setInt(2, h.days); ps.setInt(3, h.startMin); ps.setInt(4, h.endMin)
                ps.executeUpdate()
            }
            AuditLog.append(c, UUID.fromString(me.id), "working_hours_changed", "${fmtMin(h.startMin)}-${fmtMin(h.endMin)}")
        }
        return OkResponse()
    }

    fun addBlock(me: UserDto, b: BusyBlockDto): BusyBlockDto {
        if (b.endMillis <= b.startMillis) throw ApiException.badRequest("bad_block", "A busy period must end after it starts.")
        if (b.endMillis - b.startMillis > 14L * 86_400_000) throw ApiException.badRequest("bad_block", "A busy period can be at most 14 days.")
        val id = UUID.randomUUID()
        ds.tx { c ->
            c.prepareStatement("SELECT count(*) FROM busy_blocks WHERE user_id = ? AND ends_at > now()").use { ps ->
                ps.setObject(1, UUID.fromString(me.id))
                ps.executeQuery().use { rs -> rs.next(); if (rs.getInt(1) >= 200) throw ApiException.badRequest("too_many", "Too many busy periods.") }
            }
            c.prepareStatement("INSERT INTO busy_blocks (id, user_id, starts_at, ends_at) VALUES (?, ?, ?, ?)").use { ps ->
                ps.setObject(1, id); ps.setObject(2, UUID.fromString(me.id))
                ps.setTimestamp(3, Timestamp(b.startMillis)); ps.setTimestamp(4, Timestamp(b.endMillis))
                ps.executeUpdate()
            }
            AuditLog.append(c, UUID.fromString(me.id), "busy_period_added", "-")
        }
        return b.copy(id = id.toString())
    }

    fun deleteBlock(me: UserDto, id: String): OkResponse {
        val blockId = runCatching { UUID.fromString(id) }.getOrElse { throw ApiException.badRequest("bad_id", "Unknown busy period.") }
        ds.tx { c ->
            val n = c.prepareStatement("DELETE FROM busy_blocks WHERE id = ? AND user_id = ?").use { ps ->
                ps.setObject(1, blockId); ps.setObject(2, UUID.fromString(me.id)); ps.executeUpdate()
            }
            if (n == 0) throw ApiException.badRequest("bad_id", "Unknown busy period.")
            AuditLog.append(c, UUID.fromString(me.id), "busy_period_removed", "-")
        }
        return OkResponse()
    }

    private fun hours(c: Connection, user: UUID): WorkHoursDto =
        c.prepareStatement("SELECT days, start_min, end_min FROM work_hours WHERE user_id = ?").use { ps ->
            ps.setObject(1, user)
            ps.executeQuery().use { rs -> if (rs.next()) WorkHoursDto(rs.getInt(1), rs.getInt(2), rs.getInt(3)) else WorkHoursDto() }
        }

    private fun blocks(c: Connection, user: UUID, from: Instant, to: Instant): List<BusyBlockDto> =
        c.prepareStatement(
            "SELECT id, starts_at, ends_at FROM busy_blocks WHERE user_id = ? AND starts_at < ? AND ends_at > ? ORDER BY starts_at",
        ).use { ps ->
            ps.setObject(1, user); ps.setTimestamp(2, Timestamp.from(to)); ps.setTimestamp(3, Timestamp.from(from))
            ps.executeQuery().use { rs ->
                buildList { while (rs.next()) add(BusyBlockDto(rs.getString(1), rs.getTimestamp(2).time, rs.getTimestamp(3).time)) }
            }
        }

    // ---------------------------------------------------------------- the tool

    data class Query(
        val people: List<String>,
        val dateFrom: LocalDate,
        val dateTo: LocalDate,
        val windowStart: LocalTime,
        /** null = end of the day (24:00) */
        val windowEnd: LocalTime?,
        val minMinutes: Int,
    )

    private data class Person(val id: UUID, val email: String)

    /** Who is free when: working hours minus busy periods, inside the time window, for each day. */
    fun find(me: UserDto, q: Query): AvailabilityResultDto = ds.connection.use { c ->
        val (people, unknown) = resolve(c, me, q.people)
        val days = generateSequence(q.dateFrom) { it.plusDays(1) }.takeWhile { !it.isAfter(q.dateTo) }.toList()
        val dayResults = days.map { day ->
            val wStart = day.atTime(q.windowStart).atZone(zone).toInstant().toEpochMilli()
            val wEnd = (q.windowEnd?.let { day.atTime(it) } ?: day.plusDays(1).atStartOfDay()).atZone(zone).toInstant().toEpochMilli()
            val perPerson = people.map { p ->
                val h = hours(c, p.id)
                val dayBit = 1 shl (day.dayOfWeek.value - 1)
                if (h.days and dayBit == 0) {
                    p to (emptyList<LongRange>() to "not a working day")
                } else {
                    val workStart = day.atStartOfDay(zone).plusMinutes(h.startMin.toLong()).toInstant().toEpochMilli()
                    val workEnd = day.atStartOfDay(zone).plusMinutes(h.endMin.toLong()).toInstant().toEpochMilli()
                    val base = intersect(listOf(wStart..wEnd), listOf(workStart..workEnd))
                    val busy = blocks(c, p.id, Instant.ofEpochMilli(wStart), Instant.ofEpochMilli(wEnd)).map { it.startMillis..it.endMillis }
                    val free = subtract(base, busy).filter { it.last - it.first >= q.minMinutes * 60_000L }
                    p to (free to (if (base.isEmpty()) "outside working hours (${fmtMin(h.startMin)}-${fmtMin(h.endMin)})" else null))
                }
            }
            var common: List<LongRange> = listOf(wStart..wEnd)
            perPerson.forEach { (_, r) -> common = intersect(common, r.first) }
            if (people.isEmpty()) common = emptyList()
            DayAvailabilityDto(
                date = day.toString(),
                weekday = day.dayOfWeek.getDisplayName(TextStyle.SHORT, Locale.ENGLISH),
                common = common.filter { it.last - it.first >= q.minMinutes * 60_000L }.map(::slot),
                people = perPerson.map { (p, r) -> PersonFreeDto(p.email, r.first.map(::slot), r.second) },
            )
        }
        val ws = q.windowStart.format(HM)
        val we = q.windowEnd?.format(HM) ?: "24:00"
        AvailabilityResultDto(zone.id, ws, we, q.minMinutes, dayResults, unknown, summary(dayResults, ws, we, q.minMinutes, unknown, people.isEmpty()))
    }

    /** Names -> people. "me", an email, the start of an email, or a group name (= all its members). */
    private fun resolve(c: Connection, me: UserDto, names: List<String>): Pair<List<Person>, List<String>> {
        val users = c.prepareStatement("SELECT id, email FROM users ORDER BY email").use { ps ->
            ps.executeQuery().use { rs -> buildList { while (rs.next()) add(Person(rs.getObject(1) as UUID, rs.getString(2))) } }
        }
        val groups = c.prepareStatement(
            "SELECT lower(g.name), gm.user_id FROM groups g JOIN group_members gm ON gm.group_id = g.id",
        ).use { ps ->
            ps.executeQuery().use { rs -> buildList { while (rs.next()) add(rs.getString(1) to (rs.getObject(2) as UUID)) } }
        }.groupBy({ it.first }, { it.second })

        val found = LinkedHashMap<UUID, Person>()
        val unknown = ArrayList<String>()
        for (raw in names.map { it.trim() }.filter { it.isNotEmpty() }.take(30)) {
            val n = raw.lowercase().removePrefix("@")
            val matches: List<Person> = when {
                n in setOf("me", "i", "myself", "you") -> users.filter { it.id.toString() == me.id }
                users.any { it.email == n } -> users.filter { it.email == n }
                groups.containsKey(n) -> groups.getValue(n).mapNotNull { id -> users.firstOrNull { it.id == id } }
                else -> {
                    val exactLocal = users.filter { it.email.substringBefore('@') == n }
                    exactLocal.ifEmpty { users.filter { it.email.substringBefore('@').startsWith(n) }.takeIf { it.size == 1 } ?: emptyList() }
                }
            }
            if (matches.isEmpty()) unknown += raw else matches.forEach { found[it.id] = it }
        }
        return found.values.toList().take(20) to unknown
    }

    private fun summary(days: List<DayAvailabilityDto>, ws: String, we: String, min: Int, unknown: List<String>, nobody: Boolean): String {
        if (nobody) return "I couldn't match anyone" + (if (unknown.isNotEmpty()) " (unknown: ${unknown.joinToString()})" else "") + "."
        val sb = StringBuilder()
        days.forEach { d ->
            val date = LocalDate.parse(d.date).format(DAY)
            sb.append("$date, $ws-$we: ")
            sb.append(if (d.common.isEmpty()) "no time when everyone is free for at least $min min." else "everyone is free ${d.common.joinToString(", ") { "${it.start}-${it.end}" }}.")
            d.people.forEach { p ->
                val name = p.email.substringBefore('@')
                sb.append(" $name: ")
                sb.append(when {
                    p.note != null && p.free.isEmpty() -> p.note
                    p.free.isEmpty() -> "busy"
                    else -> "free " + p.free.joinToString(", ") { "${it.start}-${it.end}" }
                })
                sb.append(";")
            }
            sb.append("\n")
        }
        if (unknown.isNotEmpty()) sb.append("Not found: ${unknown.joinToString()}.")
        return sb.toString().trim()
    }

    private fun slot(r: LongRange) = SlotDto(time(r.first, isEnd = false), time(r.last, isEnd = true))
    private fun time(ms: Long, isEnd: Boolean): String {
        val t = Instant.ofEpochMilli(ms).atZone(zone).toLocalTime()
        // An interval that ENDS exactly at midnight ends that day: show 24:00.
        return if (isEnd && t == LocalTime.MIDNIGHT) "24:00" else t.format(HM)
    }

    companion object {
        private val HM = DateTimeFormatter.ofPattern("HH:mm")
        private val DAY = DateTimeFormatter.ofPattern("EEE d MMM", Locale.ENGLISH)
        fun fmtMin(m: Int) = "%02d:%02d".format(m / 60, m % 60)

        /** Overlap of two sorted lists of intervals. */
        fun intersect(a: List<LongRange>, b: List<LongRange>): List<LongRange> {
            val out = ArrayList<LongRange>()
            for (x in a) for (y in b) {
                val s = maxOf(x.first, y.first); val e = minOf(x.last, y.last)
                if (s < e) out += s..e
            }
            return out.sortedBy { it.first }
        }

        /** [base] minus every interval in [cut]. */
        fun subtract(base: List<LongRange>, cut: List<LongRange>): List<LongRange> {
            var cur = base
            for (k in cut) {
                cur = cur.flatMap { r ->
                    if (k.last <= r.first || k.first >= r.last) listOf(r)
                    else listOfNotNull(
                        if (k.first > r.first) r.first..k.first else null,
                        if (k.last < r.last) k.last..r.last else null,
                    )
                }
            }
            return cur.sortedBy { it.first }
        }

        // ---------------------------------------------------------- lenient argument parsing (deterministic)

        /** "today", "tomorrow", "2026-12-05", "friday", "5.12", "05/12" -> a date. */
        fun parseDate(s: String?, today: LocalDate): LocalDate? {
            val t = s?.trim()?.lowercase()?.takeIf { it.isNotEmpty() } ?: return null
            when (t) {
                "today", "azi", "astazi", "astăzi" -> return today
                "tomorrow", "maine", "mâine" -> return today.plusDays(1)
            }
            runCatching { return LocalDate.parse(t) }
            DayOfWeek.values().firstOrNull { it.name.lowercase().startsWith(t.take(3)) && t.length >= 3 }?.let {
                return today.with(TemporalAdjusters.nextOrSame(it))
            }
            Regex("""^(\d{1,2})[./-](\d{1,2})(?:[./-](\d{2,4}))?$""").find(t)?.let { m ->
                val d = m.groupValues[1].toInt(); val mo = m.groupValues[2].toInt()
                val y = m.groupValues[3].takeIf { it.isNotEmpty() }?.toInt()?.let { if (it < 100) 2000 + it else it } ?: today.year
                return runCatching { LocalDate.of(y, mo, d) }.getOrNull()
            }
            return null
        }

        /** "12", "12:30", "12.30", "4pm", "16h", "24:00" -> minutes after midnight. */
        fun parseTime(s: String?): Int? {
            val t = s?.trim()?.lowercase()?.replace(" ", "")?.takeIf { it.isNotEmpty() } ?: return null
            val m = Regex("""^(\d{1,2})(?:[:.h](\d{2}))?h?(am|pm)?$""").find(t) ?: return null
            var h = m.groupValues[1].toInt()
            val min = m.groupValues[2].takeIf { it.isNotEmpty() }?.toInt() ?: 0
            when (m.groupValues[3]) {
                "pm" -> if (h < 12) h += 12
                "am" -> if (h == 12) h = 0
            }
            val total = h * 60 + min
            return total.takeIf { min < 60 && it in 0..1440 }
        }
    }
}
