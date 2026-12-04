package dev.securetasks.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.securetasks.app.net.ApiClient
import dev.securetasks.shared.BusyBlockDto
import dev.securetasks.shared.MyAvailabilityDto
import dev.securetasks.shared.WorkHoursDto
import java.time.Instant
import java.time.LocalDate
import java.time.LocalTime
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

private val DAYS = listOf("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
private val HM = DateTimeFormatter.ofPattern("HH:mm")
private val DAY = DateTimeFormatter.ofPattern("EEE d MMM", Locale.ENGLISH)

/**
 * My availability: working hours and busy periods. Only times are shared with the server (no
 * titles); the assistant's tool computes who is free from exactly this.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AvailabilitySection(
    api: () -> ApiClient,
    token: String,
    busy: Boolean,
    run: (label: String, block: suspend () -> String) -> Unit,
) {
    var data by remember { mutableStateOf<MyAvailabilityDto?>(null) }
    var days by remember { mutableStateOf(31) }
    var start by remember { mutableStateOf("09:00") }
    var end by remember { mutableStateOf("17:00") }
    var blockDate by remember { mutableStateOf(LocalDate.now().toString()) }
    var blockFrom by remember { mutableStateOf("12:00") }
    var blockTo by remember { mutableStateOf("13:00") }

    fun load(label: String = "Refresh availability", action: suspend (ApiClient) -> String? = { null }) = run(label) {
        val client = api()
        val msg = action(client)
        val d = client.myAvailability(token)
        data = d
        days = d.hours.days
        start = "%02d:%02d".format(d.hours.startMin / 60, d.hours.startMin % 60)
        end = "%02d:%02d".format(d.hours.endMin / 60, d.hours.endMin % 60)
        msg ?: "Availability loaded."
    }
    LaunchedEffect(token) { load() }

    fun minutes(t: String): Int? = runCatching { LocalTime.parse(t.trim().padStart(5, '0')) }.getOrNull()?.let { it.hour * 60 + it.minute }
        ?: if (t.trim() == "24:00") 1440 else null

    val zone = data?.timezone?.let { runCatching { ZoneId.of(it) }.getOrNull() } ?: ZoneId.systemDefault()

    SectionCard("My availability", "Only times are shared, never what you're doing · times in ${zone.id}") {
        Text("Working days", style = MaterialTheme.typography.labelLarge)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            DAYS.forEachIndexed { i, name ->
                val bit = 1 shl i
                FilterChip(selected = days and bit != 0, onClick = { days = days xor bit }, label = { Text(name) })
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(start, { start = it.take(5) }, label = { Text("From") }, singleLine = true, modifier = Modifier.weight(1f))
            OutlinedTextField(end, { end = it.take(5) }, label = { Text("To") }, singleLine = true, modifier = Modifier.weight(1f))
            AppButton(enabled = !busy, onClick = {
                val s = minutes(start); val e = minutes(end)
                load("Save working hours") { client ->
                    require(s != null && e != null && s < e) { "Use times like 09:00 and 17:00, start before end." }
                    client.setWorkHours(token, WorkHoursDto(days, s, e))
                    "Working hours saved."
                }
            }) { Text("Save") }
        }

        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        Text("Busy periods", style = MaterialTheme.typography.labelLarge)
        val blocks = data?.blocks.orEmpty()
        if (blocks.isEmpty()) Text("None. Add the times you're not available.", style = MaterialTheme.typography.bodySmall, color = tone.muted)
        blocks.forEach { b ->
            val s = Instant.ofEpochMilli(b.startMillis).atZone(zone)
            val e = Instant.ofEpochMilli(b.endMillis).atZone(zone)
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                Text(
                    s.format(DAY) + "  " + s.format(HM) + " - " +
                        (if (e.toLocalDate() == s.toLocalDate()) "" else e.format(DAY) + " ") + e.format(HM),
                    modifier = Modifier.weight(1f),
                )
                TextButton(enabled = !busy, onClick = {
                    load("Remove busy period") { client -> client.deleteBusy(token, b.id); "Busy period removed." }
                }) { Text("Remove", color = tone.bad) }
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(blockDate, { blockDate = it.take(10) }, label = { Text("Date") }, singleLine = true, modifier = Modifier.weight(1.4f))
            OutlinedTextField(blockFrom, { blockFrom = it.take(5) }, label = { Text("From") }, singleLine = true, modifier = Modifier.weight(1f))
            OutlinedTextField(blockTo, { blockTo = it.take(5) }, label = { Text("To") }, singleLine = true, modifier = Modifier.weight(1f))
        }
        SoftButton(enabled = !busy, modifier = Modifier.fillMaxWidth(), onClick = {
            load("Add busy period") { client ->
                val date = runCatching { LocalDate.parse(blockDate.trim()) }.getOrNull() ?: error("Date must look like 2026-12-05.")
                val s = minutes(blockFrom) ?: error("Use a time like 12:00.")
                val e = minutes(blockTo) ?: error("Use a time like 13:00.")
                require(s < e) { "The busy period must end after it starts." }
                val startMs = date.atStartOfDay(zone).plusMinutes(s.toLong()).toInstant().toEpochMilli()
                val endMs = date.atStartOfDay(zone).plusMinutes(e.toLong()).toInstant().toEpochMilli()
                client.addBusy(token, BusyBlockDto(startMillis = startMs, endMillis = endMs))
                "Busy period added."
            }
        }) { Text("Add busy period") }
    }
}
