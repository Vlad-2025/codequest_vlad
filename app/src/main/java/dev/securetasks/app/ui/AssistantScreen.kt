package dev.securetasks.app.ui

import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.Surface
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material3.FilledIconButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SuggestionChip
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.securetasks.app.account.Session
import dev.securetasks.app.net.ApiClient
import dev.securetasks.shared.AssistantRequest
import dev.securetasks.shared.AssistantStatusDto
import dev.securetasks.shared.AvailabilityResultDto
import dev.securetasks.shared.ChatMessageDto
import dev.securetasks.shared.PersonDto
import dev.securetasks.shared.ToolRunDto
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.util.Locale

private data class ChatItem(val role: String, val text: String, val tools: List<ToolRunDto> = emptyList(), val error: Boolean = false)

/** Kept while the app is open, so switching tabs doesn't lose the conversation. */
private object ChatMemory {
    var items: List<ChatItem> = emptyList()
    var selected: Set<String> = emptySet()
    var owner: String? = null
}

/**
 * Chat with the company assistant (a small model on the company's own server).
 * The model only chooses who / which days / which hours; the server computes the free times exactly,
 * and that computed result is shown here as a card, separate from the model's words.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AssistantScreen(api: () -> ApiClient, token: String) {
    val scope = rememberCoroutineScope()
    val me = Session.user?.id
    if (ChatMemory.owner != me) { ChatMemory.items = emptyList(); ChatMemory.selected = emptySet(); ChatMemory.owner = me }

    var items by remember { mutableStateOf(ChatMemory.items) }
    var selected by remember { mutableStateOf(ChatMemory.selected) }
    var people by remember { mutableStateOf<List<PersonDto>>(emptyList()) }
    var status by remember { mutableStateOf<AssistantStatusDto?>(null) }
    var input by remember { mutableStateOf("") }
    var thinking by remember { mutableStateOf(false) }

    LaunchedEffect(token) {
        runCatching {
            withContext(Dispatchers.IO) {
                val client = api()
                status = runCatching { client.assistantStatus(token) }.getOrNull()
                people = client.org(token).people.sortedBy { it.email }
            }
        }
    }

    fun send(text: String) {
        val q = text.trim()
        if (q.isEmpty() || thinking) return
        items = items + ChatItem("user", q)
        ChatMemory.items = items
        input = ""
        thinking = true
        scope.launch {
            val item = try {
                val history = items.filter { !it.error }.map { ChatMessageDto(it.role, it.text) }
                val r = withContext(Dispatchers.IO) { api().ask(token, AssistantRequest(history, selected.toList())) }
                ChatItem("assistant", r.reply, r.tools)
            } catch (e: ApiClient.ApiError) {
                ChatItem("assistant", e.message ?: "The assistant failed.", error = true)
            } catch (e: Exception) {
                ChatItem("assistant", "Couldn't reach the assistant: ${e.message ?: e.javaClass.simpleName}", error = true)
            }
            items = items + item
            ChatMemory.items = items
            thinking = false
        }
    }

    val list = rememberLazyListState()
    var pickerOpen by remember { mutableStateOf(selected.isEmpty()) }
    // Keep the newest message in view (only when the conversation changes, not while typing).
    LaunchedEffect(items.size, thinking) {
        // Index 0 is the header; then one row per message; then "thinking" while waiting.
        if (items.isNotEmpty()) list.animateScrollToItem(items.size + if (thinking) 1 else 0)
    }

    Column(Modifier.fillMaxSize()) {
        LazyColumn(
            state = list,
            modifier = Modifier.weight(1f).fillMaxWidth(),
            contentPadding = PaddingValues(16.dp, 8.dp, 16.dp, 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            // ------------------------------------------------------------ header + people picker
            item(key = "header") {
                SectionCard(
                    "Company assistant",
                    when {
                        status == null -> "Checking the server…"
                        status!!.available -> "${status!!.model} on your company's server · it can't see task contents"
                        else -> status!!.detail
                    },
                    action = {
                        if (items.isNotEmpty()) TextButton(onClick = { items = emptyList(); ChatMemory.items = emptyList() }) { Text("New chat") }
                    },
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            if (selected.isEmpty()) "Ask about: nobody picked" else "Ask about: " + selected.joinToString { it.substringBefore('@') },
                            style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f),
                            maxLines = 2, overflow = TextOverflow.Ellipsis,
                        )
                        TextButton(onClick = { pickerOpen = !pickerOpen }) { Text(if (pickerOpen) "Done" else "Choose") }
                    }
                    if (pickerOpen) {
                        if (people.isEmpty()) Text("Loading people…", style = MaterialTheme.typography.bodySmall, color = tone.muted)
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            people.forEach { p ->
                                val on = p.email in selected
                                FilterChip(
                                    selected = on,
                                    onClick = { selected = if (on) selected - p.email else selected + p.email; ChatMemory.selected = selected },
                                    label = { Text(if (p.id == me) "me" else p.email.substringBefore('@')) },
                                )
                            }
                        }
                        Text("\"These people\" means the ones picked here. You can also type names or a group name.",
                            style = MaterialTheme.typography.bodySmall, color = tone.muted)
                    }
                }
            }

            if (items.isEmpty()) {
                item(key = "try") {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("Try", style = MaterialTheme.typography.labelLarge)
                        listOf(
                            "When are these people available between 12 and 16 today?",
                            "Who in these people is free tomorrow 09:00-12:00?",
                            "Find 1 hour this week when these people are all free",
                        ).forEach { s -> SuggestionChip(onClick = { input = s }, label = { Text(s) }) }
                    }
                }
            }
            itemsIndexed(items) { _, item ->
                if (item.role == "user") UserBubble(item.text) else AssistantBubble(item)
            }
            if (thinking) {
                item(key = "thinking") {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        LinearProgressIndicator(Modifier.fillMaxWidth())
                        Text("Thinking… a small model on the server's CPU can take up to a minute.",
                            style = MaterialTheme.typography.bodySmall, color = tone.muted)
                    }
                }
            }
        }

        // ---------------------------------------------------------------- input bar (fixed, above the keyboard)
        Surface(color = MaterialTheme.colorScheme.surfaceContainerLow, tonalElevation = 2.dp) {
            Row(
                Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedTextField(
                    value = input, onValueChange = { input = it.take(500) },
                    placeholder = { Text("Ask the assistant…") },
                    enabled = !thinking, maxLines = 4, modifier = Modifier.weight(1f),
                )
                FilledIconButton(enabled = !thinking && input.isNotBlank() && status?.available != false, onClick = { send(input) }) {
                    Icon(Icons.AutoMirrored.Filled.Send, contentDescription = "Send")
                }
            }
        }
    }
}

@Composable
private fun UserBubble(text: String) {
    Row(Modifier.fillMaxWidth()) {
        Spacer(Modifier.weight(0.15f))
        Box(
            Modifier.weight(0.85f, fill = false)
                .background(MaterialTheme.colorScheme.primary, RoundedCornerShape(16.dp, 16.dp, 4.dp, 16.dp))
                .padding(horizontal = 14.dp, vertical = 10.dp),
        ) { Text(text, color = MaterialTheme.colorScheme.onPrimary) }
    }
}

@Composable
private fun AssistantBubble(item: ChatItem) {
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(verticalAlignment = Alignment.Top) {
            Box(Modifier.size(28.dp).background(MaterialTheme.colorScheme.secondaryContainer, RoundedCornerShape(8.dp)),
                contentAlignment = Alignment.Center) {
                Icon(AppIcons.Sparkle, contentDescription = null, tint = MaterialTheme.colorScheme.onSecondaryContainer,
                    modifier = Modifier.size(16.dp))
            }
            Spacer(Modifier.width(8.dp))
            Box(
                Modifier.weight(1f, fill = false)
                    .background(
                        if (item.error) tone.badBg else MaterialTheme.colorScheme.surfaceContainerLowest,
                        RoundedCornerShape(4.dp, 16.dp, 16.dp, 16.dp),
                    )
                    .padding(horizontal = 14.dp, vertical = 10.dp),
            ) { Text(item.text, color = if (item.error) tone.bad else MaterialTheme.colorScheme.onSurface) }
        }
        item.tools.forEach { run ->
            when {
                run.availability != null -> AvailabilityCard(run.availability!!)
                run.error != null -> StatusLine("Tool ${run.tool}: ${run.error}", Kind.BAD, Modifier.padding(start = 36.dp))
            }
        }
    }
}

private val DAY = DateTimeFormatter.ofPattern("EEEE d MMMM", Locale.ENGLISH)

/** The exact, computed answer (not written by the model). */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AvailabilityCard(r: AvailabilityResultDto) {
    SectionCard("Free time, ${r.windowStart}-${r.windowEnd}", "Computed exactly from working hours and busy periods · ${r.timezone}") {
        r.days.forEach { d ->
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Text(runCatching { LocalDate.parse(d.date).format(DAY) }.getOrDefault(d.date),
                style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Everyone", modifier = Modifier.width(96.dp), fontWeight = FontWeight.Medium)
                if (d.common.isEmpty()) Text("no common slot of ${r.minMinutes}+ min", color = tone.muted,
                    style = MaterialTheme.typography.bodySmall)
                else FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    d.common.forEach { Chip("${it.start}-${it.end}", MaterialTheme.colorScheme.onPrimary, MaterialTheme.colorScheme.primary) }
                }
            }
            d.people.forEach { p ->
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Row(Modifier.width(96.dp), verticalAlignment = Alignment.CenterVertically) {
                        Avatar(p.email, Palette.Steel, size = 22)
                        Spacer(Modifier.width(6.dp))
                        Text(p.email.substringBefore('@'), maxLines = 1, overflow = TextOverflow.Ellipsis,
                            style = MaterialTheme.typography.bodyMedium)
                    }
                    when {
                        p.free.isEmpty() -> Text(p.note ?: "busy", color = tone.muted, style = MaterialTheme.typography.bodySmall)
                        else -> FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            p.free.forEach { Chip("${it.start}-${it.end}", MaterialTheme.colorScheme.onSecondaryContainer, MaterialTheme.colorScheme.secondaryContainer) }
                        }
                    }
                }
            }
        }
        if (r.unknown.isNotEmpty()) StatusLine("Not found: ${r.unknown.joinToString()}", Kind.WAIT)
    }
}
