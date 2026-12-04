package dev.securetasks.app.ui

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.List
import androidx.compose.material.icons.filled.AccountCircle
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Email
import androidx.compose.material3.Icon
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.securetasks.app.account.AccountRegistry

/** The app's main screens (the bottom bar). Compose's equivalent of one Fragment per tab. */
enum class Tab(val label: String, val title: String) {
    TASKS("Tasks", "Tasks"),
    GROUPS("Groups", "Groups"),
    TEAM("Team", "Team & invites"),
    ASSISTANT("Assistant", "Assistant"),
    ACCOUNT("Account", "Account"),
}

private val Tab.icon: ImageVector
    get() = when (this) {
        Tab.TASKS -> Icons.AutoMirrored.Filled.List
        Tab.GROUPS -> AppIcons.Groups
        Tab.TEAM -> Icons.Filled.Email
        Tab.ASSISTANT -> AppIcons.Sparkle
        Tab.ACCOUNT -> Icons.Filled.AccountCircle
    }

/**
 * Signed-in layout: top bar (account switcher, live dot), one screen per tab, bottom navigation,
 * a thin progress bar while something runs, and the latest result as a snackbar.
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun MainShell(
    entries: List<AccountRegistry.Entry>,
    activeId: String?,
    busy: Boolean,
    live: Boolean,
    latestMessage: String?,
    messageCount: Int,
    initialTab: Tab = Tab.TASKS,
    onSwitchAccount: (String) -> Unit,
    content: @Composable (Tab) -> Unit,
) {
    var tab by rememberSaveable(activeId) { mutableStateOf(initialTab) }
    val snackbar = remember { SnackbarHostState() }
    val active = entries.firstOrNull { it.id == activeId }
    val color = active?.let { accountColor(it.colorIndex) } ?: Color.Gray

    // Back from any tab goes to Tasks first (like a fragment back stack of one).
    BackHandler(enabled = tab != Tab.TASKS) { tab = Tab.TASKS }

    LaunchedEffect(messageCount) {
        val m = latestMessage ?: return@LaunchedEffect
        snackbar.currentSnackbarData?.dismiss()
        snackbar.showSnackbar(m.take(240))
    }

    Scaffold(
        topBar = {
            Column {
                TopAppBar(
                    title = { Text(tab.title, fontWeight = FontWeight.SemiBold) },
                    actions = {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Box(Modifier.size(8.dp).clip(CircleShape).background(if (live) tone.ok else tone.muted))
                            Spacer(Modifier.width(4.dp))
                            Text(if (live) "live" else "offline", style = MaterialTheme.typography.labelSmall, color = tone.muted)
                            Spacer(Modifier.width(8.dp))
                            AccountSwitcher(entries, activeId, busy, onSwitchAccount)
                        }
                    },
                )
                // Account colour stripe: on the screen mirror it's obvious whose phone view this is.
                Box(Modifier.fillMaxWidth().height(3.dp).background(color))
                if (busy) LinearProgressIndicator(Modifier.fillMaxWidth()) else Spacer(Modifier.height(4.dp))
            }
        },
        bottomBar = {
            NavigationBar {
                Tab.entries.forEach { t ->
                    NavigationBarItem(
                        selected = tab == t,
                        onClick = { tab = t },
                        icon = { Icon(t.icon, contentDescription = null) },
                        label = { Text(t.label, maxLines = 1) },
                    )
                }
            }
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { padding ->
        if (tab == Tab.ASSISTANT) {
            // Chat: its own message list + an input bar that sits on the keyboard (no page scrolling).
            Box(Modifier.fillMaxSize().padding(padding).consumeWindowInsets(padding).imePadding()) { content(tab) }
        } else {
            Column(
                Modifier.fillMaxSize().padding(padding).consumeWindowInsets(padding).imePadding().verticalScroll(rememberScrollState()).padding(PaddingValues(16.dp, 8.dp, 16.dp, 24.dp)),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                content(tab)
            }
        }
    }
}

@Composable
private fun AccountSwitcher(entries: List<AccountRegistry.Entry>, activeId: String?, busy: Boolean, onSelect: (String) -> Unit) {
    var open by remember { mutableStateOf(false) }
    val active = entries.firstOrNull { it.id == activeId }
    Box {
        TextButton(enabled = !busy, onClick = { open = true }) {
            Avatar(active?.label ?: "?", active?.let { accountColor(it.colorIndex) } ?: Color.Gray, size = 24)
            Spacer(Modifier.width(6.dp))
            Text(active?.label?.substringBefore('@') ?: "account", maxLines = 1, overflow = TextOverflow.Ellipsis,
                modifier = Modifier.width(88.dp))
            Icon(Icons.Filled.ArrowDropDown, contentDescription = null)
        }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            entries.forEach { e ->
                DropdownMenuItem(
                    text = { Text(e.label) },
                    trailingIcon = { if (e.id == activeId) Icon(Icons.Filled.Check, contentDescription = "active") },
                    leadingIcon = { Box(Modifier.size(12.dp).clip(CircleShape).background(accountColor(e.colorIndex))) },
                    onClick = { open = false; if (e.id != activeId) onSelect(e.id) },
                )
            }
            DropdownMenuItem(
                text = { Text("Add an account: open an invite or enrollment link", style = MaterialTheme.typography.bodySmall) },
                enabled = false, onClick = {},
            )
        }
    }
}
