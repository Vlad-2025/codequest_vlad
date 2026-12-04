package dev.securetasks.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.materialIcon
import androidx.compose.material.icons.materialPath
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonColors
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

// ------------------------------------------------------------------ buttons (flat, square-ish corners)

private val ButtonShape = RoundedCornerShape(8.dp)
private val ButtonPadding = PaddingValues(horizontal = 16.dp, vertical = 10.dp)

/** Main action: filled navy. */
@Composable
fun AppButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    colors: ButtonColors = ButtonDefaults.buttonColors(),
    content: @Composable RowScope.() -> Unit,
) = Button(onClick = onClick, modifier = modifier, enabled = enabled, shape = ButtonShape, colors = colors,
    contentPadding = ButtonPadding, content = content)

/** Secondary action: flat tonal (no outline). */
@Composable
fun SoftButton(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    colors: ButtonColors = ButtonDefaults.filledTonalButtonColors(),
    content: @Composable RowScope.() -> Unit,
) = FilledTonalButton(onClick = onClick, modifier = modifier, enabled = enabled, shape = ButtonShape, colors = colors,
    contentPadding = ButtonPadding, content = content)

/** Tonal button for destructive actions (red text). */
@Composable
fun dangerColors(): ButtonColors = ButtonDefaults.filledTonalButtonColors(containerColor = tone.badBg, contentColor = tone.bad)

// ------------------------------------------------------------------ cards, chips, status lines

/** A titled card used by every screen, so they all look the same. */
@Composable
fun SectionCard(title: String, subtitle: String? = null, action: (@Composable () -> Unit)? = null, content: @Composable () -> Unit) {
    Card(
        Modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.large,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLowest),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    if (subtitle != null) Text(subtitle, style = MaterialTheme.typography.bodySmall, color = tone.muted)
                }
                action?.invoke()
            }
            content()
        }
    }
}

enum class Kind { OK, WAIT, BAD, INFO, LOCKED }

@Composable
private fun kindColor(kind: Kind): Color = when (kind) {
    Kind.OK, Kind.LOCKED -> tone.ok
    Kind.WAIT -> tone.warn
    Kind.BAD -> tone.bad
    Kind.INFO -> tone.muted
}

private fun kindIcon(kind: Kind): ImageVector = when (kind) {
    Kind.OK -> Icons.Filled.CheckCircle
    Kind.WAIT, Kind.INFO -> Icons.Filled.Info
    Kind.BAD -> Icons.Filled.Warning
    Kind.LOCKED -> Icons.Filled.Lock
}

/** Icon + text in the status colour: "Verified", "Waiting for approval", "Signature invalid", ... */
@Composable
fun StatusLine(text: String, kind: Kind, modifier: Modifier = Modifier) {
    val c = kindColor(kind)
    Row(modifier, verticalAlignment = Alignment.Top) {
        Icon(kindIcon(kind), contentDescription = null, tint = c, modifier = Modifier.padding(top = 1.dp).size(16.dp))
        Spacer(Modifier.width(6.dp))
        Text(text, color = c, style = MaterialTheme.typography.bodySmall)
    }
}

/** Small coloured label: "enforce", "done", "approved", ... */
@Composable
fun Chip(text: String, fg: Color, bg: Color, icon: ImageVector? = null) {
    Row(
        Modifier.clip(RoundedCornerShape(6.dp)).background(bg).padding(horizontal = 8.dp, vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, tint = fg, modifier = Modifier.size(14.dp))
            Spacer(Modifier.width(4.dp))
        }
        Text(text, color = fg, style = MaterialTheme.typography.labelMedium, maxLines = 1)
    }
}

@Composable
fun StatusChip(text: String, kind: Kind) = when (kind) {
    Kind.OK, Kind.LOCKED -> Chip(text, tone.ok, tone.okBg, kindIcon(kind))
    Kind.WAIT -> Chip(text, tone.warn, tone.warnBg, kindIcon(kind))
    Kind.BAD -> Chip(text, tone.bad, tone.badBg, kindIcon(kind))
    Kind.INFO -> Chip(text, tone.muted, MaterialTheme.colorScheme.surfaceContainer)
}

/** Round avatar with a person's initial. */
@Composable
fun Avatar(label: String, color: Color, size: Int = 32) {
    Box(Modifier.size(size.dp).clip(CircleShape).background(color), contentAlignment = Alignment.Center) {
        Text(label.firstOrNull()?.uppercase() ?: "?", color = Color.White, fontSize = (size * 0.42f).sp,
            fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Clip)
    }
}

// ------------------------------------------------------------------ icons not in the core set

object AppIcons {
    /** Two people. */
    val Groups: ImageVector by lazy {
        materialIcon(name = "SecureTasks.Groups") {
            materialPath {
                // left person: head + shoulders
                moveTo(5.5f, 8f); arcToRelative(3.5f, 3.5f, 0f, true, true, 7f, 0f); arcToRelative(3.5f, 3.5f, 0f, true, true, -7f, 0f); close()
                moveTo(2f, 19f); verticalLineToRelative(-1.2f)
                curveToRelative(0f, -2.6f, 4.7f, -3.8f, 7f, -3.8f); reflectiveCurveToRelative(7f, 1.2f, 7f, 3.8f)
                verticalLineTo(19f); close()
                // right person, partly behind
                moveTo(14.2f, 8.5f); arcToRelative(2.6f, 2.6f, 0f, true, true, 5.2f, 0f); arcToRelative(2.6f, 2.6f, 0f, true, true, -5.2f, 0f); close()
                moveTo(16.9f, 14.1f); curveToRelative(2.1f, 0.4f, 5.1f, 1.4f, 5.1f, 3.4f); verticalLineTo(19f)
                horizontalLineToRelative(-4.6f); verticalLineToRelative(-1.2f); curveToRelative(0f, -1.5f, -0.2f, -2.7f, -0.5f, -3.7f); close()
            }
        }
    }

    /** Sparkle, for the assistant. */
    val Sparkle: ImageVector by lazy {
        materialIcon(name = "SecureTasks.Sparkle") {
            materialPath {
                moveTo(10f, 2f); lineTo(12.2f, 8.8f); lineTo(19f, 11f); lineTo(12.2f, 13.2f)
                lineTo(10f, 20f); lineTo(7.8f, 13.2f); lineTo(1f, 11f); lineTo(7.8f, 8.8f); close()
                moveTo(19f, 1f); lineTo(20f, 3.6f); lineTo(22.6f, 4.6f); lineTo(20f, 5.6f)
                lineTo(19f, 8.2f); lineTo(18f, 5.6f); lineTo(15.4f, 4.6f); lineTo(18f, 3.6f); close()
            }
        }
    }
}
