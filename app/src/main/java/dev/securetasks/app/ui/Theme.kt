package dev.securetasks.app.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp

/** The palette: light grey, navy, steel blue, sky blue, warm grey. */
object Palette {
    val Mist = Color(0xFFE7ECEF)
    val Navy = Color(0xFF274C77)
    val Steel = Color(0xFF6096BA)
    val Sky = Color(0xFFA3CEF1)
    val Stone = Color(0xFF8B8C89)
}

/** Status colours (ok / waiting / problem), built from the palette; errors stay red so they can't be missed. */
@Immutable
data class StatusColors(val ok: Color, val warn: Color, val bad: Color, val muted: Color, val okBg: Color, val warnBg: Color, val badBg: Color)

private val LightStatus = StatusColors(
    ok = Palette.Navy, warn = Color(0xFF3F6F94), bad = Color(0xFFB3261E), muted = Color(0xFF6D6E6B),
    okBg = Color(0xFFD3E7F8), warnBg = Palette.Mist, badBg = Color(0xFFF9DEDC),
)
private val DarkStatus = StatusColors(
    ok = Palette.Sky, warn = Color(0xFF9CC3E2), bad = Color(0xFFFFB4AB), muted = Color(0xFFA5A6A3),
    okBg = Color(0xFF1D3A5C), warnBg = Color(0xFF22313F), badBg = Color(0xFF5C1A15),
)

val LocalStatusColors = staticCompositionLocalOf { LightStatus }

private val Light = lightColorScheme(
    primary = Palette.Navy, onPrimary = Color.White,
    primaryContainer = Palette.Sky, onPrimaryContainer = Color(0xFF0E2A47),
    secondary = Palette.Steel, onSecondary = Color.White,
    secondaryContainer = Color(0xFFD3E7F8), onSecondaryContainer = Color(0xFF0E2A47),
    tertiary = Palette.Stone, onTertiary = Color.White,
    background = Palette.Mist, onBackground = Color(0xFF1A1C1E),
    surface = Palette.Mist, onSurface = Color(0xFF1A1C1E), onSurfaceVariant = Color(0xFF4A4B48),
    surfaceContainerLowest = Color.White, surfaceContainerLow = Color(0xFFF3F6F8),
    surfaceContainer = Color(0xFFEEF2F4), surfaceContainerHigh = Color(0xFFDDE4E9), surfaceContainerHighest = Color(0xFFD3DCE2),
    outline = Palette.Stone, outlineVariant = Color(0xFFC9CDCF),
)
private val Dark = darkColorScheme(
    primary = Palette.Sky, onPrimary = Color(0xFF0E2A47),
    primaryContainer = Palette.Navy, onPrimaryContainer = Palette.Mist,
    secondary = Palette.Steel, onSecondary = Color.White,
    secondaryContainer = Color(0xFF1D3A5C), onSecondaryContainer = Palette.Mist,
    tertiary = Palette.Stone,
    background = Color(0xFF0F1B2A), onBackground = Palette.Mist,
    surface = Color(0xFF0F1B2A), onSurface = Palette.Mist, onSurfaceVariant = Color(0xFFC3C7CA),
    surfaceContainerLowest = Color(0xFF142233), surfaceContainerLow = Color(0xFF172739),
    surfaceContainer = Color(0xFF1B2C40), surfaceContainerHigh = Color(0xFF22354B), surfaceContainerHighest = Color(0xFF2A3E55),
    outline = Palette.Stone, outlineVariant = Color(0xFF3A4650),
)

@Composable
fun SecureTasksTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    CompositionLocalProvider(LocalStatusColors provides if (dark) DarkStatus else LightStatus) {
        MaterialTheme(
            colorScheme = if (dark) Dark else Light,
            shapes = Shapes(
                extraSmall = RoundedCornerShape(4.dp), small = RoundedCornerShape(8.dp),
                medium = RoundedCornerShape(12.dp), large = RoundedCornerShape(16.dp),
            ),
            content = content,
        )
    }
}

/** Shortcut: `tone.ok`, `tone.bad`, ... */
val tone: StatusColors @Composable get() = LocalStatusColors.current
