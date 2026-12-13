package io.github.dazedcoder1.sfe.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

/** The desktop app's palettes (sfe/gui/theme.py), so both apps look alike. */
@Immutable
data class Palette(
    val dark: Boolean,
    val bg: Color,
    val bar: Color,
    val surface: Color,
    val surface2: Color,
    val border: Color,
    val text: Color,
    val muted: Color,
    val accent: Color,
    val accentHover: Color,
    val accentText: Color,
    val accentSoft: Color,
    val success: Color,
    val danger: Color,
    val warning: Color,
)

val DarkPalette = Palette(
    dark = true,
    bg = Color(0xFF0E1016),
    bar = Color(0xFF12151D),
    surface = Color(0xFF171B25),
    surface2 = Color(0xFF1F2431),
    border = Color(0xFF2A3040),
    text = Color(0xFFE9ECF3),
    muted = Color(0xFF98A1B3),
    accent = Color(0xFF7C8CFF),
    accentHover = Color(0xFF93A0FF),
    accentText = Color(0xFF0B0D14),
    accentSoft = Color(0xFF252B47),
    success = Color(0xFF3DD68C),
    danger = Color(0xFFFF6B6B),
    warning = Color(0xFFF5B94A),
)

val LightPalette = Palette(
    dark = false,
    bg = Color(0xFFF4F5F9),
    bar = Color(0xFFECEEF4),
    surface = Color(0xFFFFFFFF),
    surface2 = Color(0xFFF3F4F8),
    border = Color(0xFFDFE2EB),
    text = Color(0xFF151922),
    muted = Color(0xFF5D667A),
    accent = Color(0xFF4B5EE8),
    accentHover = Color(0xFF3D4FD6),
    accentText = Color(0xFFFFFFFF),
    accentSoft = Color(0xFFE7EAFD),
    success = Color(0xFF178A55),
    danger = Color(0xFFD3423D),
    warning = Color(0xFFB7791F),
)

val LocalPalette = staticCompositionLocalOf { LightPalette }

@Composable
fun isDark(theme: String): Boolean = when (theme) {
    "dark" -> true
    "light" -> false
    else -> isSystemInDarkTheme()
}

@Composable
fun SecureFileTheme(dark: Boolean, content: @Composable () -> Unit) {
    val p = if (dark) DarkPalette else LightPalette
    val scheme = if (dark) {
        darkColorScheme(
            primary = p.accent, onPrimary = p.accentText, primaryContainer = p.accentSoft, onPrimaryContainer = p.accent,
            secondary = p.accent, onSecondary = p.accentText, secondaryContainer = p.accentSoft, onSecondaryContainer = p.accent,
            background = p.bg, onBackground = p.text, surface = p.surface, onSurface = p.text,
            surfaceVariant = p.surface2, onSurfaceVariant = p.muted, surfaceContainer = p.bar,
            surfaceContainerHigh = p.surface2, surfaceContainerHighest = p.surface2, surfaceContainerLow = p.surface,
            outline = p.border, outlineVariant = p.border, error = p.danger, onError = p.accentText,
        )
    } else {
        lightColorScheme(
            primary = p.accent, onPrimary = p.accentText, primaryContainer = p.accentSoft, onPrimaryContainer = p.accent,
            secondary = p.accent, onSecondary = p.accentText, secondaryContainer = p.accentSoft, onSecondaryContainer = p.accent,
            background = p.bg, onBackground = p.text, surface = p.surface, onSurface = p.text,
            surfaceVariant = p.surface2, onSurfaceVariant = p.muted, surfaceContainer = p.bar,
            surfaceContainerHigh = p.surface2, surfaceContainerHighest = p.surface2, surfaceContainerLow = p.surface,
            outline = p.border, outlineVariant = p.border, error = p.danger, onError = Color.White,
        )
    }
    val base = Typography()
    val type = base.copy(
        headlineMedium = base.headlineMedium.copy(fontSize = 26.sp, fontWeight = FontWeight.Bold, color = p.text),
        titleMedium = base.titleMedium.copy(fontWeight = FontWeight.SemiBold),
        bodyLarge = base.bodyLarge.copy(fontSize = 15.sp),
        bodyMedium = base.bodyMedium.copy(fontSize = 14.sp),
        labelLarge = base.labelLarge.copy(fontWeight = FontWeight.SemiBold, fontSize = 15.sp),
    )
    CompositionLocalProvider(LocalPalette provides p) {
        MaterialTheme(colorScheme = scheme, typography = type, content = content)
    }
}

val SectionTitleStyle = TextStyle(fontSize = 13.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.5.sp)
