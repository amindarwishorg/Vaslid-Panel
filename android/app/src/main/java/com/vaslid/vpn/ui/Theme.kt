package com.vaslid.vpn.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.unit.dp
import androidx.compose.material3.Typography
import androidx.compose.ui.text.ExperimentalTextApi
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.draw.clip
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.fillMaxSize

/** Vaslid brand tokens (internal/brand/files/BRAND.md, same values as the panel). */
object Brand {
    val Primary = Color(0xFF0B77A0)
    val GradientStart = Color(0xFF0A8FA3)
    val GradientEnd = Color(0xFF1E56C8)
    val Accent = Color(0xFFE8553A) // the "connected" node
    val Green = Color(0xFF15803D) // success
    val Amber = Color(0xFFB45309) // warning
    val Red = Color(0xFFC62828) // danger
    val Slate = Color(0xFF526079) // muted
}

private val Light = lightColorScheme(
    primary = Brand.Primary, onPrimary = Color.White,
    primaryContainer = Color(0xFFEDF7FA), onPrimaryContainer = Color(0xFF085F80),
    secondary = Brand.GradientEnd, onSecondary = Color.White,
    tertiary = Brand.Accent, onTertiary = Color(0xFF0B1220), error = Brand.Red,
    background = Color(0xFFF6F8FB), onBackground = Color(0xFF0B1220),
    surface = Color.White, onSurface = Color(0xFF0B1220),
    surfaceVariant = Color(0xFFEDF1F6), onSurfaceVariant = Brand.Slate,
    outline = Color(0xFF7C8BA1), outlineVariant = Color(0xFFDCE3EC),
    secondaryContainer = Color(0xFFEDF7FA), onSecondaryContainer = Color(0xFF085F80),
    surfaceContainerLowest = Color.White, surfaceContainerLow = Color(0xFFF9FAFC), surfaceContainer = Color.White,
    surfaceContainerHigh = Color(0xFFF1F4F8), surfaceContainerHighest = Color(0xFFEDF1F6),
)

private val Dark = darkColorScheme(
    primary = Color(0xFF38C6E0), onPrimary = Color(0xFF0B1220),
    primaryContainer = Color(0xFF0E2A38), onPrimaryContainer = Color(0xFF6FD8EA),
    secondary = Color(0xFF5B8CFF), onSecondary = Color(0xFF0B1220),
    tertiary = Color(0xFFFF8A65), onTertiary = Color(0xFF0B1220), error = Color(0xFFF87171),
    background = Color(0xFF0B1220), onBackground = Color(0xFFEAF0F7),
    surface = Color(0xFF131C2E), onSurface = Color(0xFFEAF0F7),
    surfaceVariant = Color(0xFF1A2438), onSurfaceVariant = Color(0xFF9AA8BD),
    outline = Color(0xFF64748B), outlineVariant = Color(0xFF2A3650),
    secondaryContainer = Color(0xFF0E2A38), onSecondaryContainer = Color(0xFF6FD8EA),
    surfaceContainerLowest = Color(0xFF0B1220), surfaceContainerLow = Color(0xFF111A2B), surfaceContainer = Color(0xFF131C2E),
    surfaceContainerHigh = Color(0xFF1A2438), surfaceContainerHighest = Color(0xFF212C42),
)

/**
 * Vazirmatn v33.003 (SIL OFL 1.1, assets/licenses/OFL-Vazirmatn.txt): the
 * brand's Persian typeface, the same file as the panel's (converted from
 * internal/brand/files/fonts/Vazirmatn-Variable.woff2 to TTF, unchanged
 * otherwise). One variable font, instanced per weight (API 26+).
 */
@OptIn(ExperimentalTextApi::class)
val Vazirmatn = FontFamily(
    listOf(FontWeight.Light, FontWeight.Normal, FontWeight.Medium, FontWeight.SemiBold, FontWeight.Bold).map { w ->
        Font(com.vaslid.vpn.R.font.vazirmatn, weight = w, variationSettings = FontVariation.Settings(FontVariation.weight(w.weight)))
    },
)

private fun TextStyle.vazir() = copy(fontFamily = Vazirmatn)

private val VaslidTypography = Typography().run {
    Typography(
        displayLarge = displayLarge.vazir(), displayMedium = displayMedium.vazir(), displaySmall = displaySmall.vazir(),
        headlineLarge = headlineLarge.vazir(), headlineMedium = headlineMedium.vazir(), headlineSmall = headlineSmall.vazir(),
        titleLarge = titleLarge.vazir(), titleMedium = titleMedium.vazir(), titleSmall = titleSmall.vazir(),
        bodyLarge = bodyLarge.vazir(), bodyMedium = bodyMedium.vazir(), bodySmall = bodySmall.vazir(),
        labelLarge = labelLarge.vazir(), labelMedium = labelMedium.vazir(), labelSmall = labelSmall.vazir(),
    )
}

/** The app icon as a composable: brand gradient tile with the route mark. */
@Composable
fun BrandMark(size: androidx.compose.ui.unit.Dp) {
    androidx.compose.foundation.layout.Box(
        androidx.compose.ui.Modifier.size(size)
            .clip(RoundedCornerShape(size * 0.27f))
            .background(androidx.compose.ui.graphics.Brush.linearGradient(listOf(Brand.GradientStart, Brand.GradientEnd))),
    ) {
        androidx.compose.foundation.Image(
            androidx.compose.ui.res.painterResource(com.vaslid.vpn.R.drawable.ic_launcher_foreground), null,
            androidx.compose.ui.Modifier.fillMaxSize(),
        )
    }
}

@Composable
fun VaslidTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (isSystemInDarkTheme()) Dark else Light,
        shapes = Shapes(small = RoundedCornerShape(10.dp), medium = RoundedCornerShape(16.dp), large = RoundedCornerShape(24.dp)),
        typography = VaslidTypography,
        content = content,
    )
}
