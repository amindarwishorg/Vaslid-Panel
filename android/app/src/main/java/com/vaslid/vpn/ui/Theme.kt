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

/** Vaslid design tokens (docs/design-system.md): brand green and blue. */
object Brand {
    val Green = Color(0xFF0E9F6E)
    val Blue = Color(0xFF2563EB)
    val Amber = Color(0xFFD97706)
    val Red = Color(0xFFDC2626)
    val Slate = Color(0xFF64748B)
}

private val Light = lightColorScheme(
    primary = Brand.Green, onPrimary = Color.White,
    secondary = Brand.Blue, onSecondary = Color.White,
    tertiary = Brand.Amber, error = Brand.Red,
    background = Color(0xFFF7FAF9), surface = Color.White,
    surfaceVariant = Color(0xFFEEF3F1), onSurfaceVariant = Color(0xFF475569),
    outline = Color(0xFFCBD5E1),
)

private val Dark = darkColorScheme(
    primary = Color(0xFF34D399), onPrimary = Color(0xFF052E1F),
    secondary = Color(0xFF60A5FA), onSecondary = Color(0xFF0B1A33),
    tertiary = Color(0xFFFBBF24), error = Color(0xFFF87171),
    background = Color(0xFF0B1220), surface = Color(0xFF111A2E),
    surfaceVariant = Color(0xFF1C2740), onSurfaceVariant = Color(0xFFA8B3C7),
    outline = Color(0xFF334155),
)

@Composable
fun VaslidTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (isSystemInDarkTheme()) Dark else Light,
        shapes = Shapes(small = RoundedCornerShape(10.dp), medium = RoundedCornerShape(16.dp), large = RoundedCornerShape(24.dp)),
        content = content,
    )
}
