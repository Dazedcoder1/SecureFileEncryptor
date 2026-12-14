package io.github.dazedcoder1.sfe.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.Folder
import androidx.compose.material.icons.outlined.InsertDriveFile
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.dazedcoder1.sfe.Item
import io.github.dazedcoder1.sfe.ItemState
import io.github.dazedcoder1.sfe.R
import io.github.dazedcoder1.sfe.core.Passwords
import io.github.dazedcoder1.sfe.message
import io.github.dazedcoder1.sfe.tr

@Composable
fun BrandMark(size: Dp = 36.dp) {
    Box(
        Modifier
            .size(size)
            .clip(RoundedCornerShape(size * 0.24f))
            .background(Brush.linearGradient(listOf(Color(0xFF8A7CFF), Color(0xFF3F6BEA)))),
        contentAlignment = Alignment.Center,
    ) {
        Image(painterResource(R.drawable.ic_launcher_foreground), contentDescription = null, modifier = Modifier.requiredSize(size * 1.75f))
    }
}

@Composable
fun PageHeader(title: String, subtitle: String) {
    val p = LocalPalette.current
    Column(Modifier.padding(bottom = 4.dp)) {
        Text(title, style = MaterialTheme.typography.headlineMedium)
        Spacer(Modifier.height(4.dp))
        Text(subtitle, color = p.muted, fontSize = 14.sp, lineHeight = 20.sp)
    }
}

@Composable
fun SfeCard(modifier: Modifier = Modifier, padding: PaddingValues = PaddingValues(16.dp), content: @Composable ColumnScope.() -> Unit) {
    val p = LocalPalette.current
    Column(
        modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(p.surface)
            .border(1.dp, p.border, RoundedCornerShape(14.dp))
            .padding(padding),
        content = content,
    )
}

@Composable
fun SectionTitle(text: String, modifier: Modifier = Modifier) {
    Text(text.uppercase(), style = SectionTitleStyle, color = LocalPalette.current.muted, modifier = modifier.padding(bottom = 10.dp))
}

@Composable
fun PrimaryButton(text: String, icon: ImageVector?, enabled: Boolean, onClick: () -> Unit, modifier: Modifier = Modifier) {
    val p = LocalPalette.current
    Button(
        onClick = onClick,
        enabled = enabled,
        shape = RoundedCornerShape(12.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = p.accent, contentColor = p.accentText, disabledContainerColor = p.border, disabledContentColor = p.muted,
        ),
        contentPadding = PaddingValues(horizontal = 18.dp, vertical = 14.dp),
        modifier = modifier.fillMaxWidth().height(54.dp),
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
        }
        Text(text, fontWeight = FontWeight.SemiBold, fontSize = 16.sp)
    }
}

@Composable
fun SecondaryButton(text: String, icon: ImageVector?, onClick: () -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true) {
    val p = LocalPalette.current
    OutlinedButton(
        onClick = onClick,
        enabled = enabled,
        shape = RoundedCornerShape(10.dp),
        border = androidx.compose.foundation.BorderStroke(1.dp, p.border),
        colors = ButtonDefaults.outlinedButtonColors(containerColor = p.surface2, contentColor = p.text, disabledContentColor = p.muted),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 10.dp),
        modifier = modifier,
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(6.dp))
        }
        Text(text, fontWeight = FontWeight.SemiBold, maxLines = 1)
    }
}

@Composable
fun DropZone(icon: ImageVector, title: String, subtitle: String, buttons: @Composable () -> Unit) {
    val p = LocalPalette.current
    Column(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(p.surface)
            .drawBehind {
                drawRoundRect(
                    color = p.border,
                    style = Stroke(width = 2.dp.toPx(), pathEffect = PathEffect.dashPathEffect(floatArrayOf(10.dp.toPx(), 7.dp.toPx()))),
                    cornerRadius = CornerRadius(16.dp.toPx()),
                )
            }
            .padding(horizontal = 18.dp, vertical = 22.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Icon(icon, contentDescription = null, tint = p.accent, modifier = Modifier.size(34.dp))
        Spacer(Modifier.height(10.dp))
        Text(title, fontSize = 17.sp, fontWeight = FontWeight.Bold, color = p.text)
        Spacer(Modifier.height(4.dp))
        Text(subtitle, color = p.muted, fontSize = 13.sp, lineHeight = 18.sp, textAlign = androidx.compose.ui.text.style.TextAlign.Center)
        Spacer(Modifier.height(14.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) { buttons() }
    }
}

@Composable
fun ItemRow(item: Item, busy: Boolean, onRemove: () -> Unit, onOpen: (() -> Unit)?) {
    val p = LocalPalette.current
    val failed = item.state == ItemState.FAILED
    Row(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(p.surface)
            .border(1.dp, if (failed) p.danger.copy(alpha = 0.5f) else p.border, RoundedCornerShape(12.dp))
            .then(if (onOpen != null) Modifier.clickable(onClick = onOpen) else Modifier)
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            Modifier.size(38.dp).clip(RoundedCornerShape(10.dp)).background(p.accentSoft),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                when {
                    item.isFolder -> Icons.Outlined.Folder
                    item.name.endsWith(".sfep", true) -> Icons.Outlined.Lock
                    else -> Icons.Outlined.InsertDriveFile
                },
                contentDescription = null, tint = p.accent, modifier = Modifier.size(20.dp),
            )
        }
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(item.name, color = p.text, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
            val line = item.message ?: item.details.orEmpty()
            val color = when (item.state) {
                ItemState.FAILED -> p.danger
                ItemState.DONE -> p.success
                else -> p.muted
            }
            if (line.isNotEmpty()) Text(line, color = color, fontSize = 12.sp, lineHeight = 16.sp, maxLines = 3, overflow = TextOverflow.Ellipsis)
        }
        Spacer(Modifier.width(8.dp))
        when (item.state) {
            ItemState.WORKING -> CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp, color = p.accent)
            ItemState.DONE -> Icon(Icons.Outlined.CheckCircle, contentDescription = tr(R.string.done), tint = p.success)
            else -> {
                if (failed) Icon(Icons.Outlined.ErrorOutline, contentDescription = tr(R.string.failed), tint = p.danger, modifier = Modifier.padding(end = 2.dp))
                IconButton(onClick = onRemove, enabled = !busy, modifier = Modifier.size(36.dp)) {
                    Icon(Icons.Outlined.Close, contentDescription = tr(R.string.remove, item.name), tint = p.muted, modifier = Modifier.size(18.dp))
                }
            }
        }
    }
}

@Composable
fun PasswordField(
    value: String,
    onChange: (String) -> Unit,
    label: String,
    enabled: Boolean,
    modifier: Modifier = Modifier,
    startVisible: Boolean = false,
    isError: Boolean = false,
) {
    val p = LocalPalette.current
    var visible by rememberSaveable(startVisible) { mutableStateOf(startVisible) }
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        singleLine = true,
        enabled = enabled,
        isError = isError,
        visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
        trailingIcon = {
            IconButton(onClick = { visible = !visible }) {
                Icon(
                    if (visible) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                    contentDescription = if (visible) tr(R.string.hide_password) else tr(R.string.show_password),
                    tint = p.muted,
                )
            }
        },
        shape = RoundedCornerShape(10.dp),
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = p.accent, unfocusedBorderColor = p.border,
            focusedContainerColor = p.surface2, unfocusedContainerColor = p.surface2, disabledContainerColor = p.surface2,
            focusedLabelColor = p.accent, unfocusedLabelColor = p.muted, cursorColor = p.accent,
        ),
        modifier = modifier.fillMaxWidth(),
    )
}

@Composable
fun StrengthMeter(password: String) {
    val p = LocalPalette.current
    val report = remember(password) { Passwords.estimate(password) }
    val target = when (report.strength) {
        Passwords.Strength.VERY_WEAK, Passwords.Strength.WEAK -> p.danger
        Passwords.Strength.FAIR -> p.warning
        else -> p.success
    }
    val color by animateColorAsState(target, label = "strength colour")
    val fraction by animateFloatAsState(if (password.isEmpty()) 0f else (report.strength.ordinal + 1) / 5f, label = "strength")
    Column(Modifier.fillMaxWidth().semantics { contentDescription = tr(R.string.strength, message(report.strength.label)) }) {
        Box(Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(3.dp)).background(p.border)) {
            Box(Modifier.fillMaxWidth(fraction).height(6.dp).clip(RoundedCornerShape(3.dp)).background(color))
        }
        Spacer(Modifier.height(6.dp))
        if (password.isNotEmpty()) {
            Text(tr(R.string.strength, message(report.strength.label)), color = p.text, fontSize = 13.sp)
        }
        Text(message(report.hint), color = p.muted, fontSize = 13.sp)
    }
}

@Composable
fun ToggleRow(title: String, subtitle: String?, checked: Boolean, enabled: Boolean = true, onChange: (Boolean) -> Unit) {
    val p = LocalPalette.current
    Row(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .clickable(enabled = enabled) { onChange(!checked) }
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(title, color = p.text, fontSize = 15.sp)
            if (subtitle != null) Text(subtitle, color = p.muted, fontSize = 12.sp, lineHeight = 16.sp)
        }
        Spacer(Modifier.width(12.dp))
        Switch(
            checked = checked,
            onCheckedChange = onChange,
            enabled = enabled,
            colors = SwitchDefaults.colors(
                checkedTrackColor = p.accent, checkedThumbColor = p.accentText,
                uncheckedTrackColor = p.surface2, uncheckedBorderColor = p.border, uncheckedThumbColor = p.muted,
            ),
        )
    }
}

@Composable
fun SaveToRow(label: String?, enabled: Boolean, onChoose: () -> Unit) {
    val p = LocalPalette.current
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.weight(1f)) {
            Text(tr(R.string.save_to), color = p.text, fontSize = 15.sp)
            Text(label ?: tr(R.string.not_chosen_yet), color = if (label == null) p.warning else p.muted, fontSize = 12.sp, lineHeight = 16.sp)
        }
        Spacer(Modifier.width(12.dp))
        SecondaryButton(if (label == null) tr(R.string.choose) else tr(R.string.change), Icons.Outlined.Folder, onChoose, enabled = enabled)
    }
}

@Composable
fun WorkCard(label: String, fraction: Float, onCancel: () -> Unit) {
    val p = LocalPalette.current
    val shown by animateFloatAsState(fraction, label = "progress")
    SfeCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(label, color = p.text, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f), maxLines = 2, overflow = TextOverflow.Ellipsis)
            Text("${(fraction * 100).toInt()}%", color = p.muted, fontSize = 13.sp)
        }
        Spacer(Modifier.height(10.dp))
        LinearProgressIndicator(
            progress = { shown },
            modifier = Modifier.fillMaxWidth().height(8.dp).clip(RoundedCornerShape(4.dp)),
            color = p.accent,
            trackColor = p.border,
            drawStopIndicator = {},
        )
        Spacer(Modifier.height(6.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(tr(R.string.keep_the_app_open_until_it), color = p.muted, fontSize = 12.sp, modifier = Modifier.weight(1f))
            TextButton(onClick = onCancel) { Text(tr(R.string.cancel), color = p.danger) }
        }
    }
}

@Composable
fun Banner(text: String, good: Boolean) {
    val p = LocalPalette.current
    val color = if (good) p.success else p.danger
    Row(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(color.copy(alpha = if (p.dark) 0.14f else 0.09f))
            .border(1.dp, color.copy(alpha = 0.35f), RoundedCornerShape(12.dp))
            .padding(12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(if (good) Icons.Outlined.CheckCircle else Icons.Outlined.ErrorOutline, contentDescription = null, tint = color)
        Spacer(Modifier.width(10.dp))
        Text(text, color = p.text, fontSize = 14.sp, lineHeight = 19.sp)
    }
}
