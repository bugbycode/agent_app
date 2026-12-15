package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.SettingsEthernet
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.model.LogLevel
import com.example.model.ProxyLogEntry
import com.example.model.RouteOutcome
import com.example.ui.ProxyUiState
import com.example.ui.theme.AmberConnecting
import com.example.ui.theme.CoralError
import com.example.ui.theme.ElectricCyan
import com.example.ui.theme.EmeraldConnected
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private enum class LogFilter(val label: String) {
    ALL("全部"),
    CONNECTIONS("连接/分流/断开"),
    PROTOCOL("协议/DNS"),
    ALERTS("警告/错误")
}

private val CONNECTION_LOG_TAGS = setOf(
    "分流",
    "分流探测",
    "断开",
    "TCP",
    "TUN",
    "TUNNEL",
    "mTLS",
    "VPN"
) + RouteOutcome.entries.map { it.label }.toSet()

@Composable
fun LogsAndSettingsScreen(
    state: ProxyUiState,
    isWideLayout: Boolean,
    onAutoConnectChanged: (Boolean) -> Unit,
    onAutoStartOnBootChanged: (Boolean) -> Unit,
    onBypassLanChanged: (Boolean) -> Unit,
    onMtuChanged: (Int) -> Unit,
    onClearLogs: () -> Unit,
    modifier: Modifier = Modifier
) {
    if (isWideLayout) {
        Row(
            modifier = modifier
                .fillMaxSize()
                .padding(horizontal = 24.dp, vertical = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(20.dp)
        ) {
            SettingsPane(
                state = state,
                onAutoConnectChanged = onAutoConnectChanged,
                onAutoStartOnBootChanged = onAutoStartOnBootChanged,
                onBypassLanChanged = onBypassLanChanged,
                onMtuChanged = onMtuChanged,
                modifier = Modifier
                    .weight(0.45f)
                    .fillMaxHeight()
            )
            LogsPane(
                logs = state.logs,
                onClearLogs = onClearLogs,
                modifier = Modifier
                    .weight(0.55f)
                    .fillMaxHeight()
            )
        }
    } else {
        var selectedTab by remember { mutableIntStateOf(0) }
        Column(modifier = modifier.fillMaxSize()) {
            TabRow(
                selectedTabIndex = selectedTab,
                containerColor = MaterialTheme.colorScheme.surface
            ) {
                Tab(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    text = { Text("运行日志 (${state.logs.size})") },
                    modifier = Modifier.testTag("tab_logs")
                )
                Tab(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    text = { Text("代理与路由规则") },
                    modifier = Modifier.testTag("tab_rules")
                )
            }

            if (selectedTab == 0) {
                LogsPane(
                    logs = state.logs,
                    onClearLogs = onClearLogs,
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(16.dp)
                )
            } else {
                SettingsPane(
                    state = state,
                    onAutoConnectChanged = onAutoConnectChanged,
                    onAutoStartOnBootChanged = onAutoStartOnBootChanged,
                    onBypassLanChanged = onBypassLanChanged,
                    onMtuChanged = onMtuChanged,
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(16.dp)
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun LogsPane(
    logs: List<ProxyLogEntry>,
    onClearLogs: () -> Unit,
    modifier: Modifier = Modifier
) {
    var filter by remember { mutableStateOf(LogFilter.ALL) }
    var searchQuery by remember { mutableStateOf("") }
    val timeFormatter = remember { SimpleDateFormat("HH:mm:ss.SSS", Locale.getDefault()) }

    val filteredLogs = remember(logs, filter, searchQuery) {
        val trimmedQuery = searchQuery.trim()
        val byCategory = when (filter) {
            LogFilter.ALL -> logs
            LogFilter.CONNECTIONS -> logs.filter { it.tag in CONNECTION_LOG_TAGS }
            LogFilter.PROTOCOL -> logs.filter {
                it.level == LogLevel.PROTOCOL || it.tag == "DNS" || it.tag.startsWith("mTLS") ||
                    it.tag == "SOCKS5" || it.tag == "HTTP-CONNECT"
            }
            LogFilter.ALERTS -> logs.filter { it.level == LogLevel.WARN || it.level == LogLevel.ERROR }
        }
        val byQuery = if (trimmedQuery.isEmpty()) {
            byCategory
        } else {
            byCategory.filter {
                it.message.contains(trimmedQuery, ignoreCase = true) ||
                    it.tag.contains(trimmedQuery, ignoreCase = true)
            }
        }
        byQuery.asReversed()
    }

    Surface(
        shape = RoundedCornerShape(20.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)),
        modifier = modifier
    ) {
        Column(modifier = Modifier.fillMaxSize().padding(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Rounded.Terminal,
                        contentDescription = null,
                        tint = ElectricCyan,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "报文与连接日志 (${filteredLogs.size})",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }

                IconButton(
                    onClick = onClearLogs,
                    modifier = Modifier
                        .minimumInteractiveComponentSize()
                        .testTag("clear_logs_button")
                ) {
                    Icon(Icons.Rounded.DeleteSweep, contentDescription = "清空日志")
                }
            }

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                LogFilter.entries.forEach { item ->
                    FilterChip(
                        selected = filter == item,
                        onClick = { filter = item },
                        label = { Text(item.label) }
                    )
                }
            }

            Spacer(modifier = Modifier.height(6.dp))

            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                placeholder = {
                    Text(
                        text = "筛选域名 / IP / #会话编号 / 关键词",
                        style = MaterialTheme.typography.bodySmall
                    )
                },
                leadingIcon = {
                    Icon(
                        imageVector = Icons.Rounded.Search,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                },
                trailingIcon = {
                    if (searchQuery.isNotEmpty()) {
                        IconButton(onClick = { searchQuery = "" }) {
                            Icon(
                                imageVector = Icons.Rounded.Close,
                                contentDescription = "清除筛选",
                                modifier = Modifier.size(18.dp)
                            )
                        }
                    }
                },
                singleLine = true,
                textStyle = MaterialTheme.typography.bodySmall,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("logs_search_input")
            )

            Spacer(modifier = Modifier.height(8.dp))
            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.25f))
            Spacer(modifier = Modifier.height(8.dp))

            if (filteredLogs.isEmpty()) {
                Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Text(
                        text = "暂无匹配的协议日志",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            } else {
                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxSize()
                ) {
                    items(filteredLogs, key = { it.id }) { entry ->
                        val levelColor = when (entry.level) {
                            LogLevel.INFO -> ElectricCyan
                            LogLevel.PROTOCOL -> EmeraldConnected
                            LogLevel.WARN -> AmberConnecting
                            LogLevel.ERROR -> CoralError
                        }
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = MaterialTheme.colorScheme.surface.copy(alpha = 0.7f),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp)) {
                                Row(
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Text(
                                        text = "[${entry.tag}]",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = levelColor,
                                        fontWeight = FontWeight.Bold
                                    )
                                    Text(
                                        text = timeFormatter.format(Date(entry.timestampMillis)),
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                Spacer(modifier = Modifier.height(3.dp))
                                Text(
                                    text = entry.message,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SettingsPane(
    state: ProxyUiState,
    onAutoConnectChanged: (Boolean) -> Unit,
    onAutoStartOnBootChanged: (Boolean) -> Unit,
    onBypassLanChanged: (Boolean) -> Unit,
    onMtuChanged: (Int) -> Unit,
    modifier: Modifier = Modifier
) {
    val settings = state.settings
    Column(
        modifier = modifier.verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Surface(
            shape = RoundedCornerShape(20.dp),
            color = MaterialTheme.colorScheme.surfaceContainer,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.SettingsEthernet, contentDescription = null, tint = ElectricCyan)
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("自动连接与分流", style = MaterialTheme.typography.titleMedium)
                }

                SettingSwitchRow(
                    title = "启动 APP 自动连接",
                    subtitle = "应用打开后立即拉起 VpnService 接管流量",
                    checked = settings.autoConnectOnLaunch,
                    onCheckedChange = onAutoConnectChanged,
                    testTag = "settings_auto_connect_switch"
                )
                HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.25f))

                SettingSwitchRow(
                    title = "设备开机自动代理",
                    subtitle = "系统重启后自动恢复后台代理（需已授予 VPN 权限）",
                    checked = settings.autoStartOnBoot,
                    onCheckedChange = onAutoStartOnBootChanged,
                    testTag = "settings_boot_switch"
                )
                HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.25f))

                SettingSwitchRow(
                    title = "绕过局域网地址 (LAN Bypass)",
                    subtitle = "192.168.x.x / 10.x.x.x 内网直连，不走远端代理",
                    checked = settings.bypassLan,
                    onCheckedChange = onBypassLanChanged,
                    testTag = "settings_bypass_lan_switch"
                )
            }
        }

        Surface(
            shape = RoundedCornerShape(20.dp),
            color = MaterialTheme.colorScheme.surfaceContainer,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.Dns, contentDescription = null, tint = AmberConnecting)
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("TUN 网络参数", style = MaterialTheme.typography.titleMedium)
                }

                Text(
                    text = "DNS 解析默认直接使用当前物理网卡（Wi-Fi / 蜂窝网络）获取到的默认 DNS；仅当本地 DNS 不可用或异常时自动回落服务端解析。",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                Text(
                    text = "当前 DNS：${state.traffic.activeDnsSummary}",
                    style = MaterialTheme.typography.labelLarge,
                    color = ElectricCyan
                )

                Text(
                    text = "TUN MTU 帧大小",
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(1500, 1420, 1280).forEach { mtuOption ->
                        FilterChip(
                            selected = settings.mtu == mtuOption,
                            onClick = { onMtuChanged(mtuOption) },
                            label = { Text("$mtuOption") }
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    testTag: String
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Text(
                subtitle,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            modifier = Modifier.testTag(testTag)
        )
    }
}
