package com.example.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.AltRoute
import androidx.compose.material.icons.automirrored.rounded.ArrowForward
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ArrowDownward
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.rounded.Lan
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.model.ConnectionStatus
import com.example.model.LogLevel
import com.example.model.ProxyLogEntry
import com.example.model.ProxyProtocol
import com.example.model.ProxyServerProfile
import com.example.model.TunnelConnectionStatus
import com.example.model.TunnelSnapshot
import com.example.ui.ProxyUiState
import com.example.ui.components.ConnectionOrbButton
import com.example.ui.components.ProtocolBadge
import com.example.ui.components.TelemetryMetricCard
import com.example.ui.components.formatBytes
import com.example.ui.components.formatDuration
import com.example.ui.components.formatRate
import com.example.ui.theme.AmberConnecting
import com.example.ui.theme.CoralError
import com.example.ui.theme.ElectricCyan
import com.example.ui.theme.EmeraldConnected
import com.example.ui.theme.IndigoAccent
import kotlinx.coroutines.delay
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun DashboardScreen(
    state: ProxyUiState,
    isWideLayout: Boolean,
    onToggleConnection: () -> Unit,
    onReconnectTunnel: () -> Unit,
    onAutoConnectChanged: (Boolean) -> Unit,
    onTestActiveServer: (ProxyServerProfile) -> Unit,
    onAddOrEditServer: () -> Unit,
    onOpenServers: () -> Unit,
    onOpenRouting: () -> Unit,
    onOpenLogs: () -> Unit,
    modifier: Modifier = Modifier
) {
    if (isWideLayout) {
        Row(
            modifier = modifier
                .fillMaxSize()
                .padding(horizontal = 24.dp, vertical = 16.dp),
            horizontalArrangement = Arrangement.spacedBy(20.dp)
        ) {
            Column(
                modifier = Modifier
                    .weight(0.52f)
                    .fillMaxHeight()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(16.dp)
            ) {
                HeroTunnelCard(
                    state = state,
                    onToggleConnection = onToggleConnection,
                    onReconnectTunnel = onReconnectTunnel,
                    onAddOrEditServer = onAddOrEditServer
                )
                TelemetryGrid(state = state)
            }

            Column(
                modifier = Modifier
                    .weight(0.48f)
                    .fillMaxHeight(),
                verticalArrangement = Arrangement.spacedBy(16.dp)
            ) {
                ActiveServerAndAutoCard(
                    state = state,
                    onAutoConnectChanged = onAutoConnectChanged,
                    onTestActiveServer = onTestActiveServer,
                    onAddOrEditServer = onAddOrEditServer,
                    onOpenServers = onOpenServers,
                    onOpenRouting = onOpenRouting
                )
                RecentLogsCard(
                    logs = state.logs.takeLast(30).reversed(),
                    onOpenLogs = onOpenLogs,
                    modifier = Modifier.weight(1f)
                )
            }
        }
    } else {
        Column(
            modifier = modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            HeroTunnelCard(
                state = state,
                onToggleConnection = onToggleConnection,
                onReconnectTunnel = onReconnectTunnel,
                onAddOrEditServer = onAddOrEditServer
            )
            TelemetryGrid(state = state)
            ActiveServerAndAutoCard(
                state = state,
                onAutoConnectChanged = onAutoConnectChanged,
                onTestActiveServer = onTestActiveServer,
                onAddOrEditServer = onAddOrEditServer,
                onOpenServers = onOpenServers,
                onOpenRouting = onOpenRouting
            )
            RecentLogsCard(
                logs = state.logs.takeLast(12).reversed(),
                onOpenLogs = onOpenLogs,
                modifier = Modifier.height(260.dp)
            )
            Spacer(modifier = Modifier.height(8.dp))
        }
    }
}

@Composable
private fun HeroTunnelCard(
    state: ProxyUiState,
    onToggleConnection: () -> Unit,
    onReconnectTunnel: () -> Unit,
    onAddOrEditServer: () -> Unit
) {
    val traffic = state.traffic
    val tunnel = state.activeTunnel
    val active = state.activeServer
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }

    LaunchedEffect(traffic.status, traffic.connectedSinceMillis) {
        while (traffic.status == ConnectionStatus.CONNECTED) {
            nowMs = System.currentTimeMillis()
            delay(1000)
        }
    }

    val statusDotColor = when (traffic.status) {
        ConnectionStatus.CONNECTED -> EmeraldConnected
        ConnectionStatus.CONNECTING -> AmberConnecting
        ConnectionStatus.ERROR -> CoralError
        ConnectionStatus.DISCONNECTED -> ElectricCyan
    }

    val statusTitle = when (traffic.status) {
        ConnectionStatus.CONNECTED -> "流量接管中"
        ConnectionStatus.CONNECTING -> "正在接管流量…"
        ConnectionStatus.ERROR -> "流量接管异常"
        ConnectionStatus.DISCONNECTED -> if (active != null) "未接管流量" else "尚未配置服务端"
    }

    Surface(
        shape = RoundedCornerShape(24.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.4f)),
        tonalElevation = 4.dp,
        modifier = Modifier.fillMaxWidth()
    ) {
        Box(modifier = Modifier.fillMaxWidth()) {
            Image(
                painter = painterResource(id = R.drawable.img_tunnel_mesh_1796968781387),
                contentDescription = null,
                contentScale = ContentScale.Crop,
                modifier = Modifier
                    .matchParentSize()
                    .alpha(0.30f)
            )
            Box(
                modifier = Modifier
                    .matchParentSize()
                    .background(
                        Brush.verticalGradient(
                            colors = listOf(
                                MaterialTheme.colorScheme.surface.copy(alpha = 0.45f),
                                MaterialTheme.colorScheme.surface.copy(alpha = 0.92f)
                            )
                        )
                    )
            )

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(20.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Surface(
                        shape = RoundedCornerShape(50),
                        color = statusDotColor.copy(alpha = 0.16f),
                        border = BorderStroke(1.dp, statusDotColor.copy(alpha = 0.45f))
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(8.dp)
                                    .clip(CircleShape)
                                    .background(statusDotColor)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = statusTitle,
                                style = MaterialTheme.typography.labelLarge,
                                color = statusDotColor
                            )
                        }
                    }

                    if (traffic.status == ConnectionStatus.CONNECTED && traffic.connectedSinceMillis != null) {
                        Text(
                            text = formatDuration(nowMs - traffic.connectedSinceMillis),
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else if (active != null) {
                        ProtocolBadge(protocol = active.protocol)
                    }
                }

                Spacer(modifier = Modifier.height(14.dp))

                ConnectionOrbButton(
                    status = traffic.status,
                    enabled = active != null || traffic.status == ConnectionStatus.CONNECTED,
                    onClick = {
                        if (active == null && traffic.status == ConnectionStatus.DISCONNECTED) {
                            onAddOrEditServer()
                        } else {
                            onToggleConnection()
                        }
                    }
                )

                Spacer(modifier = Modifier.height(10.dp))

                if (active != null) {
                    Text(
                        text = active.name,
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = "${active.endpoint}  ·  开关仅控制本机流量接管",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Spacer(modifier = Modifier.height(12.dp))
                    ServerTunnelStatusStrip(
                        tunnel = tunnel,
                        onReconnectTunnel = onReconnectTunnel
                    )
                } else {
                    Text(
                        text = "添加代理节点并配置证书后将自动与服务端建立持久化连接",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    Button(
                        onClick = onAddOrEditServer,
                        modifier = Modifier.testTag("hero_add_server_button")
                    ) {
                        Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("配置代理服务端")
                    }
                }

                AnimatedVisibility(visible = traffic.errorMessage != null) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = CoralError.copy(alpha = 0.14f),
                        border = BorderStroke(1.dp, CoralError.copy(alpha = 0.4f)),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 12.dp)
                    ) {
                        Text(
                            text = traffic.errorMessage.orEmpty(),
                            style = MaterialTheme.typography.bodyMedium,
                            color = CoralError,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ServerTunnelStatusStrip(
    tunnel: TunnelSnapshot,
    onReconnectTunnel: () -> Unit
) {
    val tunnelColor = when (tunnel.status) {
        TunnelConnectionStatus.CONNECTED -> EmeraldConnected
        TunnelConnectionStatus.CONNECTING,
        TunnelConnectionStatus.RECONNECTING -> AmberConnecting
        TunnelConnectionStatus.ERROR -> CoralError
        TunnelConnectionStatus.DISCONNECTED -> ElectricCyan
    }
    val timeFormatter = remember { SimpleDateFormat("HH:mm:ss", Locale.getDefault()) }
    val subtitleText = buildString {
        if (tunnel.protocol == ProxyProtocol.MTLS_MUX && tunnel.status == TunnelConnectionStatus.CONNECTED) {
            if (tunnel.tlsProtocol.isNotBlank()) {
                append(tunnel.tlsProtocol)
                append(" · ")
            }
            val sentMs = tunnel.lastHeartbeatSentMillis
            val recvMs = tunnel.lastHeartbeatReceivedMillis
            when {
                sentMs != null && recvMs != null -> {
                    append("发心跳 ${timeFormatter.format(Date(sentMs))} · 收心跳 ${timeFormatter.format(Date(recvMs))}")
                }
                recvMs != null -> {
                    append("最近收心跳 ${timeFormatter.format(Date(recvMs))}")
                }
                sentMs != null -> {
                    append("最近发心跳 ${timeFormatter.format(Date(sentMs))}")
                }
                else -> {
                    append("20s 心跳 / 60s 读超时重连")
                }
            }
        } else if (!tunnel.errorMessage.isNullOrBlank()) {
            append(tunnel.errorMessage)
        } else {
            append("添加节点后自动保活，与代理开关互不影响")
        }
    }

    Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceContainerHigh.copy(alpha = 0.72f),
        border = BorderStroke(1.dp, tunnelColor.copy(alpha = 0.38f)),
        modifier = Modifier
            .fillMaxWidth()
            .testTag("server_tunnel_status_card")
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(8.dp)
                    .clip(CircleShape)
                    .background(tunnelColor)
            )
            Spacer(modifier = Modifier.width(10.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = tunnel.statusMessage,
                    style = MaterialTheme.typography.labelLarge,
                    color = tunnelColor,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = subtitleText,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
            IconButton(
                onClick = onReconnectTunnel,
                modifier = Modifier
                    .minimumInteractiveComponentSize()
                    .testTag("reconnect_tunnel_button")
            ) {
                Icon(
                    imageVector = Icons.Rounded.Refresh,
                    contentDescription = "重新连接服务端隧道",
                    tint = tunnelColor,
                    modifier = Modifier.size(18.dp)
                )
            }
        }
    }
}

@Composable
private fun TelemetryGrid(state: ProxyUiState) {
    val traffic = state.traffic
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            TelemetryMetricCard(
                title = "上行速率",
                primaryValue = formatRate(traffic.uploadBytesPerSec),
                secondaryValue = "累计上传 ${formatBytes(traffic.bytesUp)}",
                icon = Icons.Rounded.ArrowUpward,
                accentColor = ElectricCyan,
                modifier = Modifier.weight(1f)
            )
            TelemetryMetricCard(
                title = "下行速率",
                primaryValue = formatRate(traffic.downloadBytesPerSec),
                secondaryValue = "累计下载 ${formatBytes(traffic.bytesDown)}",
                icon = Icons.Rounded.ArrowDownward,
                accentColor = EmeraldConnected,
                modifier = Modifier.weight(1f)
            )
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            TelemetryMetricCard(
                title = "TCP 隧道会话",
                primaryValue = "${traffic.activeTcpSessions} 活跃",
                secondaryValue = "总连接 ${traffic.totalConnectionsHandled}",
                icon = Icons.Rounded.Hub,
                accentColor = IndigoAccent,
                modifier = Modifier.weight(1f)
            )
            TelemetryMetricCard(
                title = "DNS 查询转发",
                primaryValue = "${traffic.dnsQueriesHandled} 次",
                secondaryValue = "DNS ${traffic.activeDnsSummary}",
                icon = Icons.Rounded.Dns,
                accentColor = AmberConnecting,
                modifier = Modifier.weight(1f)
            )
        }
    }
}

@Composable
private fun ActiveServerAndAutoCard(
    state: ProxyUiState,
    onAutoConnectChanged: (Boolean) -> Unit,
    onTestActiveServer: (ProxyServerProfile) -> Unit,
    onAddOrEditServer: () -> Unit,
    onOpenServers: () -> Unit,
    onOpenRouting: () -> Unit
) {
    val active = state.activeServer
    val isTesting = active != null && state.testingServerIds.contains(active.id)

    Surface(
        shape = RoundedCornerShape(20.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Rounded.Bolt,
                        contentDescription = null,
                        tint = ElectricCyan,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Column {
                        Text(
                            text = "启动 APP 自动代理",
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = "已授权 VPN 后打开应用自动接管设备流量",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                Switch(
                    checked = state.settings.autoConnectOnLaunch,
                    onCheckedChange = onAutoConnectChanged,
                    modifier = Modifier.testTag("auto_connect_switch")
                )
            }

            if (active != null) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    FilledTonalButton(
                        onClick = { onTestActiveServer(active) },
                        enabled = !isTesting,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("dashboard_test_handshake_button")
                    ) {
                        Icon(Icons.Rounded.Speed, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = when {
                                isTesting -> "测试中..."
                                active.latencyMs != null -> "延迟 ${active.latencyMs} ms"
                                else -> "握手测速"
                            }
                        )
                    }
                    OutlinedButton(
                        onClick = onOpenServers,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("dashboard_switch_server_button")
                    ) {
                        Icon(Icons.Rounded.Lan, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("管理节点 (${state.servers.size})")
                    }
                }
            } else {
                OutlinedButton(
                    onClick = onAddOrEditServer,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("立即添加代理服务端节点")
                }
            }

            OutlinedButton(
                onClick = onOpenRouting,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("dashboard_open_routing_button")
            ) {
                Icon(Icons.AutoMirrored.Rounded.AltRoute, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = "分流策略：${state.settings.defaultRoutingMode.label.substringBefore('（')} · ${state.routingRules.size} 条规则",
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
private fun RecentLogsCard(
    logs: List<ProxyLogEntry>,
    onOpenLogs: () -> Unit,
    modifier: Modifier = Modifier
) {
    val timeFormatter = remember { SimpleDateFormat("HH:mm:ss", Locale.getDefault()) }

    Surface(
        shape = RoundedCornerShape(20.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)),
        modifier = modifier.fillMaxWidth()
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
                        tint = IndigoAccent,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "实时协议流",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }
                TextButton(
                    onClick = onOpenLogs,
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp)
                ) {
                    Text("全部日志")
                    Spacer(modifier = Modifier.width(4.dp))
                    Icon(
                        imageVector = Icons.AutoMirrored.Rounded.ArrowForward,
                        contentDescription = "查看全部日志",
                        modifier = Modifier.size(16.dp)
                    )
                }
            }

            Spacer(modifier = Modifier.height(6.dp))

            if (logs.isEmpty()) {
                Box(
                    modifier = Modifier.fillMaxSize(),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "启动代理或握手测速后将在此显示实时报文日志",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            } else {
                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier.fillMaxSize()
                ) {
                    items(logs, key = { it.id }) { entry ->
                        val color = when (entry.level) {
                            LogLevel.INFO -> ElectricCyan
                            LogLevel.PROTOCOL -> EmeraldConnected
                            LogLevel.WARN -> AmberConnecting
                            LogLevel.ERROR -> CoralError
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.Top
                        ) {
                            Text(
                                text = timeFormatter.format(Date(entry.timestampMillis)),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = "[${entry.tag}]",
                                style = MaterialTheme.typography.labelSmall,
                                color = color,
                                fontWeight = FontWeight.SemiBold
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = entry.message,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 3,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }
                }
            }
        }
    }
}
