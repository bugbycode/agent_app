package com.example.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lan
import androidx.compose.material.icons.rounded.RadioButtonUnchecked
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.UploadFile
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import com.example.model.ProxyProtocol
import com.example.model.ProxyServerProfile
import com.example.model.TunnelConnectionStatus
import com.example.model.TunnelSnapshot
import com.example.ui.ProxyUiState
import com.example.ui.components.ProtocolBadge
import com.example.ui.theme.AmberConnecting
import com.example.ui.theme.CoralError
import com.example.ui.theme.ElectricCyan
import com.example.ui.theme.EmeraldConnected
import kotlinx.coroutines.launch
import java.util.UUID

@Composable
fun ServersScreen(
    state: ProxyUiState,
    isWideLayout: Boolean,
    onSelectServer: (String) -> Unit,
    onAddServer: () -> Unit,
    onEditServer: (ProxyServerProfile) -> Unit,
    onDeleteServer: (String) -> Unit,
    onTestServer: (ProxyServerProfile) -> Unit,
    onReconnectServer: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        floatingActionButton = {
            FloatingActionButton(
                onClick = onAddServer,
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = MaterialTheme.colorScheme.onPrimary,
                modifier = Modifier.testTag("add_server_fab")
            ) {
                Icon(Icons.Rounded.Add, contentDescription = "添加代理节点")
            }
        }
    ) { innerPadding ->
        if (state.servers.isEmpty()) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
                    .padding(24.dp),
                contentAlignment = Alignment.Center
            ) {
                Surface(
                    shape = RoundedCornerShape(24.dp),
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)),
                    modifier = Modifier.widthIn(max = 460.dp)
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        modifier = Modifier.padding(28.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Lan,
                            contentDescription = null,
                            tint = ElectricCyan,
                            modifier = Modifier.size(48.dp)
                        )
                        Spacer(modifier = Modifier.height(14.dp))
                        Text(
                            text = "还没有代理节点",
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = "支持对接 mTLS 双向认证加密服务端（导入 .p12 / .bks 证书即可多路复用转发全机流量），也兼容 SOCKS5 与 HTTP 代理。",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(modifier = Modifier.height(18.dp))
                        Button(
                            onClick = onAddServer,
                            modifier = Modifier.testTag("empty_add_server_button")
                        ) {
                            Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("添加代理节点")
                        }
                    }
                }
            }
        } else {
            LazyVerticalGrid(
                columns = GridCells.Adaptive(minSize = 360.dp),
                contentPadding = PaddingValues(
                    start = if (isWideLayout) 24.dp else 16.dp,
                    end = if (isWideLayout) 24.dp else 16.dp,
                    top = 16.dp,
                    bottom = 92.dp
                ),
                verticalArrangement = Arrangement.spacedBy(12.dp),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                items(state.servers, key = { it.id }) { profile ->
                    val isActive = profile.id == state.activeServer?.id
                    val isTesting = state.testingServerIds.contains(profile.id)
                    ServerProfileCard(
                        profile = profile,
                        isActive = isActive,
                        tunnelSnapshot = state.tunnels[profile.id],
                        isTesting = isTesting,
                        onSelect = { onSelectServer(profile.id) },
                        onTest = { onTestServer(profile) },
                        onReconnect = { onReconnectServer(profile.id) },
                        onEdit = { onEditServer(profile) },
                        onDelete = { onDeleteServer(profile.id) }
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ServerProfileCard(
    profile: ProxyServerProfile,
    isActive: Boolean,
    tunnelSnapshot: TunnelSnapshot?,
    isTesting: Boolean,
    onSelect: () -> Unit,
    onTest: () -> Unit,
    onReconnect: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit
) {
    val borderColor = if (isActive) {
        ElectricCyan.copy(alpha = 0.85f)
    } else {
        MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)
    }
    val hasCertBadge = profile.protocol == ProxyProtocol.MTLS_MUX && profile.hasClientCertificate
    val hasAuthBadge = !hasCertBadge && profile.hasCredentials
    val hasLatencyBadge = profile.latencyMs != null
    val hasTunnelBadge = tunnelSnapshot != null

    Surface(
        shape = RoundedCornerShape(20.dp),
        color = if (isActive) {
            MaterialTheme.colorScheme.surfaceContainerHigh
        } else {
            MaterialTheme.colorScheme.surfaceContainer
        },
        border = BorderStroke(if (isActive) 1.5.dp else 1.dp, borderColor),
        tonalElevation = if (isActive) 4.dp else 1.dp,
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .clickable(onClick = onSelect)
            .testTag("server_card_${profile.id}")
    ) {
        Column(modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    imageVector = if (isActive) Icons.Rounded.CheckCircle else Icons.Rounded.RadioButtonUnchecked,
                    contentDescription = if (isActive) "当前选中节点" else "选择节点",
                    tint = if (isActive) ElectricCyan else MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.size(22.dp)
                )
                Spacer(modifier = Modifier.width(10.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = profile.name,
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = profile.endpoint,
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Spacer(modifier = Modifier.width(8.dp))
                ProtocolBadge(protocol = profile.protocol)
            }

            if (hasCertBadge || hasAuthBadge || hasLatencyBadge || hasTunnelBadge) {
                Spacer(modifier = Modifier.height(10.dp))
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    if (tunnelSnapshot != null) {
                        val (chipColor, chipText) = when (tunnelSnapshot.status) {
                            TunnelConnectionStatus.CONNECTED -> EmeraldConnected to (
                                if (profile.protocol == ProxyProtocol.MTLS_MUX) {
                                    "隧道已连接 · 20s心跳"
                                } else {
                                    "节点已连通"
                                }
                            )
                            TunnelConnectionStatus.CONNECTING -> AmberConnecting to "连接服务端中…"
                            TunnelConnectionStatus.RECONNECTING -> AmberConnecting to "自动重连中…"
                            TunnelConnectionStatus.ERROR -> CoralError to "连接异常 · 重试中"
                            TunnelConnectionStatus.DISCONNECTED -> ElectricCyan to "待配置就绪"
                        }
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = chipColor.copy(alpha = 0.16f)
                        ) {
                            Text(
                                text = chipText,
                                style = MaterialTheme.typography.labelSmall,
                                color = chipColor,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                            )
                        }
                    }
                    if (hasCertBadge) {
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = EmeraldConnected.copy(alpha = 0.14f)
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                            ) {
                                Icon(
                                    Icons.Rounded.VerifiedUser,
                                    contentDescription = "已配置 mTLS 双向证书",
                                    modifier = Modifier.size(13.dp),
                                    tint = EmeraldConnected
                                )
                                Spacer(modifier = Modifier.width(4.dp))
                                Text(
                                    text = profile.clientCertName.ifBlank { "mTLS 证书" },
                                    style = MaterialTheme.typography.labelSmall,
                                    color = EmeraldConnected,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.widthIn(max = 200.dp)
                                )
                            }
                        }
                    } else if (hasAuthBadge) {
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.5f)
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                            ) {
                                Icon(
                                    Icons.Rounded.Key,
                                    contentDescription = "已配置认证",
                                    modifier = Modifier.size(13.dp),
                                    tint = MaterialTheme.colorScheme.onSecondaryContainer
                                )
                                Spacer(modifier = Modifier.width(4.dp))
                                Text(
                                    text = "账号认证",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSecondaryContainer
                                )
                            }
                        }
                    }

                    if (hasLatencyBadge) {
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = EmeraldConnected.copy(alpha = 0.15f)
                        ) {
                            Text(
                                text = "${profile.latencyMs} ms",
                                style = MaterialTheme.typography.labelSmall,
                                color = EmeraldConnected,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                            )
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(10.dp))
            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.22f))
            Spacer(modifier = Modifier.height(4.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                TextButton(
                    onClick = onReconnect,
                    modifier = Modifier
                        .minimumInteractiveComponentSize()
                        .testTag("reconnect_server_${profile.id}")
                ) {
                    Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("重连")
                }

                Row(verticalAlignment = Alignment.CenterVertically) {
                    TextButton(
                        onClick = onTest,
                        enabled = !isTesting,
                        modifier = Modifier
                            .minimumInteractiveComponentSize()
                            .testTag("test_server_${profile.id}")
                    ) {
                        Icon(Icons.Rounded.Speed, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(if (isTesting) "测试中" else "测速")
                    }
                    Spacer(modifier = Modifier.width(4.dp))
                    IconButton(
                        onClick = onEdit,
                        modifier = Modifier
                            .minimumInteractiveComponentSize()
                            .testTag("edit_server_${profile.id}")
                    ) {
                        Icon(Icons.Rounded.Edit, contentDescription = "编辑节点")
                    }
                    IconButton(
                        onClick = onDelete,
                        modifier = Modifier
                            .minimumInteractiveComponentSize()
                            .testTag("delete_server_${profile.id}")
                    ) {
                        Icon(
                            Icons.Rounded.DeleteOutline,
                            contentDescription = "删除节点",
                            tint = MaterialTheme.colorScheme.error
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ServerEditorDialog(
    initialProfile: ProxyServerProfile?,
    onImportCertificate: suspend (Uri, String) -> Result<Pair<String, String>>,
    onDismiss: () -> Unit,
    onSave: (ProxyServerProfile, Boolean) -> Unit
) {
    val scope = rememberCoroutineScope()
    var name by remember(initialProfile) {
        mutableStateOf(initialProfile?.name ?: "mTLS 代理节点")
    }
    var protocol by remember(initialProfile) {
        mutableStateOf(initialProfile?.protocol ?: ProxyProtocol.MTLS_MUX)
    }
    var host by remember(initialProfile) {
        mutableStateOf(initialProfile?.host ?: "")
    }
    var portText by remember(initialProfile) {
        mutableStateOf((initialProfile?.port ?: ProxyProtocol.MTLS_MUX.defaultPort).toString())
    }
    var username by remember(initialProfile) {
        mutableStateOf(initialProfile?.username ?: "")
    }
    var password by remember(initialProfile) {
        mutableStateOf(initialProfile?.password ?: "")
    }
    var clientCertPath by remember(initialProfile) {
        mutableStateOf(initialProfile?.clientCertPath ?: "")
    }
    var clientCertName by remember(initialProfile) {
        mutableStateOf(initialProfile?.clientCertName ?: "")
    }
    var clientCertPassword by remember(initialProfile) {
        mutableStateOf(initialProfile?.clientCertPassword ?: "changeit")
    }
    var caCertPath by remember(initialProfile) {
        mutableStateOf(initialProfile?.caCertPath ?: "")
    }
    var caCertName by remember(initialProfile) {
        mutableStateOf(initialProfile?.caCertName ?: "")
    }
    var trustAllServerCerts by remember(initialProfile) {
        mutableStateOf(initialProfile?.trustAllServerCerts ?: false)
    }

    var showPassword by remember { mutableStateOf(false) }
    var showCertPassword by remember { mutableStateOf(false) }
    var validationError by remember { mutableStateOf<String?>(null) }

    val clientCertPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            scope.launch {
                onImportCertificate(uri, "client").fold(
                    onSuccess = { (path, display) ->
                        clientCertPath = path
                        clientCertName = display
                        validationError = null
                    },
                    onFailure = { err ->
                        validationError = err.message ?: "导入客户端证书失败"
                    }
                )
            }
        }
    }

    val caCertPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            scope.launch {
                onImportCertificate(uri, "ca").fold(
                    onSuccess = { (path, display) ->
                        caCertPath = path
                        caCertName = display
                        validationError = null
                    },
                    onFailure = { err ->
                        validationError = err.message ?: "导入 CA 证书失败"
                    }
                )
            }
        }
    }

    Dialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.45f)),
            modifier = Modifier
                .fillMaxWidth()
                .widthIn(max = 540.dp)
        ) {
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text(
                    text = if (initialProfile == null) "添加代理服务端" else "编辑代理服务端",
                    style = MaterialTheme.typography.titleLarge,
                    color = MaterialTheme.colorScheme.onSurface
                )

                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("节点名称") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("server_name_input")
                )

                Text(
                    text = "服务端通信协议",
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    ProxyProtocol.entries.forEach { item ->
                        FilterChip(
                            selected = protocol == item,
                            onClick = {
                                val oldDefault = protocol.defaultPort.toString()
                                protocol = item
                                if (portText == oldDefault || portText.isBlank()) {
                                    portText = item.defaultPort.toString()
                                }
                                validationError = null
                            },
                            label = { Text(item.displayName) },
                            modifier = Modifier.testTag("protocol_chip_${item.name}")
                        )
                    }
                }

                OutlinedTextField(
                    value = host,
                    onValueChange = {
                        host = it
                        validationError = null
                    },
                    label = { Text("服务器 IP 或域名") },
                    placeholder = { Text("例如 192.168.1.100 或 10.0.2.2") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("server_host_input")
                )

                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    FilterChip(
                        selected = host == "10.0.2.2",
                        onClick = { host = "10.0.2.2" },
                        label = { Text("10.0.2.2 (模拟器宿主机)") }
                    )
                    FilterChip(
                        selected = host.startsWith("192.168."),
                        onClick = { if (host.isBlank()) host = "192.168.1." },
                        label = { Text("局域网 192.168.x") }
                    )
                }

                OutlinedTextField(
                    value = portText,
                    onValueChange = { input ->
                        if (input.all { it.isDigit() } && input.length <= 5) {
                            portText = input
                            validationError = null
                        }
                    },
                    label = { Text("端口") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("server_port_input")
                )

                if (protocol == ProxyProtocol.MTLS_MUX) {
                    Surface(
                        shape = RoundedCornerShape(16.dp),
                        color = MaterialTheme.colorScheme.surfaceContainer,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Text(
                                text = "mTLS 双向 SSL 证书配置",
                                style = MaterialTheme.typography.titleMedium,
                                color = ElectricCyan
                            )
                            Text(
                                text = "支持 .p12 / .pfx (PKCS12) 或 .bks 证书。若服务端使用 .keystore (JKS)，请先用 keytool 导出为 .p12。",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )

                            OutlinedButton(
                                onClick = { clientCertPicker.launch(arrayOf("*/*")) },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("pick_client_cert_button")
                            ) {
                                Icon(Icons.Rounded.UploadFile, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(modifier = Modifier.width(8.dp))
                                Text(
                                    text = if (clientCertName.isNotBlank()) {
                                        "已选客户端证书: $clientCertName"
                                    } else {
                                        "导入客户端证书 (.p12 / .pfx / .bks)"
                                    },
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }

                            OutlinedTextField(
                                value = clientCertPassword,
                                onValueChange = { clientCertPassword = it },
                                label = { Text("证书密码 (默认 changeit)") },
                                singleLine = true,
                                visualTransformation = if (showCertPassword) {
                                    VisualTransformation.None
                                } else {
                                    PasswordVisualTransformation()
                                },
                                trailingIcon = {
                                    IconButton(onClick = { showCertPassword = !showCertPassword }) {
                                        Icon(
                                            imageVector = if (showCertPassword) {
                                                Icons.Rounded.VisibilityOff
                                            } else {
                                                Icons.Rounded.Visibility
                                            },
                                            contentDescription = if (showCertPassword) "隐藏密码" else "显示密码"
                                        )
                                    }
                                },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("cert_password_input")
                            )

                            OutlinedButton(
                                onClick = { caCertPicker.launch(arrayOf("*/*")) },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("pick_ca_cert_button")
                            ) {
                                Icon(Icons.Rounded.VerifiedUser, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(modifier = Modifier.width(8.dp))
                                Text(
                                    text = if (caCertName.isNotBlank()) {
                                        "服务端 CA 证书: $caCertName"
                                    } else {
                                        "可选：单独导入服务端 CA 证书 (.crt/.cer/.pem)"
                                    },
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                                    Text(
                                        text = "允许自签名服务端证书",
                                        style = MaterialTheme.typography.bodyLarge
                                    )
                                    Text(
                                        text = "若客户端与服务端证书非同一信任链时开启",
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                Switch(
                                    checked = trustAllServerCerts,
                                    onCheckedChange = { trustAllServerCerts = it },
                                    modifier = Modifier.testTag("trust_all_certs_switch")
                                )
                            }
                        }
                    }
                } else {
                    OutlinedTextField(
                        value = username,
                        onValueChange = { username = it },
                        label = { Text("用户名（可选，无认证留空）") },
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("server_username_input")
                    )

                    OutlinedTextField(
                        value = password,
                        onValueChange = { password = it },
                        label = { Text("密码（可选）") },
                        singleLine = true,
                        visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                        trailingIcon = {
                            IconButton(onClick = { showPassword = !showPassword }) {
                                Icon(
                                    imageVector = if (showPassword) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                    contentDescription = if (showPassword) "隐藏密码" else "显示密码"
                                )
                            }
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("server_password_input")
                    )
                }

                if (validationError != null) {
                    Text(
                        text = validationError.orEmpty(),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.error
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    TextButton(onClick = onDismiss) {
                        Text("取消")
                    }
                    Spacer(modifier = Modifier.width(6.dp))
                    OutlinedButton(
                        onClick = {
                            val built = validateAndBuild(
                                existingId = initialProfile?.id,
                                name = name,
                                protocol = protocol,
                                host = host,
                                portText = portText,
                                username = username,
                                password = password,
                                clientCertPath = clientCertPath,
                                clientCertName = clientCertName,
                                clientCertPassword = clientCertPassword,
                                caCertPath = caCertPath,
                                caCertName = caCertName,
                                trustAllServerCerts = trustAllServerCerts,
                                onError = { validationError = it }
                            ) ?: return@OutlinedButton
                            onSave(built, false)
                        },
                        modifier = Modifier.testTag("save_server_button")
                    ) {
                        Text("保存")
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    Button(
                        onClick = {
                            val built = validateAndBuild(
                                existingId = initialProfile?.id,
                                name = name,
                                protocol = protocol,
                                host = host,
                                portText = portText,
                                username = username,
                                password = password,
                                clientCertPath = clientCertPath,
                                clientCertName = clientCertName,
                                clientCertPassword = clientCertPassword,
                                caCertPath = caCertPath,
                                caCertName = caCertName,
                                trustAllServerCerts = trustAllServerCerts,
                                onError = { validationError = it }
                            ) ?: return@Button
                            onSave(built, true)
                        },
                        modifier = Modifier.testTag("save_and_connect_button")
                    ) {
                        Text("保存并代理")
                    }
                }
            }
        }
    }
}

private fun validateAndBuild(
    existingId: String?,
    name: String,
    protocol: ProxyProtocol,
    host: String,
    portText: String,
    username: String,
    password: String,
    clientCertPath: String,
    clientCertName: String,
    clientCertPassword: String,
    caCertPath: String,
    caCertName: String,
    trustAllServerCerts: Boolean,
    onError: (String) -> Unit
): ProxyServerProfile? {
    val cleanHost = host.trim()
    val port = portText.toIntOrNull()
    if (cleanHost.isEmpty()) {
        onError("请输入服务器 IP 地址或域名")
        return null
    }
    if (port == null || port !in 1..65535) {
        onError("端口号必须在 1 - 65535 之间")
        return null
    }
    if (protocol == ProxyProtocol.MTLS_MUX && clientCertPath.isBlank()) {
        onError("mTLS 加密隧道需要导入客户端证书 (.p12 / .pfx / .bks)")
        return null
    }
    return ProxyServerProfile(
        id = existingId ?: UUID.randomUUID().toString(),
        name = name.trim().ifBlank { "${protocol.displayName} $cleanHost" },
        protocol = protocol,
        host = cleanHost,
        port = port,
        username = username.trim(),
        password = password,
        clientCertPath = clientCertPath,
        clientCertName = clientCertName,
        clientCertPassword = clientCertPassword,
        caCertPath = caCertPath,
        caCertName = caCertName,
        trustAllServerCerts = trustAllServerCerts
    )
}
