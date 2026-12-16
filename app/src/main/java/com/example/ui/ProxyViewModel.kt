package com.example.ui

import android.app.Application
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.ProxyConfigRepository
import com.example.model.ConnectionStatus
import com.example.model.DefaultRoutingMode
import com.example.model.LogLevel
import com.example.model.ProxyLogEntry
import com.example.model.ProxyProtocol
import com.example.model.ProxyServerProfile
import com.example.model.ProxySettings
import com.example.model.RouteTraceRecord
import com.example.model.RoutingRule
import com.example.model.RoutingRuleAction
import com.example.model.TrafficSnapshot
import com.example.model.TunnelSnapshot
import com.example.proxy.ProxyClientFactory
import com.example.proxy.ProxyTelemetryBus
import com.example.proxy.ProxyTunnelManager
import com.example.proxy.RoutingRuleMatcher
import com.example.vpn.ProxyVpnService
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class ProxyUiState(
    val servers: List<ProxyServerProfile> = emptyList(),
    val activeServerId: String? = null,
    val settings: ProxySettings = ProxySettings(),
    val routingRules: List<RoutingRule> = emptyList(),
    val routeRecords: List<RouteTraceRecord> = emptyList(),
    val traffic: TrafficSnapshot = TrafficSnapshot(),
    val tunnels: Map<String, TunnelSnapshot> = emptyMap(),
    val logs: List<ProxyLogEntry> = emptyList(),
    val testingServerIds: Set<String> = emptySet(),
    val testFeedback: String? = null,
    val hasAttemptedAutoConnect: Boolean = false
) {
    val activeServer: ProxyServerProfile?
        get() = servers.firstOrNull { it.id == activeServerId } ?: servers.firstOrNull()

    val activeTunnel: TunnelSnapshot
        get() = activeServer?.let { tunnels[it.id] } ?: TunnelSnapshot()
}

sealed interface VpnUiEvent {
    data class RequestVpnPermission(val intent: Intent) : VpnUiEvent
    data class ShowMessage(val message: String) : VpnUiEvent
    data object OpenServerEditorForSetup : VpnUiEvent
}

class ProxyViewModel(application: Application) : AndroidViewModel(application) {

    private val repository = ProxyConfigRepository(application)
    private val testingIds = MutableStateFlow<Set<String>>(emptySet())
    private val testFeedback = MutableStateFlow<String?>(null)
    private val autoConnectAttempted = MutableStateFlow(false)

    private val _events = MutableSharedFlow<VpnUiEvent>(extraBufferCapacity = 8)
    val events: SharedFlow<VpnUiEvent> = _events.asSharedFlow()

    private val vmExceptionHandler = CoroutineExceptionHandler { _, throwable ->
        if (throwable !is CancellationException) {
            ProxyTelemetryBus.log(LogLevel.ERROR, "UI", "界面后台操作异常: ${throwable.message}")
            _events.tryEmit(VpnUiEvent.ShowMessage("操作失败: ${throwable.message ?: "未知错误"}"))
        }
    }

    val uiState: StateFlow<ProxyUiState> = combine(
        repository.serversFlow,
        repository.activeServerIdFlow,
        repository.settingsFlow,
        repository.routingRulesFlow,
        ProxyTelemetryBus.routeRecords,
        ProxyTelemetryBus.traffic,
        ProxyTelemetryBus.tunnels,
        ProxyTelemetryBus.logs,
        testingIds,
        testFeedback,
        autoConnectAttempted
    ) { values ->
        @Suppress("UNCHECKED_CAST")
        ProxyUiState(
            servers = values[0] as List<ProxyServerProfile>,
            activeServerId = values[1] as String?,
            settings = values[2] as ProxySettings,
            routingRules = values[3] as List<RoutingRule>,
            routeRecords = values[4] as List<RouteTraceRecord>,
            traffic = values[5] as TrafficSnapshot,
            tunnels = values[6] as Map<String, TunnelSnapshot>,
            logs = values[7] as List<ProxyLogEntry>,
            testingServerIds = values[8] as Set<String>,
            testFeedback = values[9] as String?,
            hasAttemptedAutoConnect = values[10] as Boolean
        )
    }.catch { err ->
        ProxyTelemetryBus.log(LogLevel.ERROR, "UI", "状态流聚合异常: ${err.message}")
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = ProxyUiState()
    )

    init {
        ProxyTunnelManager.initialize(application)
        attemptAutoConnectOnLaunch()
    }

    private fun attemptAutoConnectOnLaunch() {
        viewModelScope.launch(vmExceptionHandler) {
            val settings = repository.settingsFlow.first()
            val activeServer = repository.getActiveServer()
            autoConnectAttempted.value = true

            if (activeServer != null && settings.autoConnectOnLaunch) {
                val status = ProxyTelemetryBus.traffic.value.status
                if (status == ConnectionStatus.DISCONNECTED || status == ConnectionStatus.ERROR) {
                    ProxyTelemetryBus.log(
                        LogLevel.INFO,
                        "AUTO",
                        "检测到已启用启动自动代理，准备连接 ${activeServer.name} (${activeServer.endpoint})"
                    )
                    requestStartVpn()
                }
            }
        }
    }

    fun toggleConnection() {
        val status = uiState.value.traffic.status
        if (status == ConnectionStatus.CONNECTED || status == ConnectionStatus.CONNECTING) {
            ProxyVpnService.stop(getApplication())
        } else {
            requestStartVpn()
        }
    }

    fun requestStartVpn() {
        val active = uiState.value.activeServer ?: run {
            viewModelScope.launch {
                val fromDisk = repository.getActiveServer()
                if (fromDisk == null) {
                    _events.emit(VpnUiEvent.ShowMessage("请先添加并配置代理服务端节点"))
                    _events.emit(VpnUiEvent.OpenServerEditorForSetup)
                } else {
                    prepareAndStartVpn()
                }
            }
            return
        }
        if (active.host.isBlank() || active.port !in 1..65535) {
            _events.tryEmit(VpnUiEvent.ShowMessage("服务端地址或端口无效"))
            return
        }
        if (active.protocol == ProxyProtocol.MTLS_MUX && !active.hasClientCertificate) {
            _events.tryEmit(VpnUiEvent.ShowMessage("mTLS 加密隧道节点需要先导入客户端证书 (.p12 / .bks)"))
            _events.tryEmit(VpnUiEvent.OpenServerEditorForSetup)
            return
        }
        prepareAndStartVpn()
    }

    suspend fun importCertificate(uri: Uri, prefix: String): Result<Pair<String, String>> {
        return repository.importCertificateFromUri(uri, prefix)
    }

    private fun prepareAndStartVpn() {
        val context = getApplication<Application>()
        val prepareIntent = VpnService.prepare(context)
        if (prepareIntent != null) {
            _events.tryEmit(VpnUiEvent.RequestVpnPermission(prepareIntent))
        } else {
            ProxyVpnService.start(context)
        }
    }

    fun onVpnPermissionResult(granted: Boolean) {
        if (granted) {
            ProxyVpnService.start(getApplication())
        } else {
            ProxyTelemetryBus.log(LogLevel.WARN, "VPN", "用户拒绝了系统 VPN 授权")
            _events.tryEmit(VpnUiEvent.ShowMessage("需要授予 VPN 权限才能接管手机/平板流量"))
        }
    }

    fun saveServer(profile: ProxyServerProfile, connectNow: Boolean = false) {
        viewModelScope.launch {
            repository.saveServer(profile, setAsActive = true)
            ProxyTelemetryBus.log(
                LogLevel.INFO,
                "CONFIG",
                "已保存节点: ${profile.name} (${profile.protocol.displayName} ${profile.endpoint})"
            )
            if (connectNow) {
                prepareAndStartVpn()
            } else if (uiState.value.traffic.status == ConnectionStatus.CONNECTED) {
                ProxyVpnService.start(getApplication())
            }
        }
    }

    fun selectServer(serverId: String) {
        viewModelScope.launch {
            repository.setActiveServer(serverId)
            val selected = repository.getActiveServer()
            if (selected != null) {
                ProxyTelemetryBus.log(LogLevel.INFO, "CONFIG", "已切换当前节点为 ${selected.name}")
                if (uiState.value.traffic.status == ConnectionStatus.CONNECTED) {
                    ProxyVpnService.start(getApplication())
                }
            }
        }
    }

    fun deleteServer(serverId: String) {
        viewModelScope.launch {
            val wasActive = uiState.value.activeServerId == serverId
            repository.deleteServer(serverId)
            val nextActive = repository.getActiveServer()
            val vpnRunning = uiState.value.traffic.status == ConnectionStatus.CONNECTED ||
                uiState.value.traffic.status == ConnectionStatus.CONNECTING
            if (wasActive && vpnRunning) {
                if (nextActive != null) {
                    ProxyVpnService.start(getApplication())
                } else {
                    ProxyVpnService.stop(getApplication())
                }
            }
        }
    }

    fun reconnectTunnel(serverId: String? = null) {
        val targetId = serverId ?: uiState.value.activeServer?.id ?: return
        ProxyTunnelManager.forceReconnect(targetId)
    }

    fun testServerHandshake(profile: ProxyServerProfile) {
        viewModelScope.launch(vmExceptionHandler) {
            testingIds.update { it + profile.id }
            val result = try {
                ProxyClientFactory.create(profile).testServerHandshake()
            } finally {
                testingIds.update { it - profile.id }
            }

            result.fold(
                onSuccess = { latency ->
                    repository.updateServerLatency(profile.id, latency)
                    val msg = "${profile.name} 握手成功 (${latency} ms)"
                    testFeedback.value = msg
                    ProxyTelemetryBus.log(LogLevel.PROTOCOL, "PROBE", msg)
                    _events.emit(VpnUiEvent.ShowMessage(msg))
                },
                onFailure = { error ->
                    repository.updateServerLatency(profile.id, null)
                    val msg = "${profile.name} 连接失败: ${error.message ?: "无法到达服务端"}"
                    testFeedback.value = msg
                    ProxyTelemetryBus.log(LogLevel.ERROR, "PROBE", msg)
                    _events.emit(VpnUiEvent.ShowMessage(msg))
                }
            )
        }
    }

    fun setAutoConnectOnLaunch(enabled: Boolean) {
        viewModelScope.launch {
            repository.updateSettings { it.copy(autoConnectOnLaunch = enabled) }
        }
    }

    fun setAutoStartOnBoot(enabled: Boolean) {
        viewModelScope.launch {
            repository.updateSettings { it.copy(autoStartOnBoot = enabled) }
        }
    }

    fun setBypassLan(enabled: Boolean) {
        viewModelScope.launch {
            repository.updateSettings { it.copy(bypassLan = enabled) }
        }
    }

    fun setMtu(mtu: Int) {
        viewModelScope.launch {
            repository.updateSettings { it.copy(mtu = mtu.coerceIn(1280, 1500)) }
        }
    }

    fun setDefaultRoutingMode(mode: DefaultRoutingMode) {
        viewModelScope.launch {
            repository.updateSettings { it.copy(defaultRoutingMode = mode) }
            ProxyTelemetryBus.log(LogLevel.INFO, "分流", "默认分流策略切换为: ${mode.label}")
        }
    }

    fun saveRoutingRule(rule: RoutingRule) {
        viewModelScope.launch {
            val cleanPattern = RoutingRuleMatcher.normalizePattern(rule.pattern)
            val isAuto = rule.action == RoutingRuleAction.AUTO && rule.autoDetected
            val normalized = rule.copy(
                pattern = cleanPattern,
                autoDetected = isAuto,
                updatedAtMillis = System.currentTimeMillis()
            )
            repository.saveRoutingRule(normalized)
            ProxyTelemetryBus.log(
                LogLevel.INFO,
                "分流",
                "已保存分流规则: $cleanPattern -> ${normalized.action.shortLabel}"
            )
        }
    }

    fun quickSetTargetRoute(target: String, action: RoutingRuleAction) {
        val clean = RoutingRuleMatcher.normalizePattern(target)
        if (clean.isBlank()) return
        val existing = uiState.value.routingRules.firstOrNull {
            it.pattern.equals(clean, ignoreCase = true)
        }
        val rule = existing?.copy(
            action = action,
            enabled = true,
            autoDetected = action == RoutingRuleAction.AUTO,
            note = if (action == RoutingRuleAction.AUTO) "待重新探测本地可达性" else "手动强制: ${action.shortLabel}",
            updatedAtMillis = System.currentTimeMillis()
        ) ?: RoutingRule(
            id = "",
            pattern = clean,
            action = action,
            enabled = true,
            note = "手动强制: ${action.shortLabel}",
            autoDetected = false,
            updatedAtMillis = System.currentTimeMillis()
        )
        saveRoutingRule(rule)
        _events.tryEmit(VpnUiEvent.ShowMessage("已将 $clean 设为「${action.shortLabel}」"))
    }

    fun deleteRoutingRule(ruleId: String) {
        viewModelScope.launch {
            repository.deleteRoutingRule(ruleId)
        }
    }

    fun toggleRoutingRuleEnabled(ruleId: String, enabled: Boolean) {
        viewModelScope.launch {
            repository.toggleRoutingRuleEnabled(ruleId, enabled)
        }
    }

    fun clearProbeCache() {
        viewModelScope.launch {
            ProxyTelemetryBus.clearProbeCache()
            repository.resetAutoDetectedRulesToAuto()
            ProxyTelemetryBus.log(LogLevel.INFO, "分流", "已重置本地自动探测缓存（强制远程转发规则保持生效）")
            _events.tryEmit(VpnUiEvent.ShowMessage("已重置本地探测，强制远程转发规则将继续生效"))
        }
    }

    fun clearAutoDetectedRules() {
        viewModelScope.launch {
            ProxyTelemetryBus.clearProbeCache()
            repository.clearAutoDetectedRules()
            ProxyTelemetryBus.log(LogLevel.INFO, "分流", "已清空自动本地规则（保留强制远程转发与手动规则）")
            _events.tryEmit(VpnUiEvent.ShowMessage("已清空自动本地规则（强制远程规则已保留）"))
        }
    }

    fun clearLogs() {
        ProxyTelemetryBus.clearLogs()
    }
}
