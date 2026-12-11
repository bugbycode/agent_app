package com.example.ui

import android.app.Application
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.ProxyConfigRepository
import com.example.model.ConnectionStatus
import com.example.model.DnsForwardMode
import com.example.model.LogLevel
import com.example.model.ProxyLogEntry
import com.example.model.ProxyProtocol
import com.example.model.ProxyServerProfile
import com.example.model.ProxySettings
import com.example.model.TrafficSnapshot
import com.example.proxy.ProxyClientFactory
import com.example.proxy.ProxyTelemetryBus
import com.example.vpn.ProxyVpnService
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class ProxyUiState(
    val servers: List<ProxyServerProfile> = emptyList(),
    val activeServerId: String? = null,
    val settings: ProxySettings = ProxySettings(),
    val traffic: TrafficSnapshot = TrafficSnapshot(),
    val logs: List<ProxyLogEntry> = emptyList(),
    val testingServerIds: Set<String> = emptySet(),
    val testFeedback: String? = null,
    val hasAttemptedAutoConnect: Boolean = false
) {
    val activeServer: ProxyServerProfile?
        get() = servers.firstOrNull { it.id == activeServerId } ?: servers.firstOrNull()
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

    val uiState: StateFlow<ProxyUiState> = combine(
        repository.serversFlow,
        repository.activeServerIdFlow,
        repository.settingsFlow,
        ProxyTelemetryBus.traffic,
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
            traffic = values[3] as TrafficSnapshot,
            logs = values[4] as List<ProxyLogEntry>,
            testingServerIds = values[5] as Set<String>,
            testFeedback = values[6] as String?,
            hasAttemptedAutoConnect = values[7] as Boolean
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = ProxyUiState()
    )

    init {
        attemptAutoConnectOnLaunch()
    }

    private fun attemptAutoConnectOnLaunch() {
        viewModelScope.launch {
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
                    _events.emit(VpnUiEvent.ShowMessage("请先添加并配置 Netty 服务端节点"))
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
            _events.tryEmit(VpnUiEvent.ShowMessage("Netty mTLS 节点需要先导入客户端证书 (.p12 / .bks)"))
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
            if (wasActive && uiState.value.traffic.status == ConnectionStatus.CONNECTED) {
                ProxyVpnService.stop(getApplication())
            }
        }
    }

    fun testServerHandshake(profile: ProxyServerProfile) {
        viewModelScope.launch {
            testingIds.update { it + profile.id }
            val result = ProxyClientFactory.create(profile).testServerHandshake()
            testingIds.update { it - profile.id }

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

    fun setDnsForwardMode(mode: DnsForwardMode) {
        viewModelScope.launch {
            repository.updateSettings { it.copy(dnsForwardMode = mode) }
        }
    }

    fun setDnsServerIp(ip: String) {
        viewModelScope.launch {
            repository.updateSettings { it.copy(dnsServerIp = ip.trim().ifBlank { "8.8.8.8" }) }
        }
    }

    fun setMtu(mtu: Int) {
        viewModelScope.launch {
            repository.updateSettings { it.copy(mtu = mtu.coerceIn(1280, 1500)) }
        }
    }

    fun clearLogs() {
        ProxyTelemetryBus.clearLogs()
    }
}
