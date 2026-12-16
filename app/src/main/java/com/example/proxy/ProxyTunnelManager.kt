package com.example.proxy

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import com.example.data.ProxyConfigRepository
import com.example.model.LogLevel
import com.example.model.ProxyProtocol
import com.example.model.ProxyServerProfile
import com.example.model.TunnelConnectionStatus
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File
import java.net.Socket
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.atomic.AtomicBoolean

object ProxyTunnelManager {

    data class TunnelSpec(
        val id: String,
        val protocol: ProxyProtocol,
        val host: String,
        val port: Int,
        val username: String,
        val password: String,
        val clientCertPath: String,
        val clientCertPassword: String,
        val caCertPath: String,
        val trustAllServerCerts: Boolean,
        val clientCertStamp: String,
        val caCertStamp: String
    ) {
        companion object {
            fun fromProfile(profile: ProxyServerProfile): TunnelSpec = TunnelSpec(
                id = profile.id,
                protocol = profile.protocol,
                host = profile.host.trim(),
                port = profile.port,
                username = profile.username,
                password = profile.password,
                clientCertPath = profile.clientCertPath,
                clientCertPassword = profile.clientCertPassword,
                caCertPath = profile.caCertPath,
                trustAllServerCerts = profile.trustAllServerCerts,
                clientCertStamp = fileStamp(profile.clientCertPath),
                caCertStamp = fileStamp(profile.caCertPath)
            )

            private fun fileStamp(path: String): String {
                if (path.isBlank()) return ""
                val f = File(path)
                return if (f.exists()) "${f.length()}:${f.lastModified()}" else "missing"
            }
        }
    }

    private data class ManagedNodeEntry(
        val serverId: String,
        val profile: ProxyServerProfile,
        val spec: TunnelSpec?,
        val client: ProxyTunnelClient?,
        val probeJob: Job? = null
    )

    private val exceptionHandler = CoroutineExceptionHandler { _, throwable ->
        if (throwable !is CancellationException) {
            ProxyTelemetryBus.log(LogLevel.ERROR, "TUNNEL", "后台隧道管理异常: ${throwable.message}")
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO + exceptionHandler)
    private val initialized = AtomicBoolean(false)
    private val nodesMutex = Mutex()
    private val managedNodes = LinkedHashMap<String, ManagedNodeEntry>()

    @Volatile
    private var appContext: Context? = null

    @Volatile
    private var repository: ProxyConfigRepository? = null

    @Volatile
    private var activeProtector: ((Socket) -> Boolean)? = null

    private val tunnelClosedListeners = CopyOnWriteArraySet<(serverId: String, reason: String) -> Unit>()

    fun registerTunnelClosedListener(listener: (serverId: String, reason: String) -> Unit) {
        tunnelClosedListeners.add(listener)
    }

    fun unregisterTunnelClosedListener(listener: (serverId: String, reason: String) -> Unit) {
        tunnelClosedListeners.remove(listener)
    }

    private fun notifyTunnelClosed(serverId: String, reason: String) {
        for (listener in tunnelClosedListeners) {
            runCatching { listener(serverId, reason) }
        }
    }

    fun initialize(context: Context) {
        val app = context.applicationContext
        appContext = app
        if (!initialized.compareAndSet(false, true)) return

        val repo = ProxyConfigRepository(app)
        repository = repo
        registerNetworkCallback(app)

        scope.launch {
            repo.serversFlow.collect { servers ->
                syncServersSnapshot(servers)
            }
        }
    }

    suspend fun borrowActiveClient(expectedProfile: ProxyServerProfile): ProxyTunnelClient {
        appContext?.let { initialize(it) }
        return nodesMutex.withLock {
            reconcileSingleNodeLocked(expectedProfile)
            managedNodes[expectedProfile.id]?.client ?: ProxyClientFactory.create(expectedProfile)
        }
    }

    fun attachVpnProtector(selfDisallowed: Boolean, protector: (Socket) -> Boolean) {
        activeProtector = protector
        if (!selfDisallowed) {
            scope.launch {
                val clients = nodesMutex.withLock {
                    managedNodes.values.mapNotNull { it.client as? MtlsMuxTunnelClient }
                }
                for (client in clients) {
                    client.forceReconnect("应用 VPN socket 保护")
                }
            }
        }
    }

    fun detachVpnProtector(protector: (Socket) -> Boolean) {
        if (activeProtector === protector) {
            activeProtector = null
        }
    }

    fun ensureAliveOnForeground() {
        scope.launch {
            val entries = nodesMutex.withLock { managedNodes.values.toList() }
            for (entry in entries) {
                val client = entry.client
                if (client is MtlsMuxTunnelClient) {
                    client.wakeUpReconnect()
                } else if (client != null && entry.probeJob?.isActive != true) {
                    val status = ProxyTelemetryBus.tunnels.value[entry.serverId]?.status
                    if (status != TunnelConnectionStatus.CONNECTED) {
                        nodesMutex.withLock {
                            val current = managedNodes[entry.serverId]
                            if (current != null && current.client === client && current.probeJob?.isActive != true) {
                                val job = startNonMuxReachabilityLoopLocked(current.profile, client)
                                managedNodes[entry.serverId] = current.copy(probeJob = job)
                            }
                        }
                    }
                }
            }
        }
    }

    fun forceReconnect(serverId: String) {
        scope.launch {
            val entry = nodesMutex.withLock { managedNodes[serverId] } ?: return@launch
            val client = entry.client ?: return@launch
            if (client is MtlsMuxTunnelClient) {
                if (client.isConnected()) {
                    client.forceReconnect("手动触发隧道重连")
                } else {
                    notifyTunnelClosed(serverId, "手动触发隧道重连")
                    client.forceReconnect("手动触发隧道重连")
                }
            } else {
                notifyTunnelClosed(serverId, "手动触发节点重连")
                nodesMutex.withLock {
                    val current = managedNodes[serverId]
                    if (current != null && current.client === client) {
                        current.probeJob?.cancel()
                        val job = startNonMuxReachabilityLoopLocked(current.profile, client)
                        managedNodes[serverId] = current.copy(probeJob = job)
                    }
                }
            }
        }
    }

    private suspend fun syncServersSnapshot(servers: List<ProxyServerProfile>) {
        nodesMutex.withLock {
            val incomingIds = servers.mapTo(HashSet()) { it.id }
            val removedIds = managedNodes.keys.filter { it !in incomingIds }
            for (removedId in removedIds) {
                managedNodes.remove(removedId)?.let { entry ->
                    shutdownNodeEntryLocked(entry, "节点已删除")
                }
                ProxyTelemetryBus.removeTunnelState(removedId)
            }

            for (profile in servers) {
                reconcileSingleNodeLocked(profile)
            }
            ProxyTelemetryBus.retainTunnelStates(incomingIds)
        }
    }

    private fun reconcileSingleNodeLocked(profile: ProxyServerProfile) {
        val existing = managedNodes[profile.id]

        if (profile.host.isBlank() || profile.port !in 1..65535) {
            if (existing != null) {
                shutdownNodeEntryLocked(existing, "节点地址或端口无效")
            }
            managedNodes[profile.id] = ManagedNodeEntry(
                serverId = profile.id,
                profile = profile,
                spec = null,
                client = null
            )
            ProxyTelemetryBus.setTunnelIdle(
                serverId = profile.id,
                serverName = profile.name,
                endpoint = profile.endpoint,
                protocol = profile.protocol,
                statusMessage = "服务端地址或端口无效",
                errorMessage = "请检查服务器地址和端口"
            )
            return
        }

        if (profile.protocol == ProxyProtocol.MTLS_MUX) {
            if (profile.clientCertPath.isBlank()) {
                if (existing != null) {
                    shutdownNodeEntryLocked(existing, "节点未配置客户端证书")
                }
                managedNodes[profile.id] = ManagedNodeEntry(
                    serverId = profile.id,
                    profile = profile,
                    spec = null,
                    client = null
                )
                ProxyTelemetryBus.setTunnelIdle(
                    serverId = profile.id,
                    serverName = profile.name,
                    endpoint = profile.endpoint,
                    protocol = profile.protocol,
                    statusMessage = "请先导入 mTLS 客户端证书 (.p12 / .bks)"
                )
                return
            }
            val certFile = File(profile.clientCertPath)
            if (!certFile.exists() || certFile.length() == 0L) {
                if (existing != null) {
                    shutdownNodeEntryLocked(existing, "节点客户端证书文件丢失")
                }
                managedNodes[profile.id] = ManagedNodeEntry(
                    serverId = profile.id,
                    profile = profile,
                    spec = null,
                    client = null
                )
                ProxyTelemetryBus.setTunnelIdle(
                    serverId = profile.id,
                    serverName = profile.name,
                    endpoint = profile.endpoint,
                    protocol = profile.protocol,
                    statusMessage = "客户端证书文件丢失，请重新导入",
                    errorMessage = "找不到客户端证书文件"
                )
                return
            }
        }

        val newSpec = TunnelSpec.fromProfile(profile)
        if (existing != null && existing.spec == newSpec && existing.client != null) {
            managedNodes[profile.id] = existing.copy(profile = profile)
            ProxyTelemetryBus.updateTunnelServerName(profile.id, profile.name)
            (existing.client as? MtlsMuxTunnelClient)?.wakeUpReconnect()
            return
        }

        if (existing != null) {
            shutdownNodeEntryLocked(existing, "节点配置已更新")
        }

        if (profile.protocol == ProxyProtocol.MTLS_MUX) {
            val muxClient = MtlsMuxTunnelClient(
                profile = profile,
                socketProtectorProvider = { activeProtector },
                publishTunnelTelemetry = true,
                onTunnelClosed = { reason -> notifyTunnelClosed(profile.id, reason) }
            )
            managedNodes[profile.id] = ManagedNodeEntry(
                serverId = profile.id,
                profile = profile,
                spec = newSpec,
                client = muxClient
            )
            ProxyTelemetryBus.log(
                LogLevel.INFO,
                "TUNNEL",
                "[${profile.name}] 节点已就绪，建立独立后台服务端隧道 -> ${profile.endpoint}"
            )
            ProxyTelemetryBus.setTunnelConnecting(profile, attempt = 0)
            muxClient.startPersistentMaintain()
        } else {
            val client = ProxyClientFactory.create(profile)
            val probeJob = startNonMuxReachabilityLoopLocked(profile, client)
            managedNodes[profile.id] = ManagedNodeEntry(
                serverId = profile.id,
                profile = profile,
                spec = newSpec,
                client = client,
                probeJob = probeJob
            )
        }
    }

    private fun shutdownNodeEntryLocked(entry: ManagedNodeEntry, reason: String) {
        val hadClient = entry.client != null
        entry.probeJob?.cancel()
        entry.client?.shutdown()
        if (hadClient) {
            notifyTunnelClosed(entry.serverId, reason)
        }
    }

    private fun startNonMuxReachabilityLoopLocked(
        profile: ProxyServerProfile,
        client: ProxyTunnelClient
    ): Job {
        return scope.launch {
            var attempt = 0
            while (isActive && managedNodes[profile.id]?.client === client) {
                ProxyTelemetryBus.setTunnelConnecting(
                    profile = profile,
                    attempt = attempt,
                    statusMessage = if (attempt == 0) {
                        "正在检测节点连通性 (${profile.endpoint})..."
                    } else {
                        "正在重新检测节点连通性 (第 ${attempt + 1} 次)..."
                    }
                )
                val result = client.testServerHandshake()
                if (!isActive || managedNodes[profile.id]?.client !== client) break
                result.fold(
                    onSuccess = { latency ->
                        ProxyTelemetryBus.setTunnelConnected(
                            profile = profile,
                            statusMessage = "${profile.protocol.displayName} 节点已连通 (${latency} ms · 按需建连)"
                        )
                        ProxyTelemetryBus.log(
                            LogLevel.INFO,
                            "TUNNEL",
                            "[${profile.name}] 节点连通性验证成功 -> ${profile.endpoint} (${latency} ms)"
                        )
                        runCatching { repository?.updateServerLatency(profile.id, latency) }
                        return@launch
                    },
                    onFailure = { err ->
                        attempt++
                        val errMsg = err.message ?: "无法连接服务端"
                        ProxyTelemetryBus.setTunnelError(
                            profile = profile,
                            attempt = attempt,
                            statusMessage = "节点探测失败，等待重试 (第 $attempt 次)",
                            errorMessage = errMsg
                        )
                        val backoff = MtlsMuxTunnelClient.computeReconnectBackoffMs(attempt)
                        delay(backoff)
                    }
                )
            }
        }
    }

    private fun registerNetworkCallback(context: Context) {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        runCatching {
            cm.registerNetworkCallback(request, object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    runCatching { ensureAliveOnForeground() }
                }
            })
        }
    }
}
