package com.example.proxy

import com.example.model.ConnectionStatus
import com.example.model.LogLevel
import com.example.model.ProxyLogEntry
import com.example.model.ProxyProtocol
import com.example.model.ProxyServerProfile
import com.example.model.RouteOutcome
import com.example.model.RouteTraceRecord
import com.example.model.TrafficSnapshot
import com.example.model.TunnelConnectionStatus
import com.example.model.TunnelSnapshot
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

object ProxyTelemetryBus {
    private const val MAX_LOG_ENTRIES = 500
    private const val MAX_ROUTE_RECORDS = 120

    private val _traffic = MutableStateFlow(TrafficSnapshot())
    val traffic: StateFlow<TrafficSnapshot> = _traffic.asStateFlow()

    private val _tunnels = MutableStateFlow<Map<String, TunnelSnapshot>>(emptyMap())
    val tunnels: StateFlow<Map<String, TunnelSnapshot>> = _tunnels.asStateFlow()

    private val _logs = MutableStateFlow<List<ProxyLogEntry>>(emptyList())
    val logs: StateFlow<List<ProxyLogEntry>> = _logs.asStateFlow()

    private val _routeRecords = MutableStateFlow<List<RouteTraceRecord>>(emptyList())
    val routeRecords: StateFlow<List<RouteTraceRecord>> = _routeRecords.asStateFlow()

    val probeCacheEpoch = AtomicLong(0L)
    private val ipToDomainMap = ConcurrentHashMap<Int, String>()

    private val logSeq = AtomicLong(0L)
    private val bytesUpTotal = AtomicLong(0L)
    private val bytesDownTotal = AtomicLong(0L)
    private val totalConnections = AtomicLong(0L)
    private val dnsQueries = AtomicLong(0L)
    private val activeSessions = AtomicInteger(0)

    private var lastSampleUp = 0L
    private var lastSampleDown = 0L
    private var lastSampleTimeMs = System.currentTimeMillis()

    fun setConnecting(serverName: String, endpoint: String, protocol: ProxyProtocol) {
        bytesUpTotal.set(0L)
        bytesDownTotal.set(0L)
        totalConnections.set(0L)
        dnsQueries.set(0L)
        activeSessions.set(0)
        lastSampleUp = 0L
        lastSampleDown = 0L
        lastSampleTimeMs = System.currentTimeMillis()
        _traffic.value = TrafficSnapshot(
            status = ConnectionStatus.CONNECTING,
            activeServerName = serverName,
            activeEndpoint = endpoint,
            activeProtocol = protocol
        )
    }

    fun setConnected(serverName: String, endpoint: String, protocol: ProxyProtocol) {
        _traffic.update {
            it.copy(
                status = ConnectionStatus.CONNECTED,
                activeServerName = serverName,
                activeEndpoint = endpoint,
                activeProtocol = protocol,
                connectedSinceMillis = it.connectedSinceMillis ?: System.currentTimeMillis(),
                errorMessage = null
            )
        }
    }

    fun setDisconnected(errorMessage: String? = null) {
        activeSessions.set(0)
        _traffic.update {
            it.copy(
                status = if (errorMessage != null) ConnectionStatus.ERROR else ConnectionStatus.DISCONNECTED,
                activeDnsSummary = "本地网卡默认",
                uploadBytesPerSec = 0L,
                downloadBytesPerSec = 0L,
                activeTcpSessions = 0,
                connectedSinceMillis = null,
                errorMessage = errorMessage
            )
        }
    }

    fun setActiveDnsSummary(summary: String) {
        val clean = summary.trim().ifBlank { "本地网卡默认" }
        _traffic.update { it.copy(activeDnsSummary = clean) }
    }

    fun setTunnelIdle(
        serverId: String,
        serverName: String = "",
        endpoint: String = "",
        protocol: ProxyProtocol? = null,
        statusMessage: String = "尚未配置代理节点",
        errorMessage: String? = null
    ) {
        if (serverId.isBlank()) return
        _tunnels.update { current ->
            current + (
                serverId to TunnelSnapshot(
                    status = if (errorMessage != null) TunnelConnectionStatus.ERROR else TunnelConnectionStatus.DISCONNECTED,
                    serverId = serverId,
                    serverName = serverName,
                    endpoint = endpoint,
                    protocol = protocol,
                    statusMessage = statusMessage,
                    errorMessage = errorMessage
                )
            )
        }
    }

    fun removeTunnelState(serverId: String) {
        _tunnels.update { current ->
            if (current.containsKey(serverId)) current - serverId else current
        }
    }

    fun retainTunnelStates(validServerIds: Set<String>) {
        _tunnels.update { current ->
            current.filterKeys { it in validServerIds }
        }
    }

    fun setTunnelConnecting(
        profile: ProxyServerProfile,
        attempt: Int = 0,
        statusMessage: String = if (attempt > 0) {
            "正在重连服务端 ${profile.endpoint} (第 ${attempt + 1} 次)..."
        } else {
            "正在连接服务端 ${profile.endpoint}..."
        }
    ) {
        _tunnels.update { current ->
            val prev = current[profile.id]
            val updated = TunnelSnapshot(
                status = if (attempt > 0) TunnelConnectionStatus.RECONNECTING else TunnelConnectionStatus.CONNECTING,
                serverId = profile.id,
                serverName = profile.name,
                endpoint = profile.endpoint,
                protocol = profile.protocol,
                reconnectAttempt = attempt,
                statusMessage = statusMessage,
                errorMessage = if (attempt > 0) prev?.errorMessage else null
            )
            current + (profile.id to updated)
        }
    }

    fun setTunnelConnected(
        profile: ProxyServerProfile,
        tlsProtocol: String = "",
        statusMessage: String
    ) {
        _tunnels.update { current ->
            val prev = current[profile.id]
            val now = System.currentTimeMillis()
            val updated = TunnelSnapshot(
                status = TunnelConnectionStatus.CONNECTED,
                serverId = profile.id,
                serverName = profile.name,
                endpoint = profile.endpoint,
                protocol = profile.protocol,
                tlsProtocol = tlsProtocol,
                connectedSinceMillis = prev?.connectedSinceMillis ?: now,
                lastHeartbeatSentMillis = prev?.lastHeartbeatSentMillis,
                lastHeartbeatReceivedMillis = prev?.lastHeartbeatReceivedMillis,
                reconnectAttempt = 0,
                statusMessage = statusMessage,
                errorMessage = null
            )
            current + (profile.id to updated)
        }
    }

    fun setTunnelReconnecting(
        profile: ProxyServerProfile,
        attempt: Int,
        statusMessage: String,
        errorMessage: String? = null
    ) {
        _tunnels.update { current ->
            val prev = current[profile.id]
            val updated = TunnelSnapshot(
                status = TunnelConnectionStatus.RECONNECTING,
                serverId = profile.id,
                serverName = profile.name,
                endpoint = profile.endpoint,
                protocol = profile.protocol,
                reconnectAttempt = attempt,
                statusMessage = statusMessage,
                errorMessage = errorMessage ?: prev?.errorMessage
            )
            current + (profile.id to updated)
        }
    }

    fun setTunnelError(
        profile: ProxyServerProfile,
        attempt: Int,
        statusMessage: String,
        errorMessage: String
    ) {
        _tunnels.update { current ->
            current + (
                profile.id to TunnelSnapshot(
                    status = TunnelConnectionStatus.ERROR,
                    serverId = profile.id,
                    serverName = profile.name,
                    endpoint = profile.endpoint,
                    protocol = profile.protocol,
                    reconnectAttempt = attempt,
                    statusMessage = statusMessage,
                    errorMessage = errorMessage
                )
            )
        }
    }

    fun updateTunnelHeartbeatSent(serverId: String, timestampMs: Long = System.currentTimeMillis()) {
        _tunnels.update { current ->
            val existing = current[serverId] ?: return@update current
            current + (serverId to existing.copy(lastHeartbeatSentMillis = timestampMs))
        }
    }

    fun updateTunnelHeartbeatReceived(serverId: String, timestampMs: Long = System.currentTimeMillis()) {
        _tunnels.update { current ->
            val existing = current[serverId] ?: return@update current
            current + (serverId to existing.copy(lastHeartbeatReceivedMillis = timestampMs))
        }
    }

    fun updateTunnelServerName(serverId: String, serverName: String) {
        _tunnels.update { current ->
            val existing = current[serverId] ?: return@update current
            if (existing.serverName == serverName) return@update current
            current + (serverId to existing.copy(serverName = serverName))
        }
    }

    fun addBytesUp(delta: Long) {
        if (delta > 0) bytesUpTotal.addAndGet(delta)
    }

    fun addBytesDown(delta: Long) {
        if (delta > 0) bytesDownTotal.addAndGet(delta)
    }

    fun onTcpSessionOpened(): Int {
        totalConnections.incrementAndGet()
        return activeSessions.incrementAndGet()
    }

    fun onTcpSessionClosed() {
        val current = activeSessions.decrementAndGet()
        if (current < 0) activeSessions.set(0)
    }

    fun onDnsQueryHandled() {
        dnsQueries.incrementAndGet()
    }

    fun publishRateTick() {
        val now = System.currentTimeMillis()
        val elapsedMs = (now - lastSampleTimeMs).coerceAtLeast(250L)
        val upNow = bytesUpTotal.get()
        val downNow = bytesDownTotal.get()
        val upRate = ((upNow - lastSampleUp).coerceAtLeast(0L) * 1000L) / elapsedMs
        val downRate = ((downNow - lastSampleDown).coerceAtLeast(0L) * 1000L) / elapsedMs

        lastSampleUp = upNow
        lastSampleDown = downNow
        lastSampleTimeMs = now

        _traffic.update {
            it.copy(
                bytesUp = upNow,
                bytesDown = downNow,
                uploadBytesPerSec = upRate,
                downloadBytesPerSec = downRate,
                activeTcpSessions = activeSessions.get().coerceAtLeast(0),
                totalConnectionsHandled = totalConnections.get(),
                dnsQueriesHandled = dnsQueries.get()
            )
        }
    }

    fun log(level: LogLevel, tag: String, message: String) {
        val entry = ProxyLogEntry(
            id = logSeq.incrementAndGet(),
            timestampMillis = System.currentTimeMillis(),
            level = level,
            tag = tag,
            message = message
        )
        _logs.update { current ->
            val updated = current + entry
            if (updated.size > MAX_LOG_ENTRIES) {
                updated.takeLast(MAX_LOG_ENTRIES)
            } else {
                updated
            }
        }
    }

    fun recordRouteEvent(
        target: String,
        resolvedIp: String,
        port: Int,
        outcome: RouteOutcome
    ) {
        val now = System.currentTimeMillis()
        val keyTarget = target.trim().lowercase()
        _routeRecords.update { current ->
            val existingIdx = current.indexOfFirst {
                it.target == keyTarget && it.port == port
            }
            val updatedList = if (existingIdx >= 0) {
                val old = current[existingIdx]
                val updated = old.copy(
                    resolvedIp = resolvedIp,
                    outcome = outcome,
                    hitCount = old.hitCount + 1,
                    updatedAtMillis = now
                )
                buildList {
                    add(updated)
                    current.forEachIndexed { idx, item ->
                        if (idx != existingIdx) add(item)
                    }
                }
            } else {
                listOf(
                    RouteTraceRecord(
                        target = keyTarget,
                        resolvedIp = resolvedIp,
                        port = port,
                        outcome = outcome,
                        hitCount = 1,
                        updatedAtMillis = now
                    )
                ) + current
            }
            if (updatedList.size > MAX_ROUTE_RECORDS) {
                updatedList.take(MAX_ROUTE_RECORDS)
            } else {
                updatedList
            }
        }
    }

    fun recordDnsMapping(domain: String, ips: List<Int>) {
        if (ipToDomainMap.size > 4096) {
            ipToDomainMap.clear()
        }
        val normalized = domain.trim().lowercase().trimEnd('.')
        if (normalized.isEmpty()) return
        for (ip in ips) {
            ipToDomainMap[ip] = normalized
        }
    }

    fun lookupDomainByIp(ipInt: Int): String? = ipToDomainMap[ipInt]

    fun clearProbeCache() {
        probeCacheEpoch.incrementAndGet()
        _routeRecords.value = emptyList()
    }

    fun clearLogs() {
        _logs.value = emptyList()
    }
}
