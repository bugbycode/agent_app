package com.example.vpn.engine

import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.example.model.DefaultRoutingMode
import com.example.model.LogLevel
import com.example.model.ProxyServerProfile
import com.example.model.ProxySettings
import com.example.model.RouteOutcome
import com.example.model.RoutingRule
import com.example.model.RoutingRuleAction
import com.example.proxy.DnsPacketParser
import com.example.proxy.LocalProbeEvaluator
import com.example.proxy.ProxyClientFactory
import com.example.proxy.ProxyStream
import com.example.proxy.ProxyTelemetryBus
import com.example.proxy.ProxyTunnelClient
import com.example.proxy.ProxyTunnelManager
import com.example.proxy.RoutingRuleMatcher
import com.example.proxy.SocketProxyStream
import com.example.vpn.packet.IpPacketCodec
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.EOFException
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.ConnectException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NoRouteToHostException
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class TunPacketEngine(
    private val vpnService: VpnService,
    private val tunFd: ParcelFileDescriptor,
    private val profile: ProxyServerProfile,
    settings: ProxySettings,
    initialRules: List<RoutingRule> = emptyList(),
    initialLocalDnsServers: List<String> = emptyList(),
    private val selfDisallowed: Boolean = false,
    sharedProxyClient: ProxyTunnelClient? = null,
    private val onAutoRouteResolved: (suspend (pattern: String, action: RoutingRuleAction, note: String) -> Unit)? = null
) {
    private enum class ProbeDecision {
        LOCAL_DIRECT,
        REMOTE_PROXY,
        BOTH_FAILED_LOCAL
    }

    private sealed interface LocalProbeOutcome {
        data class Reachable(
            val detail: String,
            val stream: SocketProxyStream? = null
        ) : LocalProbeOutcome

        data class Unreachable(val reason: String) : LocalProbeOutcome
    }

    private class LocalHttpUnreachableException(message: String) : IOException(message)
    private class RemoteHttpUnreachableException(message: String) : IOException(message)

    private val engineExceptionHandler = CoroutineExceptionHandler { _, throwable ->
        if (throwable !is CancellationException && running.get()) {
            ProxyTelemetryBus.log(LogLevel.ERROR, "ENGINE", "TUN 后台异常: ${throwable.message}")
        }
    }

    private val tunMtu: Int = settings.mtu.coerceIn(1280, 1500)
    private val socketThreadSeq = AtomicInteger(0)

    private val tunIoExecutor = Executors.newFixedThreadPool(2) { r ->
        Thread(r, "NetRelay-TunIO").apply {
            isDaemon = true
            uncaughtExceptionHandler = Thread.UncaughtExceptionHandler { _, t ->
                if (t !is CancellationException && running.get()) {
                    ProxyTelemetryBus.log(LogLevel.ERROR, "ENGINE", "TUN IO 线程异常: ${t.message}")
                }
            }
        }
    }
    private val tunIoDispatcher = tunIoExecutor.asCoroutineDispatcher()

    private val blockingSocketExecutor = ThreadPoolExecutor(
        16,
        600,
        30L,
        TimeUnit.SECONDS,
        SynchronousQueue(),
        { r ->
            Thread(r, "NetRelay-SocketIO-${socketThreadSeq.incrementAndGet()}").apply {
                isDaemon = true
                uncaughtExceptionHandler = Thread.UncaughtExceptionHandler { _, t ->
                    if (t !is CancellationException && running.get()) {
                        ProxyTelemetryBus.log(LogLevel.ERROR, "ENGINE", "Socket IO 线程异常: ${t.message}")
                    }
                }
            }
        }
    ).apply {
        allowCoreThreadTimeOut(true)
    }
    private val blockingSocketDispatcher = blockingSocketExecutor.asCoroutineDispatcher()

    private val engineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default + engineExceptionHandler)
    private val dnsSemaphore = Semaphore(MAX_CONCURRENT_DNS_QUERIES)
    private val pendingDnsQueries = AtomicInteger(0)
    private val ownsProxyClient: Boolean = sharedProxyClient == null
    private val proxyClient: ProxyTunnelClient = sharedProxyClient ?: ProxyClientFactory.create(profile)
    private val running = AtomicBoolean(false)
    private val ipIdGenerator = AtomicInteger(1)
    private val sessionIdGenerator = AtomicLong(1L)

    @Volatile
    private var currentSettings: ProxySettings = settings

    @Volatile
    private var currentRules: List<RoutingRule> = initialRules

    @Volatile
    private var localNicDnsServers: List<String> = initialLocalDnsServers.distinct()

    private val firstTcpLogged = AtomicBoolean(false)
    private val firstDnsLogged = AtomicBoolean(false)
    private val firstIpv6Logged = AtomicBoolean(false)
    private val firstQuicLogged = AtomicBoolean(false)
    private val protectWarnLogged = AtomicBoolean(false)

    private val tunWriteChannel = Channel<ByteArray>(capacity = 2048)
    private val tcpSessions = ConcurrentHashMap<FlowKey, TcpFlowSession>()
    private val probeCache = ConcurrentHashMap<String, ProbeDecision>()
    private val probedProxyRootDomains = ConcurrentHashMap<String, Boolean>().apply {
        for (rule in initialRules) {
            if (rule.enabled && rule.action == RoutingRuleAction.PROXY) {
                RoutingRuleMatcher.extractRootDomainFromPattern(rule.pattern)?.let { put(it, true) }
            }
        }
    }
    private val pendingInheritedProxyKeys = ConcurrentHashMap.newKeySet<String>()
    private val inflightProbes = ConcurrentHashMap<String, CompletableDeferred<ProbeDecision>>()
    private val seenCacheEpoch = AtomicLong(ProxyTelemetryBus.probeCacheEpoch.get())
    private val tunnelClosedListener: (String, String) -> Unit = { serverId, reason ->
        if (serverId == profile.id) {
            closeProxyNodeSessions(reason)
        }
    }

    private data class FlowKey(
        val srcIp: Int,
        val srcPort: Int,
        val dstIp: Int,
        val dstPort: Int
    )

    private data class RoutedStreamResult(
        val stream: ProxyStream,
        val outcome: RouteOutcome,
        val targetLabel: String,
        val cacheKey: String,
        val routeReason: String,
        val canAutoFailoverOnReset: Boolean,
        val pendingLocalVerification: Boolean = false,
        val pendingLocalDetail: String = "",
        val pendingRemoteVerification: Boolean = false,
        val pendingRemoteNote: String = ""
    )

    private data class ProbeOpenResult(
        val stream: ProxyStream,
        val outcome: RouteOutcome,
        val routeReason: String,
        val pendingLocalVerification: Boolean = false,
        val pendingLocalDetail: String = "",
        val pendingRemoteVerification: Boolean = false,
        val pendingRemoteNote: String = ""
    )

    fun updateRoutingConfig(newSettings: ProxySettings, newRules: List<RoutingRule>) {
        val modeChanged = currentSettings.defaultRoutingMode != newSettings.defaultRoutingMode
        val oldRules = currentRules
        currentSettings = newSettings
        currentRules = newRules

        val latestRoots = HashSet<String>()
        val newRulePatterns = HashSet<String>(newRules.size)
        for (rule in newRules) {
            newRulePatterns.add(rule.pattern.lowercase())
            if (rule.enabled && rule.action == RoutingRuleAction.PROXY) {
                RoutingRuleMatcher.extractRootDomainFromPattern(rule.pattern)?.let { latestRoots.add(it) }
            }
        }
        probedProxyRootDomains.keys.retainAll(latestRoots)
        for (root in latestRoots) {
            probedProxyRootDomains[root] = true
        }
        for (old in oldRules) {
            val lower = old.pattern.lowercase()
            if (lower !in newRulePatterns) {
                pendingInheritedProxyKeys.remove(lower)
            }
        }
        pendingInheritedProxyKeys.removeIf { key ->
            val root = RoutingRuleMatcher.extractRootDomainFromPattern(key)
            root == null || !probedProxyRootDomains.containsKey(root)
        }

        if (modeChanged) {
            probeCache.clear()
            pendingInheritedProxyKeys.clear()
            return
        }

        val oldByPattern = oldRules.associateBy { it.pattern.lowercase() }
        val newByPattern = newRules.associateBy { it.pattern.lowercase() }
        val allPatterns = oldByPattern.keys + newByPattern.keys
        var clearAllProbeCache = false
        val keysToRemove = mutableListOf<String>()

        for (pattern in allPatterns) {
            val old = oldByPattern[pattern]
            val updated = newByPattern[pattern]
            val behaviorChanged = old == null ||
                updated == null ||
                old.action != updated.action ||
                old.enabled != updated.enabled
            if (behaviorChanged) {
                if (pattern.contains(':')) {
                    keysToRemove.add(pattern)
                } else {
                    clearAllProbeCache = true
                    break
                }
            }
        }

        if (clearAllProbeCache) {
            probeCache.clear()
        } else {
            val changedProxyRoots = HashSet<String>()
            for (key in keysToRemove) {
                probeCache.remove(key)
                val updated = newByPattern[key]
                if (updated != null && updated.enabled && updated.action == RoutingRuleAction.PROXY) {
                    RoutingRuleMatcher.extractRootDomainFromPattern(key)?.let { changedProxyRoots.add(it) }
                }
            }
            if (changedProxyRoots.isNotEmpty()) {
                probeCache.keys.removeIf { cachedKey ->
                    RoutingRuleMatcher.extractRootDomainFromPattern(cachedKey) in changedProxyRoots
                }
            }
        }
    }

    fun updateLocalDnsServers(servers: List<String>) {
        val cleaned = servers.distinct()
        val previous = localNicDnsServers
        localNicDnsServers = cleaned
        val summary = formatDnsSummary(cleaned)
        ProxyTelemetryBus.setActiveDnsSummary(summary)
        if (cleaned != previous && cleaned.isNotEmpty()) {
            ProxyTelemetryBus.log(LogLevel.INFO, "DNS", "检测到本地网卡 DNS 更新 -> $summary")
        }
    }

    private fun formatDnsSummary(servers: List<String>): String {
        return if (servers.isEmpty()) "系统默认 (223.5.5.5)" else servers.joinToString(", ")
    }

    suspend fun warmUp() {
        proxyClient.connectIfNeeded { protectSocket(it) }
    }

    private fun protectSocket(socket: Socket): Boolean {
        val protected = vpnService.protect(socket)
        if (!protected) {
            if (selfDisallowed) {
                if (protectWarnLogged.compareAndSet(false, true)) {
                    ProxyTelemetryBus.log(
                        LogLevel.WARN,
                        "VPN",
                        "protect() 返回 false，已通过 addDisallowedApplication 绕过 TUN"
                    )
                }
                return true
            }
            return false
        }
        return true
    }

    private fun protectDatagram(socket: DatagramSocket): Boolean {
        val protected = vpnService.protect(socket)
        if (!protected) {
            if (selfDisallowed) return true
            return false
        }
        return true
    }

    fun start() {
        if (!running.compareAndSet(false, true)) return
        if (!ownsProxyClient) {
            ProxyTunnelManager.registerTunnelClosedListener(tunnelClosedListener)
        }

        val dnsSummary = formatDnsSummary(localNicDnsServers)
        ProxyTelemetryBus.setActiveDnsSummary(dnsSummary)
        ProxyTelemetryBus.log(
            LogLevel.INFO,
            "ENGINE",
            "TUN 引擎启动 -> ${profile.protocol.displayName} ${profile.endpoint}, MTU=${currentSettings.mtu}, 本地DNS=$dnsSummary, 默认分流=${currentSettings.defaultRoutingMode.label}"
        )

        val inputStream = FileInputStream(tunFd.fileDescriptor)
        val outputStream = FileOutputStream(tunFd.fileDescriptor)

        engineScope.launch(tunIoDispatcher) {
            try {
                for (packet in tunWriteChannel) {
                    if (!running.get()) break
                    if (packet.isEmpty() || packet.size > tunMtu) {
                        continue
                    }
                    try {
                        outputStream.write(packet)
                    } catch (t: Throwable) {
                        if (!running.get()) break
                        val msg = t.message.orEmpty()
                        if (msg.contains("EBADF", ignoreCase = true) ||
                            msg.contains("Bad file descriptor", ignoreCase = true) ||
                            msg.contains("closed", ignoreCase = true)
                        ) {
                            break
                        }
                        ProxyTelemetryBus.log(
                            LogLevel.WARN,
                            "TUN-OUT",
                            "写入 TUN 数据包异常已跳过 (len=${packet.size}): $msg"
                        )
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                if (running.get()) {
                    ProxyTelemetryBus.log(LogLevel.ERROR, "TUN-OUT", "写入 TUN 通道异常: ${t.message}")
                }
            }
        }

        engineScope.launch {
            try {
                while (isActive && running.get()) {
                    ProxyTelemetryBus.publishRateTick()
                    delay(1000)
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
            }
        }

        engineScope.launch {
            try {
                while (isActive && running.get()) {
                    delay(15_000)
                    val cutoff = System.currentTimeMillis() - SESSION_IDLE_TIMEOUT_MS
                    for ((key, session) in tcpSessions) {
                        if (session.lastActiveMs.get() < cutoff || session.isClosed.get()) {
                            if (tcpSessions.remove(key, session)) {
                                session.close("会话空闲超时关闭 (300s)", isError = false)
                            }
                        }
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
            }
        }

        engineScope.launch(tunIoDispatcher) {
            val buffer = ByteArray(maxOf(tunMtu + 256, 32768))
            try {
                while (isActive && running.get()) {
                    val length = inputStream.read(buffer)
                    if (length <= 0) {
                        if (length < 0) break
                        continue
                    }
                    try {
                        when (IpPacketCodec.parseIpVersion(buffer, length)) {
                            4 -> {
                                val parsed = IpPacketCodec.parseIpV4(buffer, length) ?: continue
                                when (parsed) {
                                    is IpPacketCodec.ParsedPacket.Tcp -> handleTcpPacket(parsed)
                                    is IpPacketCodec.ParsedPacket.Udp -> handleUdpPacket(parsed)
                                    is IpPacketCodec.ParsedPacket.Other -> Unit
                                }
                            }
                            6 -> handleIpV6Packet(buffer, length)
                        }
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (pktErr: Throwable) {
                        if (running.get()) {
                            ProxyTelemetryBus.log(LogLevel.WARN, "TUN-IN", "数据包解析异常已忽略: ${pktErr.message}")
                        }
                    }
                }
            } catch (t: Throwable) {
                if (running.get()) {
                    ProxyTelemetryBus.log(LogLevel.ERROR, "TUN-IN", "读取 TUN 异常: ${t.message}")
                }
            }
        }
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        ProxyTunnelManager.unregisterTunnelClosedListener(tunnelClosedListener)
        ProxyTelemetryBus.log(LogLevel.INFO, "ENGINE", "正在停止 TUN 引擎，清理 ${tcpSessions.size} 个活跃会话")
        for ((_, session) in tcpSessions) {
            session.close("代理服务停止断开", isError = false)
        }
        tcpSessions.clear()
        if (ownsProxyClient) {
            proxyClient.shutdown()
        }
        tunWriteChannel.close()
        engineScope.cancel()
        runCatching { tunIoDispatcher.close() }
        runCatching { blockingSocketDispatcher.close() }
        runCatching { tunIoExecutor.shutdownNow() }
        runCatching { blockingSocketExecutor.shutdownNow() }
    }

    fun closeProxyNodeSessions(reason: String) {
        if (!running.get()) return
        var closedCount = 0
        for ((key, session) in tcpSessions) {
            if (session.isUsingProxyNode() && tcpSessions.remove(key, session)) {
                session.abortWithRst("隧道关闭重连: $reason")
                closedCount++
            }
        }
        if (closedCount > 0) {
            ProxyTelemetryBus.log(
                LogLevel.INFO,
                "ENGINE",
                "隧道关闭重连 ($reason)，已关闭 $closedCount 个当前代理节点浏览器会话"
            )
        }
    }

    private fun sendToTun(packet: ByteArray) {
        if (!running.get()) return
        tunWriteChannel.trySend(packet)
    }

    private fun handleIpV6Packet(buffer: ByteArray, length: Int) {
        if (firstIpv6Logged.compareAndSet(false, true)) {
            ProxyTelemetryBus.log(LogLevel.INFO, "TUN", "已拦截 IPv6 流量并引导回落 IPv4 转发")
        }
        val tcpRst = IpPacketCodec.buildIpV6TcpRstForPacket(buffer, length)
        if (tcpRst != null) {
            sendToTun(tcpRst)
            return
        }
        val icmpUnreachable = IpPacketCodec.buildIpV6IcmpUnreachableForUdp(buffer, length)
        if (icmpUnreachable != null) {
            sendToTun(icmpUnreachable)
        }
    }

    private fun handleTcpPacket(packet: IpPacketCodec.ParsedPacket.Tcp) {
        val ip = packet.ip
        val tcp = packet.tcp
        val key = FlowKey(ip.srcIp, tcp.srcPort, ip.dstIp, tcp.dstPort)

        if (tcp.hasRst) {
            tcpSessions.remove(key)?.close("客户端重置连接 (App RST)", isError = false)
            return
        }

        val existing = tcpSessions[key]
        if (existing == null || (tcp.hasSyn && !tcp.hasAck && existing.isClosed.get())) {
            if (existing != null) {
                tcpSessions.remove(key, existing)
            }
            if (!tcp.hasSyn || tcp.hasAck) {
                sendRst(ip.dstIp, ip.srcIp, tcp.dstPort, tcp.srcPort, tcp.ackNum, (tcp.seqNum + 1L) and 0xFFFFFFFFL)
                return
            }
            if (isNonRoutableControlIp(ip.dstIp)) {
                sendRst(ip.dstIp, ip.srcIp, tcp.dstPort, tcp.srcPort, 0L, (tcp.seqNum + 1L) and 0xFFFFFFFFL)
                return
            }
            if (tcpSessions.size >= MAX_ACTIVE_TCP_SESSIONS) {
                sendRst(ip.dstIp, ip.srcIp, tcp.dstPort, tcp.srcPort, 0L, (tcp.seqNum + 1L) and 0xFFFFFFFFL)
                return
            }
            if (firstTcpLogged.compareAndSet(false, true)) {
                val dstHost = IpPacketCodec.ipIntToString(ip.dstIp)
                ProxyTelemetryBus.log(LogLevel.INFO, "TUN", "已捕获设备 TCP 流量 -> $dstHost:${tcp.dstPort}")
            }
            val session = TcpFlowSession(key, initialClientSeq = tcp.seqNum)
            if (tcpSessions.putIfAbsent(key, session) == null) {
                session.start()
            }
            return
        }

        existing.onPacketFromApp(tcp)
    }

    private fun isNonRoutableControlIp(ip: Int): Boolean {
        val b0 = (ip ushr 24) and 0xFF
        val b1 = (ip ushr 16) and 0xFF
        return b0 == 0 || b0 == 127 || (b0 == 169 && b1 == 254) || b0 >= 224 || ip == TUN_LOCAL_IP_INT
    }

    private fun handleUdpPacket(packet: IpPacketCodec.ParsedPacket.Udp) {
        val ip = packet.ip
        val udp = packet.udp
        if (udp.dstPort == 53 && udp.payload.isNotEmpty()) {
            if (firstDnsLogged.compareAndSet(false, true)) {
                val dnsHost = IpPacketCodec.ipIntToString(ip.dstIp)
                ProxyTelemetryBus.log(LogLevel.INFO, "TUN", "已捕获 DNS 查询 -> $dnsHost:53")
            }
            if (pendingDnsQueries.incrementAndGet() > MAX_PENDING_DNS_QUERIES) {
                pendingDnsQueries.decrementAndGet()
                return
            }
            ProxyTelemetryBus.onDnsQueryHandled()
            ProxyTelemetryBus.addBytesUp(udp.payload.size.toLong())
            engineScope.launch {
                try {
                    dnsSemaphore.withPermit {
                        handleDnsQuery(ip.srcIp, ip.dstIp, udp.srcPort, udp.dstPort, udp.payload)
                    }
                } finally {
                    pendingDnsQueries.decrementAndGet()
                }
            }
        } else if (udp.dstPort == 443 && firstQuicLogged.compareAndSet(false, true)) {
            ProxyTelemetryBus.log(LogLevel.INFO, "TUN", "已拦截 UDP:443 (QUIC) 流量，引导应用回落 HTTPS/TCP 分流")
        }
    }

    private suspend fun handleDnsQuery(
        srcIp: Int,
        dstIp: Int,
        srcPort: Int,
        dstPort: Int,
        dnsPayload: ByteArray
    ) {
        val targetDnsIp = IpPacketCodec.ipIntToString(dstIp)
        val activeSettings = currentSettings
        val activeRules = currentRules
        val localCandidates = buildLocalDnsCandidateList(targetDnsIp)
        var queryDomain: String? = null

        try {
            queryDomain = DnsPacketParser.extractQueryDomain(dnsPayload)
            val domainRuleDecision = if (queryDomain != null) {
                RoutingRuleMatcher.evaluate(
                    domain = queryDomain,
                    ipInt = null,
                    rules = activeRules,
                    defaultMode = activeSettings.defaultRoutingMode,
                    legacyBypassLan = activeSettings.bypassLan
                )
            } else {
                null
            }

            // Always try local physical NIC DNS first; fall back to proxy TCP DNS only on failure,
            // loopback hijack, SERVFAIL/REFUSED, or non-zero RCODE for explicit PROXY rules.
            val localResponse = queryFirstLocalDns(localCandidates, dnsPayload)
            val localRcode = localResponse?.let { DnsPacketParser.extractResponseCode(it) }
            val localHijacked = localResponse != null && DnsPacketParser.isHijackedLoopbackResponse(localResponse)
            val localUsable = localResponse != null &&
                !localHijacked &&
                localRcode != 2 &&
                localRcode != 5 &&
                !(domainRuleDecision == RoutingRuleAction.PROXY && localRcode != 0)

            val responseBytes = if (localUsable) {
                localResponse
            } else {
                val proxyDnsIp = resolveFallbackProxyDnsIp(targetDnsIp)
                val fallbackReason = when {
                    localResponse == null -> "本地DNS无响应"
                    localHijacked -> "本地DNS疑似环回劫持"
                    localRcode == 2 || localRcode == 5 -> "本地DNS返回异常码(RCODE=$localRcode)"
                    else -> "远程代理域名本地解析异常(RCODE=$localRcode)"
                }
                ProxyTelemetryBus.log(
                    LogLevel.INFO,
                    "DNS",
                    "$fallbackReason (${queryDomain ?: targetDnsIp}) -> 回落远程代理DNS ($proxyDnsIp)"
                )
                suspendRunCatching { queryDnsOverProxyTcp(proxyDnsIp, dnsPayload) }.getOrNull() ?: localResponse
            }

            if (responseBytes != null && responseBytes.isNotEmpty()) {
                val parsedA = DnsPacketParser.extractARecordIps(responseBytes)
                parsedA?.let { (domain, ips) ->
                    ProxyTelemetryBus.recordDnsMapping(domain, ips)
                }
                if (queryDomain != null) {
                    val ipsSummary = parsedA?.second?.joinToString(", ") { IpPacketCodec.ipIntToString(it) } ?: "无IPv4记录"
                    val dnsSource = if (localUsable) "本地网卡DNS" else "远程代理DNS"
                    ProxyTelemetryBus.log(
                        LogLevel.PROTOCOL,
                        "DNS",
                        "解析 $queryDomain -> $ipsSummary ($dnsSource)"
                    )
                }
                val maxUdpPayload = (tunMtu - 28).coerceAtLeast(512)
                val finalDnsBytes = if (responseBytes.size > maxUdpPayload) {
                    DnsPacketParser.truncateForUdp(responseBytes, maxUdpPayload)
                } else {
                    responseBytes
                }
                if (finalDnsBytes != null && finalDnsBytes.isNotEmpty()) {
                    ProxyTelemetryBus.addBytesDown(finalDnsBytes.size.toLong())
                    val responsePacket = IpPacketCodec.buildUdpPacket(
                        srcIp = dstIp,
                        dstIp = srcIp,
                        srcPort = dstPort,
                        dstPort = srcPort,
                        payload = finalDnsBytes,
                        ipId = nextIpId()
                    )
                    sendToTun(responsePacket)
                }
            } else if (queryDomain != null) {
                ProxyTelemetryBus.log(
                    LogLevel.WARN,
                    "DNS",
                    "解析 $queryDomain 失败: 本地与远程DNS均未返回有效响应"
                )
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            ProxyTelemetryBus.log(
                LogLevel.WARN,
                "DNS",
                "DNS 查询失败 ($targetDnsIp${queryDomain?.let { " / $it" } ?: ""}): ${t.message}"
            )
        }
    }

    private fun buildLocalDnsCandidateList(targetDnsIp: String): List<String> {
        val candidates = LinkedHashSet<String>()
        for (nicDns in localNicDnsServers) {
            if (isUsableDnsIp(nicDns)) {
                candidates.add(nicDns)
            }
        }
        if (isUsableDnsIp(targetDnsIp)) {
            candidates.add(targetDnsIp)
        }
        if (candidates.isEmpty()) {
            candidates.add("223.5.5.5")
            candidates.add("114.114.114.114")
        }
        return candidates.toList()
    }

    private fun isUsableDnsIp(ip: String): Boolean {
        if (ip.isBlank() || ip == "10.0.0.2" || ip == "0.0.0.0" || ip.startsWith("127.")) return false
        return true
    }

    private fun resolveFallbackProxyDnsIp(targetDnsIp: String): String {
        val parsed = runCatching { IpPacketCodec.ipStringToInt(targetDnsIp) }.getOrNull()
        return if (parsed != null && !IpPacketCodec.isPrivateOrReservedIp(parsed)) {
            targetDnsIp
        } else {
            "223.5.5.5"
        }
    }

    private suspend fun queryFirstLocalDns(candidates: List<String>, dnsPayload: ByteArray): ByteArray? {
        for (dnsIp in candidates) {
            val resp = suspendRunCatching { queryDnsDirectUdp(dnsIp, dnsPayload) }.getOrNull()
            if (resp != null && resp.isNotEmpty()) {
                return resp
            }
        }
        return null
    }

    private suspend fun connectLocalSocket(
        host: String,
        port: Int,
        timeoutMs: Int
    ): SocketProxyStream = withContext(blockingSocketDispatcher) {
        val socket = Socket()
        try {
            if (!protectSocket(socket)) {
                throw IllegalStateException("protect() failed for local direct socket")
            }
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress(host, port), timeoutMs)
            SocketProxyStream(socket, blockingSocketDispatcher)
        } catch (t: Throwable) {
            runCatching { socket.close() }
            throw t
        }
    }

    private suspend fun openRoutedTcpStream(
        sessionId: Long,
        srcPort: Int,
        displayTarget: String,
        dstIp: Int,
        dstHost: String,
        dstPort: Int,
        onAttemptOutcome: (RouteOutcome) -> Unit,
        onUsingProxyNodeChanged: (Boolean) -> Unit
    ): RoutedStreamResult {
        val domain = ProxyTelemetryBus.lookupDomainByIp(dstIp)
        val targetLabel = domain ?: dstHost
        val cacheKey = "$targetLabel:$dstPort"
        val activeSettings = currentSettings
        val activeRules = currentRules

        val rawDecision = RoutingRuleMatcher.evaluate(
            domain = domain,
            ipInt = dstIp,
            rules = activeRules,
            defaultMode = activeSettings.defaultRoutingMode,
            legacyBypassLan = activeSettings.bypassLan,
            port = dstPort
        )

        val bestRule = RoutingRuleMatcher.findBestMatchingRule(domain, dstIp, activeRules, dstPort)
        val hasLockedOrManualRule = bestRule != null &&
            (!bestRule.autoDetected || bestRule.action == RoutingRuleAction.PROXY)
        val canInheritProxy = activeSettings.defaultRoutingMode == DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST &&
            domain != null &&
            !hasLockedOrManualRule

        val inheritedRootDomain = if (canInheritProxy) {
            RoutingRuleMatcher.extractRootDomain(domain)?.takeIf { root ->
                probedProxyRootDomains.containsKey(root) ||
                    RoutingRuleMatcher.hasSameRootDomainProxyRule(domain, activeRules)
            }
        } else {
            null
        }

        val decision = if (inheritedRootDomain != null) {
            RoutingRuleAction.PROXY
        } else {
            rawDecision
        }

        val allowAutoResetFailover = activeSettings.defaultRoutingMode == DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST &&
            !hasLockedOrManualRule

        return when (decision) {
            RoutingRuleAction.DIRECT -> {
                onAttemptOutcome(RouteOutcome.RULE_DIRECT)
                val reason = if (bestRule != null) {
                    val ruleKind = if (bestRule.autoDetected) "自动" else "手动"
                    "命中${ruleKind}规则 [${bestRule.pattern}] · 免探测本地直连"
                } else {
                    "默认策略 (${activeSettings.defaultRoutingMode.label}) · 免探测本地直连"
                }
                ProxyTelemetryBus.log(
                    LogLevel.PROTOCOL,
                    "分流",
                    "#${sessionId} 免探测连接 -> $displayTarget:$dstPort [源端口:$srcPort] | $reason"
                )
                val allowDirectResetFailover = allowAutoResetFailover && bestRule?.autoDetected == true
                val connectTimeout = if (allowDirectResetFailover) LOCAL_PROBE_TIMEOUT_MS else LOCAL_CONNECT_TIMEOUT_MS
                val localAttempt = suspendRunCatching {
                    connectLocalSocket(dstHost, dstPort, connectTimeout)
                }
                val stream = localAttempt.getOrNull()
                if (stream != null) {
                    ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.RULE_DIRECT)
                    RoutedStreamResult(
                        stream = stream,
                        outcome = RouteOutcome.RULE_DIRECT,
                        targetLabel = targetLabel,
                        cacheKey = cacheKey,
                        routeReason = reason,
                        canAutoFailoverOnReset = allowDirectResetFailover
                    )
                } else {
                    val localErr = localAttempt.exceptionOrNull()!!
                    if (allowDirectResetFailover) {
                        tryFailoverOnLocalFailure(
                            sessionId = sessionId,
                            targetLabel = targetLabel,
                            dstHost = dstHost,
                            dstPort = dstPort,
                            cacheKey = cacheKey,
                            localErr = localErr,
                            onUsingProxyNodeChanged = onUsingProxyNodeChanged
                        )
                    } else {
                        throw localErr
                    }
                }
            }
            RoutingRuleAction.PROXY -> {
                onAttemptOutcome(RouteOutcome.RULE_PROXY)
                onUsingProxyNodeChanged(true)
                val reason = when {
                    inheritedRootDomain != null ->
                        "同主域名($inheritedRootDomain)免探测 · 自动走远程转发 (${profile.protocol.displayName})"
                    bestRule != null -> {
                        val ruleKind = if (bestRule.autoDetected) "自动锁定" else "手动"
                        "命中${ruleKind}规则 [${bestRule.pattern}] · 免探测远程转发 (${profile.protocol.displayName})"
                    }
                    else ->
                        "默认策略 (${activeSettings.defaultRoutingMode.label}) · 免探测远程转发 (${profile.protocol.displayName})"
                }
                ProxyTelemetryBus.log(
                    LogLevel.PROTOCOL,
                    "分流",
                    "#${sessionId} 免探测连接 -> $displayTarget:$dstPort [源端口:$srcPort] | $reason"
                )
                if (inheritedRootDomain != null) {
                    persistInheritedProxyRuleIfNeeded(targetLabel, dstPort, inheritedRootDomain)
                }
                val stream = proxyClient.openStream(
                    targetHost = targetLabel,
                    targetPort = dstPort,
                    socketProtector = { protectSocket(it) }
                )
                ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.RULE_PROXY)
                RoutedStreamResult(
                    stream = stream,
                    outcome = RouteOutcome.RULE_PROXY,
                    targetLabel = targetLabel,
                    cacheKey = cacheKey,
                    routeReason = reason,
                    canAutoFailoverOnReset = false
                )
            }
            RoutingRuleAction.AUTO -> {
                val probeRes = openWithAutoProbe(
                    sessionId = sessionId,
                    srcPort = srcPort,
                    displayTarget = displayTarget,
                    domain = domain,
                    targetLabel = targetLabel,
                    dstHost = dstHost,
                    dstPort = dstPort,
                    dstIp = dstIp,
                    hasLockedOrManualRule = hasLockedOrManualRule,
                    onAttemptOutcome = onAttemptOutcome,
                    onUsingProxyNodeChanged = onUsingProxyNodeChanged
                )
                RoutedStreamResult(
                    stream = probeRes.stream,
                    outcome = probeRes.outcome,
                    targetLabel = targetLabel,
                    cacheKey = cacheKey,
                    routeReason = probeRes.routeReason,
                    canAutoFailoverOnReset = probeRes.outcome == RouteOutcome.AUTO_LOCAL ||
                        probeRes.outcome == RouteOutcome.AUTO_FALLBACK_LOCAL,
                    pendingLocalVerification = probeRes.pendingLocalVerification,
                    pendingLocalDetail = probeRes.pendingLocalDetail,
                    pendingRemoteVerification = probeRes.pendingRemoteVerification,
                    pendingRemoteNote = probeRes.pendingRemoteNote
                )
            }
        }
    }

    private fun persistInheritedProxyRuleIfNeeded(
        targetLabel: String,
        dstPort: Int,
        rootDomain: String
    ) {
        val ruleKey = "${targetLabel.trim().lowercase()}:$dstPort"
        if (pendingInheritedProxyKeys.add(ruleKey)) {
            ProxyTelemetryBus.log(
                LogLevel.PROTOCOL,
                "分流探测",
                "同域名免测锁定: $ruleKey (关联主域名 $rootDomain) -> 自动升级强制远程转发规则"
            )
            persistAutoRule(
                ruleKey,
                RoutingRuleAction.PROXY,
                "同域名($rootDomain)已走远程 · 免测锁定强制远程转发"
            )
        }
    }

    private fun probeDecisionLabel(decision: ProbeDecision): String = when (decision) {
        ProbeDecision.LOCAL_DIRECT -> "本地直连"
        ProbeDecision.REMOTE_PROXY -> "远程转发 (${profile.protocol.displayName})"
        ProbeDecision.BOTH_FAILED_LOCAL -> "回落本地直连"
    }

    private suspend fun openWithAutoProbe(
        sessionId: Long,
        srcPort: Int,
        displayTarget: String,
        domain: String?,
        targetLabel: String,
        dstHost: String,
        dstPort: Int,
        dstIp: Int,
        hasLockedOrManualRule: Boolean,
        onAttemptOutcome: (RouteOutcome) -> Unit,
        onUsingProxyNodeChanged: (Boolean) -> Unit
    ): ProbeOpenResult {
        val latestEpoch = ProxyTelemetryBus.probeCacheEpoch.get()
        if (seenCacheEpoch.getAndSet(latestEpoch) != latestEpoch) {
            probeCache.clear()
            pendingInheritedProxyKeys.clear()
        }

        val cacheKey = "$targetLabel:$dstPort"
        val existingCached = probeCache[cacheKey]
        if (existingCached != null) {
            ProxyTelemetryBus.log(
                LogLevel.PROTOCOL,
                "分流探测",
                "#${sessionId} 非首次探测 -> $displayTarget:$dstPort [源端口:$srcPort] | 命中探测缓存 (${probeDecisionLabel(existingCached)})，免重测直接连接"
            )
            return openUsingCachedDecision(
                decision = existingCached,
                targetLabel = targetLabel,
                dstHost = dstHost,
                dstPort = dstPort,
                onAttemptOutcome = onAttemptOutcome,
                onUsingProxyNodeChanged = onUsingProxyNodeChanged,
                fromConcurrentReuse = false
            )
        }

        val existingInflight = inflightProbes[cacheKey]
        if (existingInflight != null) {
            ProxyTelemetryBus.log(
                LogLevel.INFO,
                "分流探测",
                "#${sessionId} 非首次探测 -> $displayTarget:$dstPort [源端口:$srcPort] | 存在同目标并发探测，等待复用结果"
            )
            val decided = existingInflight.await()
            ProxyTelemetryBus.log(
                LogLevel.PROTOCOL,
                "分流探测",
                "#${sessionId} 非首次探测复用 -> $displayTarget:$dstPort [源端口:$srcPort] | 复用探测结果: ${probeDecisionLabel(decided)}"
            )
            return openUsingCachedDecision(
                decision = decided,
                targetLabel = targetLabel,
                dstHost = dstHost,
                dstPort = dstPort,
                onAttemptOutcome = onAttemptOutcome,
                onUsingProxyNodeChanged = onUsingProxyNodeChanged,
                fromConcurrentReuse = true
            )
        }

        val myDeferred = CompletableDeferred<ProbeDecision>()
        val racer = inflightProbes.putIfAbsent(cacheKey, myDeferred)
        if (racer != null) {
            ProxyTelemetryBus.log(
                LogLevel.INFO,
                "分流探测",
                "#${sessionId} 非首次探测 -> $displayTarget:$dstPort [源端口:$srcPort] | 存在同目标并发探测，等待复用结果"
            )
            val decided = racer.await()
            ProxyTelemetryBus.log(
                LogLevel.PROTOCOL,
                "分流探测",
                "#${sessionId} 非首次探测复用 -> $displayTarget:$dstPort [源端口:$srcPort] | 复用探测结果: ${probeDecisionLabel(decided)}"
            )
            return openUsingCachedDecision(
                decision = decided,
                targetLabel = targetLabel,
                dstHost = dstHost,
                dstPort = dstPort,
                onAttemptOutcome = onAttemptOutcome,
                onUsingProxyNodeChanged = onUsingProxyNodeChanged,
                fromConcurrentReuse = true
            )
        }

        try {
            // Re-check same-domain proxy inheritance inside probe lock in case a sibling subdomain resolved right before us
            val lateInheritedRoot = if (
                currentSettings.defaultRoutingMode == DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST &&
                domain != null &&
                !hasLockedOrManualRule
            ) {
                RoutingRuleMatcher.extractRootDomain(domain)?.takeIf { root ->
                    probedProxyRootDomains.containsKey(root) ||
                        RoutingRuleMatcher.hasSameRootDomainProxyRule(domain, currentRules)
                }
            } else {
                null
            }
            if (lateInheritedRoot != null) {
                onAttemptOutcome(RouteOutcome.RULE_PROXY)
                onUsingProxyNodeChanged(true)
                ProxyTelemetryBus.log(
                    LogLevel.PROTOCOL,
                    "分流探测",
                    "#${sessionId} 免探测连接 -> $displayTarget:$dstPort [源端口:$srcPort] | 并发期间同主域名($lateInheritedRoot)已锁定远程，免测走远程转发 (${profile.protocol.displayName})"
                )
                val stream = proxyClient.openStream(
                    targetHost = targetLabel,
                    targetPort = dstPort,
                    socketProtector = { protectSocket(it) }
                )
                probeCache[cacheKey] = ProbeDecision.REMOTE_PROXY
                myDeferred.complete(ProbeDecision.REMOTE_PROXY)
                ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.RULE_PROXY)
                persistInheritedProxyRuleIfNeeded(targetLabel, dstPort, lateInheritedRoot)
                return ProbeOpenResult(
                    stream = stream,
                    outcome = RouteOutcome.RULE_PROXY,
                    routeReason = "同主域名($lateInheritedRoot)免探测 · 自动走远程转发"
                )
            }

            onAttemptOutcome(RouteOutcome.AUTO_LOCAL)
            ProxyTelemetryBus.log(
                LogLevel.INFO,
                "分流探测",
                "#${sessionId} 首次连接探测 -> $displayTarget:$dstPort [源端口:$srcPort] | 开始 TCP 端口可达性探测"
            )

            // Step 1: First-time connection tests TCP port reachability only;
            // formal access validation decides whether live traffic succeeds locally.
            val localProbe = probeLocalTarget(dstHost, dstPort)
            if (localProbe is LocalProbeOutcome.Reachable) {
                val localStream = localProbe.stream
                    ?: connectLocalSocket(dstHost, dstPort, LOCAL_PROBE_TIMEOUT_MS)
                myDeferred.complete(ProbeDecision.LOCAL_DIRECT)
                ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.AUTO_LOCAL)
                ProxyTelemetryBus.log(
                    LogLevel.INFO,
                    "分流探测",
                    "#${sessionId} 首次探测结果 -> $displayTarget:$dstPort | 本地${localProbe.detail}，先走本地直连（待正式访问验证）"
                )
                return ProbeOpenResult(
                    stream = localStream,
                    outcome = RouteOutcome.AUTO_LOCAL,
                    routeReason = "首次探测本地${localProbe.detail}，先走本地直连",
                    pendingLocalVerification = true,
                    pendingLocalDetail = localProbe.detail
                )
            }

            val localReason = (localProbe as LocalProbeOutcome.Unreachable).reason
            onAttemptOutcome(RouteOutcome.AUTO_PROXY)
            onUsingProxyNodeChanged(true)
            ProxyTelemetryBus.log(
                LogLevel.INFO,
                "分流探测",
                "#${sessionId} 本地端口不可达 -> $displayTarget:$dstPort | 原因: $localReason -> 尝试远程节点 (${profile.protocol.displayName} ${profile.endpoint})"
            )

            // Step 2: Port unreachable -> try remote proxy server (prefer domain name so server resolves cleanly)
            val remoteAttempt = suspendRunCatching {
                proxyClient.openStream(
                    targetHost = targetLabel,
                    targetPort = dstPort,
                    socketProtector = { protectSocket(it) }
                )
            }
            val remoteStream = remoteAttempt.getOrNull()
            if (remoteStream != null) {
                myDeferred.complete(ProbeDecision.REMOTE_PROXY)
                ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.AUTO_PROXY)
                ProxyTelemetryBus.log(
                    LogLevel.INFO,
                    "分流探测",
                    "#${sessionId} 首次探测结果 -> $displayTarget:$dstPort | $localReason，已建立远程转发通道（待远程访问验证成功后锁定规则）"
                )
                return ProbeOpenResult(
                    stream = remoteStream,
                    outcome = RouteOutcome.AUTO_PROXY,
                    routeReason = "首次探测本地不可达 ($localReason)，尝试远程转发验证",
                    pendingRemoteVerification = true,
                    pendingRemoteNote = "首次探测本地不可达($localReason)"
                )
            }

            onUsingProxyNodeChanged(false)
            // Step 3: Both unreachable -> ensure no PROXY lock is kept and revert auto rule to AUTO so next attempt still probes local first
            probeCache.remove(cacheKey)
            persistAutoRule(
                cacheKey,
                RoutingRuleAction.AUTO,
                "本地($localReason)与服务端均不可达，下次仍先走本地探测"
            )
            onAttemptOutcome(RouteOutcome.AUTO_FALLBACK_LOCAL)
            myDeferred.complete(ProbeDecision.BOTH_FAILED_LOCAL)
            ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.AUTO_FALLBACK_LOCAL)
            ProxyTelemetryBus.log(
                LogLevel.WARN,
                "分流探测",
                "#${sessionId} 首次探测失败 -> $displayTarget:$dstPort | $localReason 且服务端(${profile.endpoint})不可达，未锁定远程规则（下次访问仍先走本地探测）"
            )
            val err = remoteAttempt.exceptionOrNull()
            throw IllegalStateException("本地($localReason)与服务端均不可达 ($targetLabel:$dstPort): ${err?.message}")
        } catch (t: Throwable) {
            if (!myDeferred.isCompleted) {
                myDeferred.complete(ProbeDecision.BOTH_FAILED_LOCAL)
            }
            throw t
        } finally {
            inflightProbes.remove(cacheKey, myDeferred)
        }
    }

    private suspend fun probeLocalTarget(
        dstHost: String,
        dstPort: Int
    ): LocalProbeOutcome {
        return suspendRunCatching {
            val stream = connectLocalSocket(dstHost, dstPort, LOCAL_PROBE_TIMEOUT_MS)
            LocalProbeOutcome.Reachable("端口可达", stream)
        }.getOrElse { err ->
            LocalProbeOutcome.Unreachable(describeProbeException(err))
        }
    }

    private fun describeProbeException(t: Throwable): String {
        val root = generateSequence(t) { it.cause }.lastOrNull() ?: t
        return when {
            LocalProbeEvaluator.isConnectionResetThrowable(t) -> "本地连接被重置 (Connection reset)"
            t is SocketTimeoutException || root is SocketTimeoutException -> "本地端口连接超时"
            t is ConnectException || root is ConnectException -> "本地端口拒绝连接"
            t is NoRouteToHostException || root is NoRouteToHostException -> "本地网络/网关不可达"
            else -> "本地端口不可达 (${root.message ?: t.javaClass.simpleName})"
        }
    }

    private fun markRemoteProxyLocked(targetLabel: String, cacheKey: String) {
        probeCache[cacheKey] = ProbeDecision.REMOTE_PROXY
        RoutingRuleMatcher.extractRootDomain(targetLabel)?.let { root ->
            probedProxyRootDomains[root] = true
            probeCache.keys.removeIf { cachedKey ->
                cachedKey != cacheKey && RoutingRuleMatcher.extractRootDomainFromPattern(cachedKey) == root
            }
        }
        pendingInheritedProxyKeys.add(cacheKey.lowercase())
    }

    private fun persistAutoRule(pattern: String, action: RoutingRuleAction, note: String) {
        val callback = onAutoRouteResolved ?: return
        engineScope.launch {
            runCatching { callback(pattern, action, note) }
        }
    }

    private fun confirmLocalDirectVerified(
        sessionId: Long,
        cacheKey: String,
        detail: String
    ) {
        if (probeCache[cacheKey] == ProbeDecision.REMOTE_PROXY) {
            return
        }
        if (probeCache.putIfAbsent(cacheKey, ProbeDecision.LOCAL_DIRECT) != null) {
            return
        }
        val note = if (detail.isNotBlank()) "正式访问本地直连正常 ($detail)" else "正式访问本地直连正常"
        ProxyTelemetryBus.log(
            LogLevel.PROTOCOL,
            "分流探测",
            "#${sessionId} 正式访问本地直连成功 -> $cacheKey | 已记录本地直连规则"
        )
        persistAutoRule(cacheKey, RoutingRuleAction.DIRECT, note)
    }

    private fun confirmRemoteProxyLocked(
        sessionId: Long,
        targetLabel: String,
        cacheKey: String,
        reasonNote: String
    ) {
        val alreadyLocked = probeCache[cacheKey] == ProbeDecision.REMOTE_PROXY
        markRemoteProxyLocked(targetLabel, cacheKey)
        if (alreadyLocked) {
            return
        }
        val detail = reasonNote.ifBlank { "远程转发验证通过" }
        ProxyTelemetryBus.log(
            LogLevel.PROTOCOL,
            "分流探测",
            "#${sessionId} 远程转发访问成功 -> $cacheKey | $detail，已锁定强制远程转发（再次访问不再重测）"
        )
        persistAutoRule(
            cacheKey,
            RoutingRuleAction.PROXY,
            "$detail · 已锁定强制远程转发"
        )
    }

    private fun handlePendingRemoteVerificationFailed(
        sessionId: Long,
        cacheKey: String,
        remoteReason: String
    ) {
        if (probeCache[cacheKey] == ProbeDecision.REMOTE_PROXY) {
            return
        }
        probeCache.remove(cacheKey)
        persistAutoRule(
            cacheKey,
            RoutingRuleAction.AUTO,
            "本地与远程转发均无法访问($remoteReason)，下次仍先走本地探测"
        )
        ProxyTelemetryBus.log(
            LogLevel.WARN,
            "分流探测",
            "#${sessionId} 远程转发同样无法访问 ($remoteReason) -> $cacheKey 未锁定远程规则，下次访问仍先走本地探测"
        )
    }

    private suspend fun tryFailoverOnLocalFailure(
        sessionId: Long,
        targetLabel: String,
        dstHost: String,
        dstPort: Int,
        cacheKey: String,
        localErr: Throwable,
        onUsingProxyNodeChanged: (Boolean) -> Unit
    ): RoutedStreamResult {
        probeCache.remove(cacheKey)
        val failReason = describeProbeException(localErr)
        onUsingProxyNodeChanged(true)
        val remoteAttempt = suspendRunCatching {
            proxyClient.openStream(
                targetHost = targetLabel,
                targetPort = dstPort,
                socketProtector = { protectSocket(it) }
            )
        }
        val remoteStream = remoteAttempt.getOrNull()
        if (remoteStream != null) {
            persistAutoRule(
                cacheKey,
                RoutingRuleAction.AUTO,
                "正式访问本地异常($failReason)，待远程转发验证"
            )
            ProxyTelemetryBus.log(
                LogLevel.INFO,
                "分流探测",
                "#${sessionId} 正式访问本地异常 ($failReason) -> $cacheKey 已建立远程转发通道（待远程访问验证成功后锁定规则）"
            )
            ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.AUTO_PROXY)
            return RoutedStreamResult(
                stream = remoteStream,
                outcome = RouteOutcome.AUTO_PROXY,
                targetLabel = targetLabel,
                cacheKey = cacheKey,
                routeReason = "正式访问本地不可达($failReason)，已临时转远程转发验证",
                canAutoFailoverOnReset = false,
                pendingRemoteVerification = true,
                pendingRemoteNote = "正式访问本地不可达($failReason)"
            )
        } else {
            onUsingProxyNodeChanged(false)
            ProxyTelemetryBus.log(
                LogLevel.WARN,
                "分流探测",
                "#${sessionId} 正式访问本地异常 ($failReason)，尝试切换远程转发(${profile.endpoint})失败: ${remoteAttempt.exceptionOrNull()?.message}，下次仍先走本地探测"
            )
            persistAutoRule(
                cacheKey,
                RoutingRuleAction.AUTO,
                "正式访问异常($failReason)且服务端暂不可达，下次仍先走本地探测"
            )
            throw localErr
        }
    }

    private suspend fun openUsingCachedDecision(
        decision: ProbeDecision,
        targetLabel: String,
        dstHost: String,
        dstPort: Int,
        onAttemptOutcome: (RouteOutcome) -> Unit,
        onUsingProxyNodeChanged: (Boolean) -> Unit,
        fromConcurrentReuse: Boolean
    ): ProbeOpenResult {
        val prefix = if (fromConcurrentReuse) "非首次探测 · 复用并发探测" else "非首次探测 · 命中探测缓存"
        return when (decision) {
            ProbeDecision.LOCAL_DIRECT -> {
                onAttemptOutcome(RouteOutcome.AUTO_LOCAL)
                val cacheKey = "$targetLabel:$dstPort"
                val alreadyVerified = probeCache[cacheKey] == ProbeDecision.LOCAL_DIRECT
                val localAttempt = suspendRunCatching {
                    connectLocalSocket(
                        dstHost,
                        dstPort,
                        if (alreadyVerified) LOCAL_CONNECT_TIMEOUT_MS else LOCAL_PROBE_TIMEOUT_MS
                    )
                }
                val stream = localAttempt.getOrNull()
                if (stream != null) {
                    ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.AUTO_LOCAL)
                    ProbeOpenResult(
                        stream = stream,
                        outcome = RouteOutcome.AUTO_LOCAL,
                        routeReason = if (alreadyVerified) {
                            "$prefix · 免探测本地直连"
                        } else {
                            "$prefix · 先走本地直连"
                        },
                        pendingLocalVerification = !alreadyVerified,
                        pendingLocalDetail = if (alreadyVerified) "" else "端口可达"
                    )
                } else {
                    val localErr = localAttempt.exceptionOrNull()!!
                    val failReason = describeProbeException(localErr)
                    val cacheKey = "$targetLabel:$dstPort"
                    probeCache.remove(cacheKey)
                    onUsingProxyNodeChanged(true)
                    val remoteAttempt = suspendRunCatching {
                        proxyClient.openStream(
                            targetHost = targetLabel,
                            targetPort = dstPort,
                            socketProtector = { protectSocket(it) }
                        )
                    }
                    val remoteStream = remoteAttempt.getOrNull()
                    if (remoteStream != null) {
                        onAttemptOutcome(RouteOutcome.AUTO_PROXY)
                        persistAutoRule(
                            cacheKey,
                            RoutingRuleAction.AUTO,
                            "正式访问本地异常($failReason)，待远程转发验证"
                        )
                        ProxyTelemetryBus.log(
                            LogLevel.INFO,
                            "分流探测",
                            "正式访问本地异常 ($failReason) -> $cacheKey 已建立远程转发通道（待远程访问验证成功后锁定规则）"
                        )
                        ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.AUTO_PROXY)
                        ProbeOpenResult(
                            stream = remoteStream,
                            outcome = RouteOutcome.AUTO_PROXY,
                            routeReason = "正式访问本地不可达($failReason)，已临时转远程转发验证",
                            pendingRemoteVerification = true,
                            pendingRemoteNote = "正式访问本地不可达($failReason)"
                        )
                    } else {
                        onUsingProxyNodeChanged(false)
                        persistAutoRule(
                            cacheKey,
                            RoutingRuleAction.AUTO,
                            "正式访问异常($failReason)且服务端暂不可达，下次仍先走本地探测"
                        )
                        throw localErr
                    }
                }
            }
            ProbeDecision.REMOTE_PROXY -> {
                onAttemptOutcome(RouteOutcome.AUTO_PROXY)
                onUsingProxyNodeChanged(true)
                val cacheKey = "$targetLabel:$dstPort"
                val alreadyVerified = probeCache[cacheKey] == ProbeDecision.REMOTE_PROXY
                val stream = suspendRunCatching {
                    proxyClient.openStream(
                        targetHost = targetLabel,
                        targetPort = dstPort,
                        socketProtector = { protectSocket(it) }
                    )
                }.getOrElse { err ->
                    onUsingProxyNodeChanged(false)
                    if (!alreadyVerified) {
                        probeCache.remove(cacheKey)
                        persistAutoRule(
                            cacheKey,
                            RoutingRuleAction.AUTO,
                            "远程转发通道建连失败，下次仍先走本地探测"
                        )
                    }
                    throw err
                }
                ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.AUTO_PROXY)
                ProbeOpenResult(
                    stream = stream,
                    outcome = RouteOutcome.AUTO_PROXY,
                    routeReason = if (alreadyVerified) {
                        "$prefix · 免探测远程转发"
                    } else {
                        "$prefix · 尝试远程转发（待验证）"
                    },
                    pendingRemoteVerification = !alreadyVerified,
                    pendingRemoteNote = if (alreadyVerified) "" else "并发远程转发验证"
                )
            }
            ProbeDecision.BOTH_FAILED_LOCAL -> {
                onAttemptOutcome(RouteOutcome.AUTO_FALLBACK_LOCAL)
                val stream = connectLocalSocket(dstHost, dstPort, LOCAL_PROBE_TIMEOUT_MS)
                ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.AUTO_FALLBACK_LOCAL)
                ProbeOpenResult(
                    stream = stream,
                    outcome = RouteOutcome.AUTO_FALLBACK_LOCAL,
                    routeReason = "$prefix · 回落本地直连"
                )
            }
        }
    }

    private suspend fun queryDnsOverProxyTcp(dnsIp: String, query: ByteArray): ByteArray? {
        val stream = proxyClient.openStream(
            targetHost = dnsIp,
            targetPort = 53,
            socketProtector = { protectSocket(it) }
        )
        return stream.use { s ->
            s.setReadTimeoutMs(5000)
            val frame = ByteArray(2 + query.size)
            frame[0] = ((query.size ushr 8) and 0xFF).toByte()
            frame[1] = (query.size and 0xFF).toByte()
            System.arraycopy(query, 0, frame, 2, query.size)
            s.writeSuspending(frame)

            val lenBytes = readExactFromStream(s, 2)
            val respLen = ((lenBytes[0].toInt() and 0xFF) shl 8) or (lenBytes[1].toInt() and 0xFF)
            if (respLen <= 0 || respLen > 4096) return null
            readExactFromStream(s, respLen)
        }
    }

    private suspend fun readExactFromStream(stream: ProxyStream, count: Int): ByteArray {
        val result = ByteArray(count)
        var offset = 0
        while (offset < count) {
            val chunk = ByteArray(count - offset)
            val read = stream.readSuspending(chunk)
            if (read < 0) throw EOFException("Unexpected EOF reading DNS over proxy stream")
            System.arraycopy(chunk, 0, result, offset, read)
            offset += read
        }
        return result
    }

    private suspend fun queryDnsDirectUdp(dnsIp: String, query: ByteArray): ByteArray? =
        withContext(blockingSocketDispatcher) {
            val socket = DatagramSocket()
            socket.use { ds ->
                if (!protectDatagram(ds)) return@withContext null
                ds.soTimeout = 2000
                val addr = InetAddress.getByName(dnsIp)
                ds.send(DatagramPacket(query, query.size, addr, 53))
                val recvBuf = ByteArray(1500)
                val resp = DatagramPacket(recvBuf, recvBuf.size)
                ds.receive(resp)
                recvBuf.copyOfRange(0, resp.length)
            }
        }

    private fun sendRst(
        srcIp: Int,
        dstIp: Int,
        srcPort: Int,
        dstPort: Int,
        seqNum: Long,
        ackNum: Long
    ) {
        val rst = IpPacketCodec.buildTcpPacket(
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            seqNum = seqNum,
            ackNum = ackNum,
            flags = IpPacketCodec.TCP_RST or IpPacketCodec.TCP_ACK,
            windowSize = 0,
            ipId = nextIpId()
        )
        sendToTun(rst)
    }

    private fun nextIpId(): Int = ipIdGenerator.getAndIncrement() and 0xFFFF

    private inline fun <T> suspendRunCatching(block: () -> T): Result<T> {
        return try {
            Result.success(block())
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    private fun formatByteCount(bytes: Long): String = when {
        bytes < 1024L -> "${bytes}B"
        bytes < 1024L * 1024L -> String.format(Locale.US, "%.1fKB", bytes / 1024.0)
        else -> String.format(Locale.US, "%.2fMB", bytes / (1024.0 * 1024.0))
    }

    private fun formatElapsedMs(ms: Long): String = when {
        ms < 1000L -> "${ms}ms"
        ms < 60_000L -> String.format(Locale.US, "%.2fs", ms / 1000.0)
        else -> "${ms / 60_000L}m${(ms % 60_000L) / 1000L}s"
    }

    private inner class TcpFlowSession(
        private val key: FlowKey,
        initialClientSeq: Long
    ) {
        private val sessionId = sessionIdGenerator.getAndIncrement()
        private val startedAtMs = System.currentTimeMillis()
        private val dstHost = IpPacketCodec.ipIntToString(key.dstIp)
        private val initialDomain = ProxyTelemetryBus.lookupDomainByIp(key.dstIp)
        private val displayTarget = initialDomain?.let { "$it ($dstHost)" } ?: dstHost

        private val clientNextSeq = AtomicLong((initialClientSeq + 1L) and 0xFFFFFFFFL)
        private val serverSeq = AtomicLong((System.nanoTime() and 0x7FFFFFFFL))
        private val established = AtomicBoolean(false)
        private val appSentFin = AtomicBoolean(false)
        private val usesProxyNode = AtomicBoolean(false)
        private val sessionBytesUp = AtomicLong(0L)
        private val sessionBytesDown = AtomicLong(0L)
        val isClosed = AtomicBoolean(false)
        val lastActiveMs = AtomicLong(startedAtMs)

        fun isUsingProxyNode(): Boolean = usesProxyNode.get()

        @Volatile
        private var currentOutcomeLabel: String = "待决策"

        private val outboundToProxy = Channel<ByteArray>(capacity = 512)
        private var upstreamStream: ProxyStream? = null
        private var sessionJob: Job? = null

        private val maxSegmentPayload = (tunMtu - 40).coerceIn(512, 1380)

        fun start() {
            ProxyTelemetryBus.onTcpSessionOpened()

            sessionJob = engineScope.launch {
                var disconnectReason = "连接关闭"
                var disconnectError = false
                try {
                    val routed = openRoutedTcpStream(
                        sessionId = sessionId,
                        srcPort = key.srcPort,
                        displayTarget = displayTarget,
                        dstIp = key.dstIp,
                        dstHost = dstHost,
                        dstPort = key.dstPort,
                        onAttemptOutcome = { currentOutcomeLabel = it.label },
                        onUsingProxyNodeChanged = { usesProxyNode.set(it) }
                    )

                    if (isClosed.get()) {
                        runCatching { routed.stream.close() }
                        return@launch
                    }

                    var activeStream = routed.stream
                    var activeOutcome = routed.outcome
                    var allowFailover = routed.canAutoFailoverOnReset
                    val pendingLocalVerification = AtomicBoolean(routed.pendingLocalVerification)
                    val pendingRemoteVerification = AtomicBoolean(routed.pendingRemoteVerification)
                    val pendingRemoteNote = AtomicReference(routed.pendingRemoteNote)
                    currentOutcomeLabel = activeOutcome.label
                    upstreamStream = activeStream
                    established.set(true)

                    val synAck = IpPacketCodec.buildTcpPacket(
                        srcIp = key.dstIp,
                        dstIp = key.srcIp,
                        srcPort = key.dstPort,
                        dstPort = key.srcPort,
                        seqNum = serverSeq.getAndIncrement() and 0xFFFFFFFFL,
                        ackNum = clientNextSeq.get(),
                        flags = IpPacketCodec.TCP_SYN or IpPacketCodec.TCP_ACK,
                        windowSize = 65535,
                        ipId = nextIpId()
                    )
                    sendToTun(synAck)

                    ProxyTelemetryBus.log(
                        LogLevel.PROTOCOL,
                        activeOutcome.label,
                        "#${sessionId} 建立连接 -> $displayTarget:${key.dstPort} [源端口:${key.srcPort}] | 依据: ${routed.routeReason}"
                    )

                    val upstreamBytesRead = AtomicLong(0L)
                    val clientBytesSent = AtomicLong(0L)
                    val initialClientChunks = ArrayList<ByteArray>()
                    var bufferedClientBytes = 0
                    var replayOverflowed = false

                    while (!isClosed.get()) {
                        val writeFailure = AtomicReference<Throwable?>(null)
                        val readFailure = AtomicReference<Throwable?>(null)
                        val firstClientWriteSignal = CompletableDeferred<Boolean>()
                        val firstResponseTimedOut = AtomicBoolean(false)
                        val timedOutAfterMs = AtomicLong(LOCAL_FIRST_RESPONSE_TIMEOUT_MS)

                        coroutineScope {
                            val watchdogJob = if (allowFailover && upstreamBytesRead.get() == 0L) {
                                launch {
                                    val isTlsHandshake = firstClientWriteSignal.await()
                                    val waitMs = if (isTlsHandshake || LocalProbeEvaluator.isHttpsPort(key.dstPort)) {
                                        LOCAL_TLS_FIRST_RESPONSE_TIMEOUT_MS
                                    } else {
                                        LOCAL_FIRST_RESPONSE_TIMEOUT_MS
                                    }
                                    timedOutAfterMs.set(waitMs)
                                    delay(waitMs)
                                    if (allowFailover && upstreamBytesRead.get() == 0L && !isClosed.get() && !appSentFin.get()) {
                                        firstResponseTimedOut.set(true)
                                        runCatching { activeStream.close() }
                                    }
                                }
                            } else {
                                null
                            }

                            val writerJob = launch {
                                try {
                                    for (chunk in outboundToProxy) {
                                        if (isClosed.get()) break
                                        if (allowFailover && upstreamBytesRead.get() == 0L && !replayOverflowed) {
                                            if (bufferedClientBytes + chunk.size <= MAX_REPLAY_BUFFER_BYTES) {
                                                initialClientChunks.add(chunk)
                                                bufferedClientBytes += chunk.size
                                            } else {
                                                replayOverflowed = true
                                                initialClientChunks.clear()
                                            }
                                        }
                                        activeStream.writeSuspending(chunk)
                                        clientBytesSent.addAndGet(chunk.size.toLong())
                                        if (!firstClientWriteSignal.isCompleted) {
                                            val isTlsClientHello = chunk.size >= 3 &&
                                                chunk[0] == 0x16.toByte() &&
                                                chunk[1] == 0x03.toByte()
                                            firstClientWriteSignal.complete(isTlsClientHello)
                                        }
                                        sessionBytesUp.addAndGet(chunk.size.toLong())
                                        ProxyTelemetryBus.addBytesUp(chunk.size.toLong())
                                        lastActiveMs.set(System.currentTimeMillis())
                                    }
                                    if (appSentFin.get() && !isClosed.get()) {
                                        activeStream.shutdownOutput()
                                    }
                                } catch (ce: CancellationException) {
                                    throw ce
                                } catch (t: Throwable) {
                                    writeFailure.compareAndSet(null, t)
                                    // Broken/closed socket on write; close stream so readerJob exits cleanly
                                    runCatching { activeStream.close() }
                                }
                            }

                            val readerJob = launch {
                                val readBuf = ByteArray(maxSegmentPayload)
                                try {
                                    while (isActive && !isClosed.get()) {
                                        val read = activeStream.readSuspending(readBuf)
                                        if (read < 0) break
                                        if (read == 0) continue

                                        val payload = readBuf.copyOfRange(0, read)
                                        if ((allowFailover || pendingRemoteVerification.get()) &&
                                            upstreamBytesRead.get() == 0L &&
                                            LocalProbeEvaluator.isHttpPort(key.dstPort)
                                        ) {
                                            val unreachableHttp = LocalProbeEvaluator.describeUnreachableHttpResponse(payload)
                                            if (unreachableHttp != null) {
                                                if (allowFailover) {
                                                    throw LocalHttpUnreachableException(unreachableHttp)
                                                } else {
                                                    throw RemoteHttpUnreachableException(unreachableHttp)
                                                }
                                            }
                                        }

                                        watchdogJob?.cancel()
                                        if (upstreamBytesRead.get() == 0L) {
                                            if (allowFailover &&
                                                pendingLocalVerification.compareAndSet(true, false)
                                            ) {
                                                confirmLocalDirectVerified(
                                                    sessionId = sessionId,
                                                    cacheKey = routed.cacheKey,
                                                    detail = routed.pendingLocalDetail
                                                )
                                            }
                                            if (pendingRemoteVerification.compareAndSet(true, false)) {
                                                confirmRemoteProxyLocked(
                                                    sessionId = sessionId,
                                                    targetLabel = routed.targetLabel,
                                                    cacheKey = routed.cacheKey,
                                                    reasonNote = pendingRemoteNote.get()
                                                )
                                            }
                                        }
                                        upstreamBytesRead.addAndGet(read.toLong())
                                        sessionBytesDown.addAndGet(read.toLong())
                                        lastActiveMs.set(System.currentTimeMillis())
                                        ProxyTelemetryBus.addBytesDown(read.toLong())

                                        val seq = serverSeq.getAndAdd(read.toLong()) and 0xFFFFFFFFL
                                        val dataPkt = IpPacketCodec.buildTcpPacket(
                                            srcIp = key.dstIp,
                                            dstIp = key.srcIp,
                                            srcPort = key.dstPort,
                                            dstPort = key.srcPort,
                                            seqNum = seq,
                                            ackNum = clientNextSeq.get(),
                                            flags = IpPacketCodec.TCP_PSH or IpPacketCodec.TCP_ACK,
                                            windowSize = 65535,
                                            payload = payload,
                                            ipId = nextIpId()
                                        )
                                        sendToTun(dataPkt)
                                    }
                                } catch (ce: CancellationException) {
                                    throw ce
                                } catch (t: Throwable) {
                                    if (!isClosed.get()) {
                                        readFailure.set(t)
                                    }
                                }
                            }

                            readerJob.join()
                            watchdogJob?.cancel()
                            if (allowFailover && upstreamBytesRead.get() == 0L && !isClosed.get()) {
                                runCatching { activeStream.close() }
                            }
                            writerJob.cancel()
                            writerJob.join()
                        }

                        val failure = writeFailure.get() ?: readFailure.get()
                        val earlyLocalFailureReason: String? = if (
                            allowFailover &&
                            upstreamBytesRead.get() == 0L &&
                            !isClosed.get()
                        ) {
                            when {
                                firstResponseTimedOut.get() ->
                                    "本地等待首包响应超时 (${formatElapsedMs(timedOutAfterMs.get())})"
                                failure is LocalHttpUnreachableException ->
                                    failure.message ?: "本地返回异常 HTTP 状态"
                                failure != null && LocalProbeEvaluator.isConnectionResetThrowable(failure) ->
                                    "本地连接被重置 (${failure.message ?: "Connection reset"})"
                                failure != null ->
                                    "本地访问异常 (${failure.message ?: failure.javaClass.simpleName})"
                                clientBytesSent.get() > 0L && !appSentFin.get() ->
                                    "本地无有效响应即断开 (EOF)"
                                else -> null
                            }
                        } else {
                            null
                        }

                        if (earlyLocalFailureReason != null) {
                            allowFailover = false
                            pendingLocalVerification.set(false)
                            runCatching { activeStream.close() }
                            probeCache.remove(routed.cacheKey)
                            usesProxyNode.set(true)

                            val remoteAttempt = suspendRunCatching {
                                proxyClient.openStream(
                                    targetHost = routed.targetLabel,
                                    targetPort = key.dstPort,
                                    socketProtector = { protectSocket(it) }
                                )
                            }
                            val remoteStream = remoteAttempt.getOrNull()
                            if (remoteStream != null) {
                                persistAutoRule(
                                    routed.cacheKey,
                                    RoutingRuleAction.AUTO,
                                    "正式访问本地异常($earlyLocalFailureReason)，待远程转发验证"
                                )
                                if (!replayOverflowed) {
                                    activeStream = remoteStream
                                    upstreamStream = remoteStream
                                    activeOutcome = RouteOutcome.AUTO_PROXY
                                    currentOutcomeLabel = activeOutcome.label
                                    pendingRemoteNote.set("正式访问本地不可达($earlyLocalFailureReason)")

                                    val replayAttempt = runCatching {
                                        for (chunk in initialClientChunks) {
                                            remoteStream.writeSuspending(chunk)
                                        }
                                    }
                                    if (replayAttempt.isFailure) {
                                        val replayErr = replayAttempt.exceptionOrNull()!!
                                        runCatching { remoteStream.close() }
                                        handlePendingRemoteVerificationFailed(
                                            sessionId = sessionId,
                                            cacheKey = routed.cacheKey,
                                            remoteReason = "重放首包到远程通道异常 (${replayErr.message ?: replayErr.javaClass.simpleName})"
                                        )
                                        throw replayErr
                                    }

                                    initialClientChunks.clear()
                                    pendingRemoteVerification.set(true)
                                    ProxyTelemetryBus.recordRouteEvent(
                                        routed.targetLabel,
                                        dstHost,
                                        key.dstPort,
                                        RouteOutcome.AUTO_PROXY
                                    )
                                    ProxyTelemetryBus.log(
                                        LogLevel.INFO,
                                        activeOutcome.label,
                                        "#${sessionId} 切换远程重连 -> $displayTarget:${key.dstPort} | 原因: $earlyLocalFailureReason，已临时转远程转发（待验证成功后锁定规则）"
                                    )
                                    continue
                                } else {
                                    runCatching { remoteStream.close() }
                                    persistAutoRule(
                                        routed.cacheKey,
                                        RoutingRuleAction.AUTO,
                                        "正式访问异常($earlyLocalFailureReason)且首包缓存超限，未锁定远程规则"
                                    )
                                    throw failure ?: IllegalStateException("正式访问本地不可达($earlyLocalFailureReason)，首包缓存超限请重试")
                                }
                            } else {
                                ProxyTelemetryBus.log(
                                    LogLevel.WARN,
                                    "分流探测",
                                    "#${sessionId} 正式访问本地异常($earlyLocalFailureReason)，尝试切换远程转发(${profile.endpoint})失败: ${remoteAttempt.exceptionOrNull()?.message}，下次仍先走本地探测"
                                )
                                persistAutoRule(
                                    routed.cacheKey,
                                    RoutingRuleAction.AUTO,
                                    "正式访问异常($earlyLocalFailureReason)且服务端暂不可达，下次仍先走本地探测"
                                )
                                throw failure ?: (remoteAttempt.exceptionOrNull()
                                    ?: IllegalStateException("正式访问本地不可达($earlyLocalFailureReason)且服务端不可达 (${routed.cacheKey})"))
                            }
                        }

                        val pendingRemoteFailureReason: String? = if (
                            pendingRemoteVerification.get() &&
                            upstreamBytesRead.get() == 0L &&
                            !isClosed.get()
                        ) {
                            when {
                                failure is RemoteHttpUnreachableException ->
                                    failure.message ?: "远程返回异常 HTTP 状态"
                                failure != null && LocalProbeEvaluator.isConnectionResetThrowable(failure) ->
                                    "远程连接被重置 (${failure.message ?: "Connection reset"})"
                                failure != null ->
                                    "远程访问异常 (${failure.message ?: failure.javaClass.simpleName})"
                                !appSentFin.get() ->
                                    if (clientBytesSent.get() > 0L) "远程无有效响应即断开 (EOF)" else "远程建连后立即断开 (EOF)"
                                else -> null
                            }
                        } else {
                            null
                        }

                        if (pendingRemoteFailureReason != null &&
                            pendingRemoteVerification.compareAndSet(true, false)
                        ) {
                            handlePendingRemoteVerificationFailed(
                                sessionId = sessionId,
                                cacheKey = routed.cacheKey,
                                remoteReason = pendingRemoteFailureReason
                            )
                            if (failure == null) {
                                throw IllegalStateException("远程转发同样无法访问 ($pendingRemoteFailureReason)")
                            }
                        }

                        if (failure != null) {
                            throw failure
                        }

                        if (!isClosed.get()) {
                            val finPkt = IpPacketCodec.buildTcpPacket(
                                srcIp = key.dstIp,
                                dstIp = key.srcIp,
                                srcPort = key.dstPort,
                                dstPort = key.srcPort,
                                seqNum = serverSeq.getAndIncrement() and 0xFFFFFFFFL,
                                ackNum = clientNextSeq.get(),
                                flags = IpPacketCodec.TCP_FIN or IpPacketCodec.TCP_ACK,
                                windowSize = 65535,
                                ipId = nextIpId()
                            )
                            sendToTun(finPkt)
                            disconnectReason = "对端正常关闭 (Upstream FIN)"
                        }
                        break
                    }
                } catch (ce: CancellationException) {
                    throw ce
                } catch (t: Throwable) {
                    if (!isClosed.get()) {
                        disconnectError = true
                        disconnectReason = if (established.get()) {
                            "连接异常断开: ${t.message ?: t.javaClass.simpleName}"
                        } else {
                            "建连失败: ${t.message ?: t.javaClass.simpleName}"
                        }
                        ProxyTelemetryBus.log(
                            LogLevel.WARN,
                            "TCP",
                            "#${sessionId} 连接 $displayTarget:${key.dstPort} [源端口:${key.srcPort}] 失败: ${t.message ?: t.javaClass.simpleName}"
                        )
                        sendRst(
                            srcIp = key.dstIp,
                            dstIp = key.srcIp,
                            srcPort = key.dstPort,
                            dstPort = key.srcPort,
                            seqNum = if (established.get()) serverSeq.get() else 0L,
                            ackNum = clientNextSeq.get()
                        )
                    }
                } finally {
                    tcpSessions.remove(key, this@TcpFlowSession)
                    close(disconnectReason, isError = disconnectError)
                }
            }
        }

        fun onPacketFromApp(tcp: IpPacketCodec.TcpSegment) {
            if (isClosed.get()) return
            lastActiveMs.set(System.currentTimeMillis())

            if (tcp.hasSyn && !tcp.hasAck) return

            if (!established.get()) {
                if (tcp.hasFin) {
                    appSentFin.set(true)
                    val expectedAfterFin = (clientNextSeq.get() + 1L) and 0xFFFFFFFFL
                    clientNextSeq.set(expectedAfterFin)
                    tcpSessions.remove(key, this)
                    close("客户端建连期间取消 (App FIN)", isError = false)
                }
                return
            }

            var expectedSeq = clientNextSeq.get()
            var needsAck = false
            if (tcp.payload.isNotEmpty()) {
                if (tcp.seqNum == expectedSeq) {
                    if (outboundToProxy.trySend(tcp.payload).isSuccess) {
                        expectedSeq = (expectedSeq + tcp.payload.size.toLong()) and 0xFFFFFFFFL
                        clientNextSeq.set(expectedSeq)
                        needsAck = true
                    }
                } else {
                    needsAck = true
                }
            }

            if (tcp.hasFin) {
                appSentFin.set(true)
                val finSeq = (clientNextSeq.get() + 1L) and 0xFFFFFFFFL
                clientNextSeq.set(finSeq)
                sendAck()
                outboundToProxy.close()
                tcpSessions.remove(key, this)
                engineScope.launch {
                    delay(FIN_DRAIN_GRACE_MS)
                    if (!isClosed.get()) {
                        close("客户端主动断开 (App FIN)", isError = false)
                    }
                }
                return
            }

            if (needsAck) {
                sendAck()
            }
        }

        private fun sendAck() {
            val ackPkt = IpPacketCodec.buildTcpPacket(
                srcIp = key.dstIp,
                dstIp = key.srcIp,
                srcPort = key.dstPort,
                dstPort = key.srcPort,
                seqNum = serverSeq.get(),
                ackNum = clientNextSeq.get(),
                flags = IpPacketCodec.TCP_ACK,
                windowSize = 65535,
                ipId = nextIpId()
            )
            sendToTun(ackPkt)
        }

        fun abortWithRst(reason: String) {
            if (!isClosed.compareAndSet(false, true)) return
            val rstSeq = if (established.get()) serverSeq.get() else 0L
            sendRst(
                srcIp = key.dstIp,
                dstIp = key.srcIp,
                srcPort = key.dstPort,
                dstPort = key.srcPort,
                seqNum = rstSeq,
                ackNum = clientNextSeq.get()
            )
            ProxyTelemetryBus.onTcpSessionClosed()
            val elapsedMs = (System.currentTimeMillis() - startedAtMs).coerceAtLeast(0L)
            ProxyTelemetryBus.log(
                LogLevel.WARN,
                "断开",
                "#${sessionId} 断开连接 <- $displayTarget:${key.dstPort} [源端口:${key.srcPort}] | " +
                    "方式: $currentOutcomeLabel | 原因: $reason | " +
                    "耗时 ${formatElapsedMs(elapsedMs)} | ↑${formatByteCount(sessionBytesUp.get())} ↓${formatByteCount(sessionBytesDown.get())}"
            )
            outboundToProxy.close()
            runCatching { upstreamStream?.close() }
            upstreamStream = null
            sessionJob?.cancel()
        }

        fun close(reason: String = "会话结束", isError: Boolean = false) {
            if (!isClosed.compareAndSet(false, true)) return
            ProxyTelemetryBus.onTcpSessionClosed()
            val elapsedMs = (System.currentTimeMillis() - startedAtMs).coerceAtLeast(0L)
            ProxyTelemetryBus.log(
                if (isError) LogLevel.WARN else LogLevel.PROTOCOL,
                "断开",
                "#${sessionId} 断开连接 <- $displayTarget:${key.dstPort} [源端口:${key.srcPort}] | " +
                    "方式: $currentOutcomeLabel | 原因: $reason | " +
                    "耗时 ${formatElapsedMs(elapsedMs)} | ↑${formatByteCount(sessionBytesUp.get())} ↓${formatByteCount(sessionBytesDown.get())}"
            )
            outboundToProxy.close()
            runCatching { upstreamStream?.close() }
            upstreamStream = null
            sessionJob?.cancel()
        }
    }

    companion object {
        private const val SESSION_IDLE_TIMEOUT_MS = 300_000L
        private const val FIN_DRAIN_GRACE_MS = 1_200L
        private const val MAX_ACTIVE_TCP_SESSIONS = 256
        private const val MAX_CONCURRENT_DNS_QUERIES = 16
        private const val MAX_PENDING_DNS_QUERIES = 64
        private const val LOCAL_PROBE_TIMEOUT_MS = 1_800
        private const val LOCAL_CONNECT_TIMEOUT_MS = 5_000
        private const val LOCAL_TLS_FIRST_RESPONSE_TIMEOUT_MS = 2_500L
        private const val LOCAL_FIRST_RESPONSE_TIMEOUT_MS = 4_000L
        private const val MAX_REPLAY_BUFFER_BYTES = 32 * 1024
        private val TUN_LOCAL_IP_INT = IpPacketCodec.ipStringToInt("10.0.0.2")
    }
}
