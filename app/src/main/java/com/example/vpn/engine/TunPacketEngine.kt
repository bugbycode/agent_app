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
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.net.ConnectException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NoRouteToHostException
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

class TunPacketEngine(
    private val vpnService: VpnService,
    private val tunFd: ParcelFileDescriptor,
    private val profile: ProxyServerProfile,
    settings: ProxySettings,
    initialRules: List<RoutingRule> = emptyList(),
    initialLocalDnsServers: List<String> = emptyList(),
    private val selfDisallowed: Boolean = false,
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

    private val engineExceptionHandler = CoroutineExceptionHandler { _, throwable ->
        if (throwable !is CancellationException && running.get()) {
            ProxyTelemetryBus.log(LogLevel.ERROR, "ENGINE", "TUN 后台异常: ${throwable.message}")
        }
    }

    private val engineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO + engineExceptionHandler)
    private val proxyClient: ProxyTunnelClient = ProxyClientFactory.create(profile)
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

    private val tunWriteChannel = Channel<ByteArray>(capacity = 512)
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
        val canAutoFailoverOnReset: Boolean
    )

    private data class ProbeOpenResult(
        val stream: ProxyStream,
        val outcome: RouteOutcome,
        val routeReason: String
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

        val dnsSummary = formatDnsSummary(localNicDnsServers)
        ProxyTelemetryBus.setActiveDnsSummary(dnsSummary)
        ProxyTelemetryBus.log(
            LogLevel.INFO,
            "ENGINE",
            "TUN 引擎启动 -> ${profile.protocol.displayName} ${profile.endpoint}, MTU=${currentSettings.mtu}, 本地DNS=$dnsSummary, 默认分流=${currentSettings.defaultRoutingMode.label}"
        )

        val inputStream = FileInputStream(tunFd.fileDescriptor)
        val outputStream = FileOutputStream(tunFd.fileDescriptor)

        engineScope.launch {
            try {
                for (packet in tunWriteChannel) {
                    if (!running.get()) break
                    outputStream.write(packet)
                }
            } catch (t: Throwable) {
                if (running.get()) {
                    ProxyTelemetryBus.log(LogLevel.ERROR, "TUN-OUT", "写入 TUN 失败: ${t.message}")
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
                            tcpSessions.remove(key)
                            session.close("会话空闲超时关闭 (90s)", isError = false)
                        }
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
            }
        }

        engineScope.launch {
            val buffer = ByteArray(maxOf(currentSettings.mtu + 256, 32768))
            try {
                while (isActive && running.get()) {
                    val length = inputStream.read(buffer)
                    if (length <= 0) {
                        if (length < 0) break
                        continue
                    }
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
        ProxyTelemetryBus.log(LogLevel.INFO, "ENGINE", "正在停止 TUN 引擎，清理 ${tcpSessions.size} 个活跃会话")
        for ((_, session) in tcpSessions) {
            session.close("代理服务停止断开", isError = false)
        }
        tcpSessions.clear()
        proxyClient.shutdown()
        tunWriteChannel.close()
        engineScope.cancel()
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
        if (existing == null) {
            if (!tcp.hasSyn || tcp.hasAck) {
                sendRst(ip.dstIp, ip.srcIp, tcp.dstPort, tcp.srcPort, tcp.ackNum, (tcp.seqNum + 1L) and 0xFFFFFFFFL)
                return
            }
            if (isNonRoutableControlIp(ip.dstIp)) {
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
            ProxyTelemetryBus.onDnsQueryHandled()
            ProxyTelemetryBus.addBytesUp(udp.payload.size.toLong())
            engineScope.launch {
                handleDnsQuery(ip.srcIp, ip.dstIp, udp.srcPort, udp.dstPort, udp.payload)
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
                runCatching { queryDnsOverProxyTcp(proxyDnsIp, dnsPayload) }.getOrNull() ?: localResponse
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
                ProxyTelemetryBus.addBytesDown(responseBytes.size.toLong())
                val responsePacket = IpPacketCodec.buildUdpPacket(
                    srcIp = dstIp,
                    dstIp = srcIp,
                    srcPort = dstPort,
                    dstPort = srcPort,
                    payload = responseBytes,
                    ipId = nextIpId()
                )
                sendToTun(responsePacket)
            } else if (queryDomain != null) {
                ProxyTelemetryBus.log(
                    LogLevel.WARN,
                    "DNS",
                    "解析 $queryDomain 失败: 本地与远程DNS均未返回有效响应"
                )
            }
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

    private fun queryFirstLocalDns(candidates: List<String>, dnsPayload: ByteArray): ByteArray? {
        for (dnsIp in candidates) {
            val resp = runCatching { queryDnsDirectUdp(dnsIp, dnsPayload) }.getOrNull()
            if (resp != null && resp.isNotEmpty()) {
                return resp
            }
        }
        return null
    }

    private fun connectLocalSocket(host: String, port: Int, timeoutMs: Int): SocketProxyStream {
        val socket = Socket()
        return try {
            if (!protectSocket(socket)) {
                throw IllegalStateException("protect() failed for local direct socket")
            }
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress(host, port), timeoutMs)
            SocketProxyStream(socket)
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
        onAttemptOutcome: (RouteOutcome) -> Unit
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
                val localAttempt = runCatching {
                    connectLocalSocket(dstHost, dstPort, LOCAL_CONNECT_TIMEOUT_MS)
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
                    if (allowDirectResetFailover && LocalProbeEvaluator.isConnectionResetThrowable(localErr)) {
                        tryFailoverOnConnectReset(
                            sessionId = sessionId,
                            displayTarget = displayTarget,
                            targetLabel = targetLabel,
                            dstHost = dstHost,
                            dstPort = dstPort,
                            cacheKey = cacheKey,
                            localErr = localErr
                        )
                    } else {
                        throw localErr
                    }
                }
            }
            RoutingRuleAction.PROXY -> {
                onAttemptOutcome(RouteOutcome.RULE_PROXY)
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
                    onAttemptOutcome = onAttemptOutcome
                )
                RoutedStreamResult(
                    stream = probeRes.stream,
                    outcome = probeRes.outcome,
                    targetLabel = targetLabel,
                    cacheKey = cacheKey,
                    routeReason = probeRes.routeReason,
                    canAutoFailoverOnReset = probeRes.outcome == RouteOutcome.AUTO_LOCAL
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
        onAttemptOutcome: (RouteOutcome) -> Unit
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

            val probeMethod = when {
                LocalProbeEvaluator.isHttpPort(dstPort) -> "HTTP HEAD"
                LocalProbeEvaluator.isHttpsPort(dstPort) -> "TLS SNI+HEAD"
                else -> "TCP 端口连通性"
            }
            onAttemptOutcome(RouteOutcome.AUTO_LOCAL)
            ProxyTelemetryBus.log(
                LogLevel.INFO,
                "分流探测",
                "#${sessionId} 首次连接探测 -> $displayTarget:$dstPort [源端口:$srcPort] | 开始本地可达性检测 ($probeMethod)"
            )

            // Step 1: First-time connection tests local reachability (TCP + HTTP/HTTPS L7 check)
            val localProbe = probeLocalTarget(domain, dstHost, dstPort, dstIp)
            if (localProbe is LocalProbeOutcome.Reachable) {
                val localStream = localProbe.stream
                    ?: connectLocalSocket(dstHost, dstPort, LOCAL_CONNECT_TIMEOUT_MS)
                probeCache[cacheKey] = ProbeDecision.LOCAL_DIRECT
                myDeferred.complete(ProbeDecision.LOCAL_DIRECT)
                ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.AUTO_LOCAL)
                ProxyTelemetryBus.log(
                    LogLevel.PROTOCOL,
                    "分流探测",
                    "#${sessionId} 首次探测结果 -> $displayTarget:$dstPort | 本地可达 (${localProbe.detail})，自动添加本地直连规则"
                )
                persistAutoRule(cacheKey, RoutingRuleAction.DIRECT, "首次探测: 本地可达 (${localProbe.detail})")
                return ProbeOpenResult(
                    stream = localStream,
                    outcome = RouteOutcome.AUTO_LOCAL,
                    routeReason = "首次探测本地可达 (${localProbe.detail})"
                )
            }

            val localReason = (localProbe as LocalProbeOutcome.Unreachable).reason
            onAttemptOutcome(RouteOutcome.AUTO_PROXY)
            ProxyTelemetryBus.log(
                LogLevel.INFO,
                "分流探测",
                "#${sessionId} 本地探测不可达 -> $displayTarget:$dstPort | 原因: $localReason -> 尝试远程节点 (${profile.protocol.displayName} ${profile.endpoint})"
            )

            // Step 2: Local unreachable -> try remote proxy server (prefer domain name so server resolves cleanly)
            val remoteAttempt = runCatching {
                proxyClient.openStream(
                    targetHost = targetLabel,
                    targetPort = dstPort,
                    socketProtector = { protectSocket(it) }
                )
            }
            val remoteStream = remoteAttempt.getOrNull()
            if (remoteStream != null) {
                probeCache[cacheKey] = ProbeDecision.REMOTE_PROXY
                RoutingRuleMatcher.extractRootDomain(domain)?.let { root ->
                    probedProxyRootDomains[root] = true
                    probeCache.keys.removeIf { cachedKey ->
                        cachedKey != cacheKey && RoutingRuleMatcher.extractRootDomainFromPattern(cachedKey) == root
                    }
                }
                pendingInheritedProxyKeys.add(cacheKey.lowercase())
                myDeferred.complete(ProbeDecision.REMOTE_PROXY)
                ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.AUTO_PROXY)
                ProxyTelemetryBus.log(
                    LogLevel.PROTOCOL,
                    "分流探测",
                    "#${sessionId} 首次探测结果 -> $displayTarget:$dstPort | $localReason，远程建连成功并锁定为强制远程转发（再次访问不再重测）"
                )
                persistAutoRule(cacheKey, RoutingRuleAction.PROXY, "探测本地不可达($localReason) · 已锁定强制远程转发")
                return ProbeOpenResult(
                    stream = remoteStream,
                    outcome = RouteOutcome.AUTO_PROXY,
                    routeReason = "首次探测本地不可达 ($localReason)，切换远程转发"
                )
            }

            // Step 3: Both unreachable -> do NOT lock a bogus DIRECT rule into persistent storage so next attempt can re-probe cleanly
            onAttemptOutcome(RouteOutcome.AUTO_FALLBACK_LOCAL)
            myDeferred.complete(ProbeDecision.BOTH_FAILED_LOCAL)
            ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.AUTO_FALLBACK_LOCAL)
            ProxyTelemetryBus.log(
                LogLevel.WARN,
                "分流探测",
                "#${sessionId} 首次探测失败 -> $displayTarget:$dstPort | $localReason 且服务端(${profile.endpoint})不可达，本次未写入规则（下次访问将重试）"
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

    private fun probeLocalTarget(
        domain: String?,
        dstHost: String,
        dstPort: Int,
        dstIp: Int
    ): LocalProbeOutcome {
        return when {
            LocalProbeEvaluator.isHttpPort(dstPort) -> probeHttpLocal(domain, dstHost, dstPort)
            LocalProbeEvaluator.isHttpsPort(dstPort) -> probeHttpsLocal(domain, dstHost, dstPort, dstIp)
            else -> runCatching {
                val stream = connectLocalSocket(dstHost, dstPort, LOCAL_PROBE_TIMEOUT_MS)
                LocalProbeOutcome.Reachable("端口可达", stream)
            }.getOrElse { err ->
                LocalProbeOutcome.Unreachable(describeProbeException(err))
            }
        }
    }

    private fun probeHttpLocal(domain: String?, dstHost: String, dstPort: Int): LocalProbeOutcome {
        val rawSocket = Socket()
        var tcpConnected = false
        return try {
            if (!protectSocket(rawSocket)) {
                return LocalProbeOutcome.Unreachable("本地探测 protect() 失败")
            }
            rawSocket.tcpNoDelay = true
            rawSocket.soTimeout = LOCAL_PROBE_TIMEOUT_MS
            rawSocket.connect(InetSocketAddress(dstHost, dstPort), LOCAL_PROBE_TIMEOUT_MS)
            tcpConnected = true

            val hostHeader = domain ?: dstHost
            val out = rawSocket.getOutputStream()
            out.write(LocalProbeEvaluator.buildHeadProbeRequest(hostHeader))
            out.flush()

            val (statusLine, locationHeader) = readHttpStatusAndLocation(rawSocket.getInputStream())
            val code = LocalProbeEvaluator.parseHttpStatusCode(statusLine)
            if (code == null) {
                runCatching { rawSocket.close() }
                return runCatching {
                    val liveStream = connectLocalSocket(dstHost, dstPort, LOCAL_CONNECT_TIMEOUT_MS)
                    LocalProbeOutcome.Reachable("端口可达 (探测未收到HTTP状态，交由正式访问验证)", liveStream)
                }.getOrElse { reconnectErr ->
                    LocalProbeOutcome.Unreachable(describeProbeException(reconnectErr))
                }
            }
            if (LocalProbeEvaluator.isBlockedOrUnreachableHttpStatus(code)) {
                return LocalProbeOutcome.Unreachable("本地返回 HTTP $code")
            }
            if (LocalProbeEvaluator.isLoopbackHijackRedirect(code, locationHeader)) {
                return LocalProbeOutcome.Unreachable("本地 HTTP 重定向劫持 ($code)")
            }

            runCatching { rawSocket.close() }
            val liveStream = connectLocalSocket(dstHost, dstPort, LOCAL_CONNECT_TIMEOUT_MS)
            LocalProbeOutcome.Reachable("HTTP $code", liveStream)
        } catch (t: Throwable) {
            if (LocalProbeEvaluator.shouldIgnoreProbeException(tcpConnected, t)) {
                runCatching { rawSocket.close() }
                runCatching {
                    val liveStream = connectLocalSocket(dstHost, dstPort, LOCAL_CONNECT_TIMEOUT_MS)
                    LocalProbeOutcome.Reachable("端口可达 (探测忽略连接重置，交由正式访问验证)", liveStream)
                }.getOrElse { reconnectErr ->
                    LocalProbeOutcome.Unreachable(describeProbeException(reconnectErr))
                }
            } else {
                LocalProbeOutcome.Unreachable(describeProbeException(t))
            }
        } finally {
            runCatching { rawSocket.close() }
        }
    }

    private fun probeHttpsLocal(
        domain: String?,
        dstHost: String,
        dstPort: Int,
        dstIp: Int
    ): LocalProbeOutcome {
        val rawSocket = Socket()
        var sslSocket: SSLSocket? = null
        var ownershipTransferred = false
        var tcpConnected = false
        return try {
            if (!protectSocket(rawSocket)) {
                return LocalProbeOutcome.Unreachable("本地探测 protect() 失败")
            }
            rawSocket.tcpNoDelay = true
            rawSocket.soTimeout = LOCAL_PROBE_TIMEOUT_MS
            rawSocket.connect(InetSocketAddress(dstHost, dstPort), LOCAL_PROBE_TIMEOUT_MS)
            tcpConnected = true

            if (domain.isNullOrBlank()) {
                // Without SNI domain, keep raw TCP socket to avoid false CDN 403/handshake rejection
                val stream = SocketProxyStream(rawSocket)
                ownershipTransferred = true
                return LocalProbeOutcome.Reachable("HTTPS 端口可达", stream)
            }

            val isPrivateLan = IpPacketCodec.isPrivateOrReservedIp(dstIp)
            val factory = if (isPrivateLan) {
                createTrustAllSslSocketFactory()
            } else {
                SSLSocketFactory.getDefault() as SSLSocketFactory
            }

            sslSocket = (factory.createSocket(rawSocket, domain, dstPort, true) as SSLSocket).apply {
                useClientMode = true
                soTimeout = LOCAL_PROBE_TIMEOUT_MS
                val params = sslParameters
                params.serverNames = listOf(SNIHostName(domain))
                sslParameters = params
            }
            sslSocket.startHandshake()

            if (!isPrivateLan && !HttpsURLConnection.getDefaultHostnameVerifier().verify(domain, sslSocket.session)) {
                return LocalProbeOutcome.Unreachable("本地 HTTPS 证书域名不匹配")
            }

            val out = sslSocket.getOutputStream()
            out.write(LocalProbeEvaluator.buildHeadProbeRequest(domain))
            out.flush()

            val (statusLine, locationHeader) = readHttpStatusAndLocation(sslSocket.getInputStream())
            val code = LocalProbeEvaluator.parseHttpStatusCode(statusLine)
            if (code == null) {
                runCatching { sslSocket.close() }
                runCatching { rawSocket.close() }
                return runCatching {
                    val liveStream = connectLocalSocket(dstHost, dstPort, LOCAL_CONNECT_TIMEOUT_MS)
                    LocalProbeOutcome.Reachable("HTTPS 端口可达 (探测未收到HTTP状态，交由正式访问验证)", liveStream)
                }.getOrElse { reconnectErr ->
                    LocalProbeOutcome.Unreachable(describeProbeException(reconnectErr))
                }
            }
            if (LocalProbeEvaluator.isBlockedOrUnreachableHttpStatus(code)) {
                return LocalProbeOutcome.Unreachable("本地返回 HTTPS $code")
            }
            if (LocalProbeEvaluator.isLoopbackHijackRedirect(code, locationHeader)) {
                return LocalProbeOutcome.Unreachable("本地 HTTPS 重定向劫持 ($code)")
            }

            runCatching { sslSocket.close() }
            val liveStream = connectLocalSocket(dstHost, dstPort, LOCAL_CONNECT_TIMEOUT_MS)
            LocalProbeOutcome.Reachable("HTTPS $code", liveStream)
        } catch (t: Throwable) {
            if (LocalProbeEvaluator.shouldIgnoreProbeException(tcpConnected, t)) {
                runCatching { sslSocket?.close() }
                runCatching { rawSocket.close() }
                runCatching {
                    val liveStream = connectLocalSocket(dstHost, dstPort, LOCAL_CONNECT_TIMEOUT_MS)
                    LocalProbeOutcome.Reachable("HTTPS 端口可达 (探测忽略连接重置，交由正式访问验证)", liveStream)
                }.getOrElse { reconnectErr ->
                    LocalProbeOutcome.Unreachable(describeProbeException(reconnectErr))
                }
            } else {
                LocalProbeOutcome.Unreachable(describeProbeException(t))
            }
        } finally {
            if (!ownershipTransferred) {
                runCatching { sslSocket?.close() }
                runCatching { rawSocket.close() }
            }
        }
    }

    private fun readHttpStatusAndLocation(input: InputStream): Pair<String?, String?> {
        val buffered = BufferedInputStream(input, 4096)
        val headerBuf = ByteArrayOutputStream(1024)
        var prev1 = 0
        var prev2 = 0
        var prev3 = 0
        while (headerBuf.size() < 8192) {
            val b = buffered.read()
            if (b < 0) break
            headerBuf.write(b)
            // Stop at \r\n\r\n or \n\n so Keep-Alive connections return immediately
            if ((prev3 == '\r'.code && prev2 == '\n'.code && prev1 == '\r'.code && b == '\n'.code) ||
                (prev1 == '\n'.code && b == '\n'.code)
            ) {
                break
            }
            prev3 = prev2
            prev2 = prev1
            prev1 = b
        }
        val text = headerBuf.toString(Charsets.ISO_8859_1.name())
        if (text.isBlank()) return null to null
        val lines = text.lineSequence().toList()
        val statusLine = lines.firstOrNull { it.isNotBlank() }
        val locationHeader = lines.firstOrNull {
            it.startsWith("location:", ignoreCase = true)
        }?.substringAfter(':')?.trim()
        return statusLine to locationHeader
    }

    private fun createTrustAllSslSocketFactory(): SSLSocketFactory {
        val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        })
        return SSLContext.getInstance("TLS").apply {
            init(null, trustAll, SecureRandom())
        }.socketFactory
    }

    private fun describeProbeException(t: Throwable): String {
        val root = generateSequence(t) { it.cause }.lastOrNull() ?: t
        return when {
            LocalProbeEvaluator.isConnectionResetThrowable(t) -> "本地连接被重置 (Connection reset)"
            t is SocketTimeoutException || root is SocketTimeoutException -> "本地连接或响应超时"
            t is ConnectException || root is ConnectException -> "本地端口拒绝连接"
            t is NoRouteToHostException || root is NoRouteToHostException -> "本地网络/网关不可达"
            t is SSLHandshakeException || t is SSLException -> "本地 TLS/HTTPS 握手失败"
            else -> "本地不可达 (${root.message ?: t.javaClass.simpleName})"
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

    private suspend fun tryFailoverOnConnectReset(
        sessionId: Long,
        displayTarget: String,
        targetLabel: String,
        dstHost: String,
        dstPort: Int,
        cacheKey: String,
        localErr: Throwable
    ): RoutedStreamResult {
        probeCache.remove(cacheKey)
        val remoteAttempt = runCatching {
            proxyClient.openStream(
                targetHost = targetLabel,
                targetPort = dstPort,
                socketProtector = { protectSocket(it) }
            )
        }
        val remoteStream = remoteAttempt.getOrNull()
        if (remoteStream != null) {
            markRemoteProxyLocked(targetLabel, cacheKey)
            ProxyTelemetryBus.log(
                LogLevel.PROTOCOL,
                "分流探测",
                "#${sessionId} 正式访问本地连接被重置 (${localErr.message ?: "Connection reset"}) -> $cacheKey 判定本地不可达，已锁定强制远程转发"
            )
            persistAutoRule(
                cacheKey,
                RoutingRuleAction.PROXY,
                "正式访问连接被重置(Connection reset) · 已锁定强制远程转发"
            )
            ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.AUTO_PROXY)
            return RoutedStreamResult(
                stream = remoteStream,
                outcome = RouteOutcome.AUTO_PROXY,
                targetLabel = targetLabel,
                cacheKey = cacheKey,
                routeReason = "正式访问本地连接被重置，已自动转远程转发",
                canAutoFailoverOnReset = false
            )
        } else {
            ProxyTelemetryBus.log(
                LogLevel.WARN,
                "分流探测",
                "#${sessionId} 正式访问本地连接被重置，尝试切换远程转发(${profile.endpoint})失败: ${remoteAttempt.exceptionOrNull()?.message}"
            )
            persistAutoRule(
                cacheKey,
                RoutingRuleAction.AUTO,
                "正式访问连接被重置且服务端暂不可达，待重测"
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
        fromConcurrentReuse: Boolean
    ): ProbeOpenResult {
        val prefix = if (fromConcurrentReuse) "非首次探测 · 复用并发探测" else "非首次探测 · 命中探测缓存"
        return when (decision) {
            ProbeDecision.LOCAL_DIRECT -> {
                onAttemptOutcome(RouteOutcome.AUTO_LOCAL)
                val localAttempt = runCatching {
                    connectLocalSocket(dstHost, dstPort, LOCAL_CONNECT_TIMEOUT_MS)
                }
                val stream = localAttempt.getOrNull()
                if (stream != null) {
                    ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.AUTO_LOCAL)
                    ProbeOpenResult(
                        stream = stream,
                        outcome = RouteOutcome.AUTO_LOCAL,
                        routeReason = "$prefix · 免探测本地直连"
                    )
                } else {
                    val localErr = localAttempt.exceptionOrNull()!!
                    val cacheKey = "$targetLabel:$dstPort"
                    if (LocalProbeEvaluator.isConnectionResetThrowable(localErr)) {
                        probeCache.remove(cacheKey)
                        val remoteAttempt = runCatching {
                            proxyClient.openStream(
                                targetHost = targetLabel,
                                targetPort = dstPort,
                                socketProtector = { protectSocket(it) }
                            )
                        }
                        val remoteStream = remoteAttempt.getOrNull()
                        if (remoteStream != null) {
                            onAttemptOutcome(RouteOutcome.AUTO_PROXY)
                            markRemoteProxyLocked(targetLabel, cacheKey)
                            ProxyTelemetryBus.log(
                                LogLevel.PROTOCOL,
                                "分流探测",
                                "正式访问本地连接被重置 (${localErr.message ?: "Connection reset"}) -> $cacheKey 判定本地不可达，已锁定强制远程转发"
                            )
                            persistAutoRule(
                                cacheKey,
                                RoutingRuleAction.PROXY,
                                "正式访问连接被重置(Connection reset) · 已锁定强制远程转发"
                            )
                            ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.AUTO_PROXY)
                            ProbeOpenResult(
                                stream = remoteStream,
                                outcome = RouteOutcome.AUTO_PROXY,
                                routeReason = "正式访问本地连接被重置，已自动转远程转发"
                            )
                        } else {
                            throw localErr
                        }
                    } else {
                        throw localErr
                    }
                }
            }
            ProbeDecision.REMOTE_PROXY -> {
                onAttemptOutcome(RouteOutcome.AUTO_PROXY)
                val stream = proxyClient.openStream(
                    targetHost = targetLabel,
                    targetPort = dstPort,
                    socketProtector = { protectSocket(it) }
                )
                ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.AUTO_PROXY)
                ProbeOpenResult(
                    stream = stream,
                    outcome = RouteOutcome.AUTO_PROXY,
                    routeReason = "$prefix · 免探测远程转发"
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
            s.write(frame)

            val lenBytes = readExactFromStream(s, 2)
            val respLen = ((lenBytes[0].toInt() and 0xFF) shl 8) or (lenBytes[1].toInt() and 0xFF)
            if (respLen <= 0 || respLen > 4096) return null
            readExactFromStream(s, respLen)
        }
    }

    private fun readExactFromStream(stream: ProxyStream, count: Int): ByteArray {
        val result = ByteArray(count)
        var offset = 0
        while (offset < count) {
            val chunk = ByteArray(count - offset)
            val read = stream.read(chunk)
            if (read < 0) throw EOFException("Unexpected EOF reading DNS over proxy stream")
            System.arraycopy(chunk, 0, result, offset, read)
            offset += read
        }
        return result
    }

    private fun queryDnsDirectUdp(dnsIp: String, query: ByteArray): ByteArray? {
        val socket = DatagramSocket()
        return socket.use { ds ->
            if (!protectDatagram(ds)) return null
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

    private fun formatByteCount(bytes: Long): String = when {
        bytes < 1024L -> "${bytes}B"
        bytes < 1024L * 1024L -> String.format("%.1fKB", bytes / 1024.0)
        else -> String.format("%.2fMB", bytes / (1024.0 * 1024.0))
    }

    private fun formatElapsedMs(ms: Long): String = when {
        ms < 1000L -> "${ms}ms"
        ms < 60_000L -> String.format("%.2fs", ms / 1000.0)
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
        private val sessionBytesUp = AtomicLong(0L)
        private val sessionBytesDown = AtomicLong(0L)
        val isClosed = AtomicBoolean(false)
        val lastActiveMs = AtomicLong(startedAtMs)

        @Volatile
        private var currentOutcomeLabel: String = "待决策"

        private val outboundToProxy = Channel<ByteArray>(capacity = 256)
        private var upstreamStream: ProxyStream? = null
        private var sessionJob: Job? = null

        private val maxSegmentPayload = (currentSettings.mtu - 40).coerceIn(512, 1380)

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
                        onAttemptOutcome = { currentOutcomeLabel = it.label }
                    )

                    if (isClosed.get()) {
                        runCatching { routed.stream.close() }
                        return@launch
                    }

                    var activeStream = routed.stream
                    var activeOutcome = routed.outcome
                    var allowFailover = routed.canAutoFailoverOnReset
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

                        coroutineScope {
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
                                        activeStream.write(chunk)
                                        clientBytesSent.addAndGet(chunk.size.toLong())
                                        sessionBytesUp.addAndGet(chunk.size.toLong())
                                        ProxyTelemetryBus.addBytesUp(chunk.size.toLong())
                                        lastActiveMs.set(System.currentTimeMillis())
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
                                        val read = activeStream.read(readBuf)
                                        if (read < 0) break
                                        if (read == 0) continue

                                        upstreamBytesRead.addAndGet(read.toLong())
                                        sessionBytesDown.addAndGet(read.toLong())
                                        lastActiveMs.set(System.currentTimeMillis())
                                        ProxyTelemetryBus.addBytesDown(read.toLong())

                                        val payload = readBuf.copyOfRange(0, read)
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
                            writerJob.cancel()
                        }

                        val failure = writeFailure.get() ?: readFailure.get()
                        val earlyResetOnLocal = allowFailover &&
                            upstreamBytesRead.get() == 0L &&
                            !isClosed.get() &&
                            (
                                (failure != null && LocalProbeEvaluator.isConnectionResetThrowable(failure)) ||
                                    (failure == null && clientBytesSent.get() > 0L && !appSentFin.get() &&
                                        (LocalProbeEvaluator.isHttpPort(key.dstPort) || LocalProbeEvaluator.isHttpsPort(key.dstPort)))
                                )

                        if (earlyResetOnLocal) {
                            allowFailover = false
                            runCatching { activeStream.close() }
                            probeCache.remove(routed.cacheKey)

                            val remoteAttempt = runCatching {
                                proxyClient.openStream(
                                    targetHost = routed.targetLabel,
                                    targetPort = key.dstPort,
                                    socketProtector = { protectSocket(it) }
                                )
                            }
                            val remoteStream = remoteAttempt.getOrNull()
                            if (remoteStream != null) {
                                markRemoteProxyLocked(routed.targetLabel, routed.cacheKey)
                                ProxyTelemetryBus.log(
                                    LogLevel.PROTOCOL,
                                    "分流探测",
                                    "#${sessionId} 正式访问本地连接被重置 (${failure?.message ?: "对端提前断开"}) -> ${routed.cacheKey} 判定本地不可达，已锁定强制远程转发"
                                )
                                persistAutoRule(
                                    routed.cacheKey,
                                    RoutingRuleAction.PROXY,
                                    "正式访问连接被重置(Connection reset) · 已锁定强制远程转发"
                                )

                                if (!replayOverflowed) {
                                    activeStream = remoteStream
                                    upstreamStream = remoteStream
                                    activeOutcome = RouteOutcome.AUTO_PROXY
                                    currentOutcomeLabel = activeOutcome.label
                                    for (chunk in initialClientChunks) {
                                        remoteStream.write(chunk)
                                    }
                                    initialClientChunks.clear()
                                    ProxyTelemetryBus.recordRouteEvent(
                                        routed.targetLabel,
                                        dstHost,
                                        key.dstPort,
                                        RouteOutcome.AUTO_PROXY
                                    )
                                    ProxyTelemetryBus.log(
                                        LogLevel.PROTOCOL,
                                        activeOutcome.label,
                                        "#${sessionId} 切换远程重连 -> $displayTarget:${key.dstPort} | 原因: 正式访问本地连接被重置，已自动转远程转发"
                                    )
                                    continue
                                } else {
                                    runCatching { remoteStream.close() }
                                    throw failure ?: IllegalStateException("正式访问本地连接被重置，已锁定远程转发，请重试连接")
                                }
                            } else {
                                ProxyTelemetryBus.log(
                                    LogLevel.WARN,
                                    "分流探测",
                                    "#${sessionId} 正式访问本地连接被重置，尝试切换远程转发(${profile.endpoint})失败: ${remoteAttempt.exceptionOrNull()?.message}"
                                )
                                persistAutoRule(
                                    routed.cacheKey,
                                    RoutingRuleAction.AUTO,
                                    "正式访问连接被重置且服务端暂不可达，待重测"
                                )
                                throw failure ?: (remoteAttempt.exceptionOrNull()
                                    ?: IllegalStateException("正式访问本地连接被重置且服务端不可达 (${routed.cacheKey})"))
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
                            seqNum = serverSeq.get(),
                            ackNum = clientNextSeq.get()
                        )
                    }
                } finally {
                    tcpSessions.remove(key)
                    close(disconnectReason, isError = disconnectError)
                }
            }
        }

        fun onPacketFromApp(tcp: IpPacketCodec.TcpSegment) {
            if (isClosed.get()) return
            lastActiveMs.set(System.currentTimeMillis())

            if (tcp.hasFin) {
                appSentFin.set(true)
                val expectedAfterFin = (clientNextSeq.get() + 1L) and 0xFFFFFFFFL
                clientNextSeq.set(expectedAfterFin)
                if (established.get()) {
                    sendAck()
                }
                tcpSessions.remove(key)
                val finReason = if (established.get()) "客户端主动断开 (App FIN)" else "客户端建连期间取消 (App FIN)"
                close(finReason, isError = false)
                return
            }

            if (tcp.hasSyn && !tcp.hasAck) return
            if (!established.get()) return

            val expectedSeq = clientNextSeq.get()
            if (tcp.payload.isNotEmpty()) {
                if (tcp.seqNum == expectedSeq) {
                    val newExpected = (expectedSeq + tcp.payload.size.toLong()) and 0xFFFFFFFFL
                    clientNextSeq.set(newExpected)
                    outboundToProxy.trySend(tcp.payload)
                    sendAck()
                } else {
                    sendAck()
                }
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
        private const val SESSION_IDLE_TIMEOUT_MS = 90_000L
        private const val LOCAL_PROBE_TIMEOUT_MS = 2_200
        private const val LOCAL_CONNECT_TIMEOUT_MS = 5_000
        private const val MAX_REPLAY_BUFFER_BYTES = 32 * 1024
        private val TUN_LOCAL_IP_INT = IpPacketCodec.ipStringToInt("10.0.0.2")
    }
}
