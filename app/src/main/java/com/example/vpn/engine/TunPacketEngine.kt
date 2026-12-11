package com.example.vpn.engine

import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.example.model.DefaultRoutingMode
import com.example.model.DnsForwardMode
import com.example.model.LogLevel
import com.example.model.ProxyServerProfile
import com.example.model.ProxySettings
import com.example.model.RouteOutcome
import com.example.model.RoutingRule
import com.example.model.RoutingRuleAction
import com.example.proxy.DnsPacketParser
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
import java.io.EOFException
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class TunPacketEngine(
    private val vpnService: VpnService,
    private val tunFd: ParcelFileDescriptor,
    private val profile: ProxyServerProfile,
    settings: ProxySettings,
    initialRules: List<RoutingRule> = emptyList(),
    private val selfDisallowed: Boolean = false,
    private val onAutoRouteResolved: (suspend (pattern: String, action: RoutingRuleAction, note: String) -> Unit)? = null
) {
    private enum class ProbeDecision {
        LOCAL_DIRECT,
        REMOTE_PROXY,
        BOTH_FAILED_LOCAL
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

    @Volatile
    private var currentSettings: ProxySettings = settings

    @Volatile
    private var currentRules: List<RoutingRule> = initialRules

    private val firstTcpLogged = AtomicBoolean(false)
    private val firstDnsLogged = AtomicBoolean(false)
    private val firstIpv6Logged = AtomicBoolean(false)
    private val protectWarnLogged = AtomicBoolean(false)

    private val tunWriteChannel = Channel<ByteArray>(capacity = 512)
    private val tcpSessions = ConcurrentHashMap<FlowKey, TcpFlowSession>()
    private val ipToDomainMap = ConcurrentHashMap<Int, String>()
    private val probeCache = ConcurrentHashMap<String, ProbeDecision>()
    private val inflightProbes = ConcurrentHashMap<String, CompletableDeferred<ProbeDecision>>()
    private val seenCacheEpoch = AtomicLong(ProxyTelemetryBus.probeCacheEpoch.get())

    private data class FlowKey(
        val srcIp: Int,
        val srcPort: Int,
        val dstIp: Int,
        val dstPort: Int
    )

    fun updateRoutingConfig(newSettings: ProxySettings, newRules: List<RoutingRule>) {
        val modeChanged = currentSettings.defaultRoutingMode != newSettings.defaultRoutingMode
        val oldRules = currentRules
        currentSettings = newSettings
        currentRules = newRules

        if (modeChanged) {
            probeCache.clear()
            return
        }

        val oldByPattern = oldRules.associateBy { it.pattern.lowercase() }
        val newByPattern = newRules.associateBy { it.pattern.lowercase() }
        val manualOrResetChanged =
            oldRules.any { old ->
                val updated = newByPattern[old.pattern.lowercase()]
                updated == null ||
                    !updated.enabled ||
                    updated.action == RoutingRuleAction.AUTO ||
                    (!updated.autoDetected && updated != old)
            } || newRules.any { !it.autoDetected && it != oldByPattern[it.pattern.lowercase()] }

        if (manualOrResetChanged) {
            probeCache.clear()
        }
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

        ProxyTelemetryBus.log(
            LogLevel.INFO,
            "ENGINE",
            "TUN 引擎启动 -> ${profile.protocol.displayName} ${profile.endpoint}, MTU=${currentSettings.mtu}, DNS=${currentSettings.dnsServerIp}, 默认分流=${currentSettings.defaultRoutingMode.label}"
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
                            session.close()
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
            session.close()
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
            tcpSessions.remove(key)?.close()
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
            val responseBytes = when {
                domainRuleDecision == RoutingRuleAction.DIRECT -> {
                    runCatching { queryDnsDirectUdp(targetDnsIp, dnsPayload) }.getOrNull()
                        ?: if (activeSettings.dnsForwardMode == DnsForwardMode.PROXY_TCP) {
                            queryDnsOverProxyTcp(targetDnsIp, dnsPayload)
                        } else null
                }
                domainRuleDecision == RoutingRuleAction.PROXY -> {
                    queryDnsOverProxyTcp(targetDnsIp, dnsPayload)
                }
                activeSettings.dnsForwardMode == DnsForwardMode.PROXY_TCP -> {
                    runCatching { queryDnsOverProxyTcp(targetDnsIp, dnsPayload) }.getOrNull()
                        ?: queryDnsDirectUdp(targetDnsIp, dnsPayload)
                }
                else -> {
                    runCatching { queryDnsDirectUdp(targetDnsIp, dnsPayload) }.getOrNull()
                        ?: queryDnsOverProxyTcp(targetDnsIp, dnsPayload)
                }
            }
            if (responseBytes != null && responseBytes.isNotEmpty()) {
                DnsPacketParser.extractARecordIps(responseBytes)?.let { (domain, ips) ->
                    recordDnsMapping(domain, ips)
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
            }
        } catch (t: Throwable) {
            val hint = if (activeSettings.dnsForwardMode == DnsForwardMode.PROXY_TCP &&
                (targetDnsIp == "8.8.8.8" || targetDnsIp == "1.1.1.1")
            ) {
                "（若服务端在中国大陆，请在设置中改用 223.5.5.5 或直连保护 DNS）"
            } else {
                ""
            }
            ProxyTelemetryBus.log(
                LogLevel.WARN,
                "DNS",
                "DNS 查询失败 ($targetDnsIp${queryDomain?.let { " / $it" } ?: ""}): ${t.message}$hint"
            )
        }
    }

    private fun recordDnsMapping(domain: String, ips: List<Int>) {
        if (ipToDomainMap.size > 4096) {
            ipToDomainMap.clear()
        }
        val normalized = domain.trim().lowercase().trimEnd('.')
        if (normalized.isEmpty()) return
        for (ip in ips) {
            ipToDomainMap[ip] = normalized
        }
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
        dstIp: Int,
        dstHost: String,
        dstPort: Int
    ): Pair<ProxyStream, RouteOutcome> {
        val domain = ipToDomainMap[dstIp]
        val targetLabel = domain ?: dstHost
        val activeSettings = currentSettings
        val activeRules = currentRules

        val decision = RoutingRuleMatcher.evaluate(
            domain = domain,
            ipInt = dstIp,
            rules = activeRules,
            defaultMode = activeSettings.defaultRoutingMode,
            legacyBypassLan = activeSettings.bypassLan,
            port = dstPort
        )

        return when (decision) {
            RoutingRuleAction.DIRECT -> {
                val stream = connectLocalSocket(dstHost, dstPort, LOCAL_CONNECT_TIMEOUT_MS)
                ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.RULE_DIRECT)
                stream to RouteOutcome.RULE_DIRECT
            }
            RoutingRuleAction.PROXY -> {
                val stream = proxyClient.openStream(
                    targetHost = dstHost,
                    targetPort = dstPort,
                    socketProtector = { protectSocket(it) }
                )
                ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.RULE_PROXY)
                stream to RouteOutcome.RULE_PROXY
            }
            RoutingRuleAction.AUTO -> {
                openWithAutoProbe(targetLabel, dstHost, dstPort)
            }
        }
    }

    private suspend fun openWithAutoProbe(
        targetLabel: String,
        dstHost: String,
        dstPort: Int
    ): Pair<ProxyStream, RouteOutcome> {
        val latestEpoch = ProxyTelemetryBus.probeCacheEpoch.get()
        if (seenCacheEpoch.getAndSet(latestEpoch) != latestEpoch) {
            probeCache.clear()
        }

        val cacheKey = "$targetLabel:$dstPort"
        val existingCached = probeCache[cacheKey]
        if (existingCached != null) {
            return openUsingCachedDecision(existingCached, targetLabel, dstHost, dstPort)
        }

        val existingInflight = inflightProbes[cacheKey]
        if (existingInflight != null) {
            val decided = existingInflight.await()
            return openUsingCachedDecision(decided, targetLabel, dstHost, dstPort)
        }

        val myDeferred = CompletableDeferred<ProbeDecision>()
        val racer = inflightProbes.putIfAbsent(cacheKey, myDeferred)
        if (racer != null) {
            val decided = racer.await()
            return openUsingCachedDecision(decided, targetLabel, dstHost, dstPort)
        }

        try {
            // Step 1: First-time connection tests local network reachability
            val localAttempt = runCatching {
                connectLocalSocket(dstHost, dstPort, LOCAL_PROBE_TIMEOUT_MS)
            }
            val localStream = localAttempt.getOrNull()
            if (localStream != null) {
                probeCache[cacheKey] = ProbeDecision.LOCAL_DIRECT
                myDeferred.complete(ProbeDecision.LOCAL_DIRECT)
                ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.AUTO_LOCAL)
                ProxyTelemetryBus.log(
                    LogLevel.PROTOCOL,
                    "分流探测",
                    "首次连接 $targetLabel:$dstPort -> 本地网络可达，自动添加本地直连规则"
                )
                persistAutoRule(cacheKey, RoutingRuleAction.DIRECT, "首次探测: 本地可达，直连")
                return localStream to RouteOutcome.AUTO_LOCAL
            }

            // Step 2: Local unreachable -> try remote proxy server
            val remoteAttempt = runCatching {
                proxyClient.openStream(
                    targetHost = dstHost,
                    targetPort = dstPort,
                    socketProtector = { protectSocket(it) }
                )
            }
            val remoteStream = remoteAttempt.getOrNull()
            if (remoteStream != null) {
                probeCache[cacheKey] = ProbeDecision.REMOTE_PROXY
                myDeferred.complete(ProbeDecision.REMOTE_PROXY)
                ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.AUTO_PROXY)
                ProxyTelemetryBus.log(
                    LogLevel.PROTOCOL,
                    "分流探测",
                    "首次连接 $targetLabel:$dstPort -> 本地不可达，自动添加服务端转发规则"
                )
                persistAutoRule(cacheKey, RoutingRuleAction.PROXY, "首次探测: 本地不可达，服务端转发")
                return remoteStream to RouteOutcome.AUTO_PROXY
            }

            // Step 3: Both unreachable -> default to local network
            probeCache[cacheKey] = ProbeDecision.BOTH_FAILED_LOCAL
            myDeferred.complete(ProbeDecision.BOTH_FAILED_LOCAL)
            ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.AUTO_FALLBACK_LOCAL)
            ProxyTelemetryBus.log(
                LogLevel.WARN,
                "分流探测",
                "首次连接 $targetLabel:$dstPort -> 本地与服务端均不可达，默认回落本地网络"
            )
            persistAutoRule(cacheKey, RoutingRuleAction.DIRECT, "首次探测: 均不可达，默认本地")
            val err = localAttempt.exceptionOrNull() ?: remoteAttempt.exceptionOrNull()
            throw IllegalStateException("本地与服务端均不可达 ($targetLabel:$dstPort): ${err?.message}")
        } catch (t: Throwable) {
            if (!myDeferred.isCompleted) {
                myDeferred.complete(ProbeDecision.BOTH_FAILED_LOCAL)
            }
            throw t
        } finally {
            inflightProbes.remove(cacheKey, myDeferred)
        }
    }

    private fun persistAutoRule(pattern: String, action: RoutingRuleAction, note: String) {
        val callback = onAutoRouteResolved ?: return
        engineScope.launch {
            runCatching { callback(pattern, action, note) }
        }
    }

    private suspend fun openUsingCachedDecision(
        decision: ProbeDecision,
        targetLabel: String,
        dstHost: String,
        dstPort: Int
    ): Pair<ProxyStream, RouteOutcome> {
        return when (decision) {
            ProbeDecision.LOCAL_DIRECT -> {
                val stream = connectLocalSocket(dstHost, dstPort, LOCAL_CONNECT_TIMEOUT_MS)
                ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.AUTO_LOCAL)
                stream to RouteOutcome.AUTO_LOCAL
            }
            ProbeDecision.REMOTE_PROXY -> {
                val stream = proxyClient.openStream(
                    targetHost = dstHost,
                    targetPort = dstPort,
                    socketProtector = { protectSocket(it) }
                )
                ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.AUTO_PROXY)
                stream to RouteOutcome.AUTO_PROXY
            }
            ProbeDecision.BOTH_FAILED_LOCAL -> {
                val stream = connectLocalSocket(dstHost, dstPort, LOCAL_PROBE_TIMEOUT_MS)
                ProxyTelemetryBus.recordRouteEvent(targetLabel, dstHost, dstPort, RouteOutcome.AUTO_FALLBACK_LOCAL)
                stream to RouteOutcome.AUTO_FALLBACK_LOCAL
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
            ds.soTimeout = 4000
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

    private inner class TcpFlowSession(
        private val key: FlowKey,
        initialClientSeq: Long
    ) {
        private val clientNextSeq = AtomicLong((initialClientSeq + 1L) and 0xFFFFFFFFL)
        private val serverSeq = AtomicLong((System.nanoTime() and 0x7FFFFFFFL))
        private val established = AtomicBoolean(false)
        val isClosed = AtomicBoolean(false)
        val lastActiveMs = AtomicLong(System.currentTimeMillis())

        private val outboundToProxy = Channel<ByteArray>(capacity = 256)
        private var upstreamStream: ProxyStream? = null
        private var sessionJob: Job? = null

        private val maxSegmentPayload = (currentSettings.mtu - 40).coerceIn(512, 1380)

        fun start() {
            ProxyTelemetryBus.onTcpSessionOpened()
            val dstHost = IpPacketCodec.ipIntToString(key.dstIp)

            sessionJob = engineScope.launch {
                try {
                    val (stream, outcome) = openRoutedTcpStream(
                        dstIp = key.dstIp,
                        dstHost = dstHost,
                        dstPort = key.dstPort
                    )

                    if (isClosed.get()) {
                        runCatching { stream.close() }
                        return@launch
                    }

                    upstreamStream = stream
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

                    val targetLabel = ipToDomainMap[key.dstIp]?.let { "$it ($dstHost)" } ?: dstHost
                    ProxyTelemetryBus.log(
                        LogLevel.PROTOCOL,
                        outcome.label,
                        "建立连接 -> $targetLabel:${key.dstPort}"
                    )

                    coroutineScope {
                        val writerJob = launch {
                            try {
                                for (chunk in outboundToProxy) {
                                    if (isClosed.get()) break
                                    stream.write(chunk)
                                    ProxyTelemetryBus.addBytesUp(chunk.size.toLong())
                                    lastActiveMs.set(System.currentTimeMillis())
                                }
                            } catch (ce: CancellationException) {
                                throw ce
                            } catch (_: Throwable) {
                                // Broken/closed socket on write; close stream so readerJob exits cleanly
                                runCatching { stream.close() }
                            }
                        }

                        val readerJob = launch {
                            val readBuf = ByteArray(maxSegmentPayload)
                            try {
                                while (isActive && !isClosed.get()) {
                                    val read = stream.read(readBuf)
                                    if (read < 0) break
                                    if (read == 0) continue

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
                                }
                            } catch (ce: CancellationException) {
                                throw ce
                            } catch (t: Throwable) {
                                if (!isClosed.get()) {
                                    throw t
                                }
                            }
                        }

                        readerJob.join()
                        writerJob.cancel()
                    }
                } catch (ce: CancellationException) {
                    throw ce
                } catch (t: Throwable) {
                    if (!isClosed.get()) {
                        ProxyTelemetryBus.log(
                            LogLevel.WARN,
                            "TCP",
                            "连接 $dstHost:${key.dstPort} 失败: ${t.message}"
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
                    close()
                }
            }
        }

        fun onPacketFromApp(tcp: IpPacketCodec.TcpSegment) {
            if (isClosed.get()) return
            lastActiveMs.set(System.currentTimeMillis())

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

            if (tcp.hasFin) {
                val expectedAfterFin = (clientNextSeq.get() + 1L) and 0xFFFFFFFFL
                clientNextSeq.set(expectedAfterFin)
                sendAck()
                tcpSessions.remove(key)
                close()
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

        fun close() {
            if (!isClosed.compareAndSet(false, true)) return
            ProxyTelemetryBus.onTcpSessionClosed()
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
        private val TUN_LOCAL_IP_INT = IpPacketCodec.ipStringToInt("10.0.0.2")
    }
}
