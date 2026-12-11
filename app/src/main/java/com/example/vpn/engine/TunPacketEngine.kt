package com.example.vpn.engine

import android.net.VpnService
import android.os.ParcelFileDescriptor
import com.example.model.DnsForwardMode
import com.example.model.LogLevel
import com.example.model.ProxyServerProfile
import com.example.model.ProxySettings
import com.example.proxy.ProxyClientFactory
import com.example.proxy.ProxyStream
import com.example.proxy.ProxyTelemetryBus
import com.example.proxy.ProxyTunnelClient
import com.example.proxy.SocketProxyStream
import com.example.vpn.packet.IpPacketCodec
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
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
    private val settings: ProxySettings,
    private val selfDisallowed: Boolean = false
) {
    private val engineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val proxyClient: ProxyTunnelClient = ProxyClientFactory.create(profile)
    private val running = AtomicBoolean(false)
    private val ipIdGenerator = AtomicInteger(1)

    private val firstTcpLogged = AtomicBoolean(false)
    private val firstDnsLogged = AtomicBoolean(false)
    private val firstIpv6Logged = AtomicBoolean(false)
    private val protectWarnLogged = AtomicBoolean(false)

    private val tunWriteChannel = Channel<ByteArray>(capacity = 512)
    private val tcpSessions = ConcurrentHashMap<FlowKey, TcpFlowSession>()

    private data class FlowKey(
        val srcIp: Int,
        val srcPort: Int,
        val dstIp: Int,
        val dstPort: Int
    )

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
            "TUN 引擎启动 -> ${profile.protocol.displayName} ${profile.endpoint}, MTU=${settings.mtu}, DNS=${settings.dnsServerIp}, 绕过局域网=${settings.bypassLan}"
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
            while (isActive && running.get()) {
                ProxyTelemetryBus.publishRateTick()
                delay(1000)
            }
        }

        engineScope.launch {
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
        }

        engineScope.launch {
            val buffer = ByteArray(maxOf(settings.mtu + 256, 32768))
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
        try {
            val responseBytes = if (settings.dnsForwardMode == DnsForwardMode.PROXY_TCP) {
                queryDnsOverProxyTcp(targetDnsIp, dnsPayload)
            } else {
                queryDnsDirectUdp(targetDnsIp, dnsPayload)
            }
            if (responseBytes != null && responseBytes.isNotEmpty()) {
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
            val hint = if (settings.dnsForwardMode == DnsForwardMode.PROXY_TCP &&
                (targetDnsIp == "8.8.8.8" || targetDnsIp == "1.1.1.1")
            ) {
                "（若服务端在中国大陆，请在设置中改用 223.5.5.5 或直连保护 DNS）"
            } else {
                ""
            }
            ProxyTelemetryBus.log(
                LogLevel.WARN,
                "DNS",
                "DNS 查询失败 ($targetDnsIp): ${t.message}$hint"
            )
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

        private val maxSegmentPayload = (settings.mtu - 40).coerceIn(512, 1380)

        fun start() {
            ProxyTelemetryBus.onTcpSessionOpened()
            val dstHost = IpPacketCodec.ipIntToString(key.dstIp)
            val useDirectLan = settings.bypassLan && IpPacketCodec.isPrivateOrReservedIp(key.dstIp)

            sessionJob = engineScope.launch {
                try {
                    val stream: ProxyStream = if (useDirectLan) {
                        Socket().let { s ->
                            if (!protectSocket(s)) {
                                throw IllegalStateException("protect() failed for direct LAN socket")
                            }
                            s.tcpNoDelay = true
                            s.connect(InetSocketAddress(dstHost, key.dstPort), 5000)
                            SocketProxyStream(s)
                        }
                    } else {
                        proxyClient.openStream(
                            targetHost = dstHost,
                            targetPort = key.dstPort,
                            socketProtector = { protectSocket(it) }
                        )
                    }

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

                    ProxyTelemetryBus.log(
                        LogLevel.PROTOCOL,
                        if (useDirectLan) "LAN" else profile.protocol.displayName,
                        "隧道建连 -> $dstHost:${key.dstPort}"
                    )

                    val writerJob = launch {
                        for (chunk in outboundToProxy) {
                            if (isClosed.get()) break
                            stream.write(chunk)
                            ProxyTelemetryBus.addBytesUp(chunk.size.toLong())
                            lastActiveMs.set(System.currentTimeMillis())
                        }
                    }

                    val readerJob = launch {
                        val readBuf = ByteArray(maxSegmentPayload)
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
                    }

                    readerJob.join()
                    writerJob.cancel()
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
        private val TUN_LOCAL_IP_INT = IpPacketCodec.ipStringToInt("10.0.0.2")
    }
}
