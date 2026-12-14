package com.example.proxy

import android.annotation.SuppressLint
import com.example.model.LogLevel
import com.example.model.ProxyServerProfile
import com.example.proxy.BugByCodeCodec.Frame
import com.example.proxy.BugByCodeCodec.FrameType
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

object MtlsSslFactory {

    fun buildSslContext(profile: ProxyServerProfile): SSLContext {
        if (profile.clientCertPath.isBlank()) {
            throw IOException("请先导入客户端证书 (.p12 / .pfx / .bks)")
        }
        val certFile = File(profile.clientCertPath)
        if (!certFile.exists() || certFile.length() == 0L) {
            throw IOException("客户端证书文件不存在，请重新导入")
        }

        val passwordChars = profile.clientCertPassword.toCharArray()
        val clientKeyStore = loadKeyStore(certFile, passwordChars)

        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(clientKeyStore, passwordChars)

        val trustManagers: Array<TrustManager> = when {
            profile.trustAllServerCerts -> arrayOf(buildTrustAllManager())
            profile.caCertPath.isNotBlank() -> {
                val caFile = File(profile.caCertPath)
                if (!caFile.exists()) {
                    throw IOException("CA/服务端证书文件不存在，请重新导入")
                }
                val trustStore = KeyStore.getInstance(KeyStore.getDefaultType())
                trustStore.load(null, null)
                val cf = CertificateFactory.getInstance("X.509")
                FileInputStream(caFile).use { fis ->
                    var idx = 0
                    for (cert in cf.generateCertificates(fis)) {
                        trustStore.setCertificateEntry("ca_${idx++}", cert)
                    }
                }
                val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
                tmf.init(trustStore)
                tmf.trustManagers
            }
            else -> {
                // Mirror server's SSLContextFactory: trust entries AND key-entry certs from the same keystore
                val trustStore = KeyStore.getInstance(KeyStore.getDefaultType())
                trustStore.load(null, null)
                val aliases = clientKeyStore.aliases()
                var count = 0
                while (aliases.hasMoreElements()) {
                    val alias = aliases.nextElement()
                    val cert = clientKeyStore.getCertificate(alias)
                    if (cert != null) {
                        trustStore.setCertificateEntry("trusted_${count++}", cert)
                    }
                    val chain = clientKeyStore.getCertificateChain(alias)
                    if (chain != null) {
                        for (c in chain) {
                            trustStore.setCertificateEntry("chain_${count++}", c)
                        }
                    }
                }
                val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
                tmf.init(if (count > 0) trustStore else clientKeyStore)
                tmf.trustManagers
            }
        }

        return SSLContext.getInstance("TLS").apply {
            init(kmf.keyManagers, trustManagers, SecureRandom())
        }
    }

    private fun loadKeyStore(file: File, password: CharArray): KeyStore {
        val header = ByteArray(4)
        val bytesRead = FileInputStream(file).use { it.read(header) }
        if (bytesRead < 4) {
            throw IOException("证书文件过小或为空 (${file.name})")
        }

        val isJks = header[0] == 0xFE.toByte() && header[1] == 0xED.toByte() &&
            header[2] == 0xFE.toByte() && header[3] == 0xED.toByte()
        if (isJks) {
            throw IOException(
                "检测到 ${file.name} 是 Java JKS 格式，Android 不支持直接读取，请用 convert_keystore_to_p12.bat 转为 .p12 后再导入"
            )
        }

        val isAsn1DerPkcs12 = header[0] == 0x30.toByte()
        if (isAsn1DerPkcs12) {
            return try {
                KeyStore.getInstance("PKCS12").apply {
                    FileInputStream(file).use { fis -> load(fis, password) }
                }
            } catch (t: Throwable) {
                val rootMsg = generateSequence(t) { it.cause }.lastOrNull()?.message ?: t.message
                val hint = if (rootMsg?.contains("HmacPBESHA256", ignoreCase = true) == true ||
                    rootMsg?.contains("PBES2", ignoreCase = true) == true ||
                    rootMsg?.contains("not available", ignoreCase = true) == true
                ) {
                    "（请用 keytool -J-Dkeystore.pkcs12.legacy 重新导出兼容格式 .p12）"
                } else {
                    ""
                }
                throw IOException("加载 PKCS12 证书失败: $rootMsg$hint", t)
            }
        }

        val bksVersion = ((header[0].toInt() and 0xFF) shl 24) or
            ((header[1].toInt() and 0xFF) shl 16) or
            ((header[2].toInt() and 0xFF) shl 8) or
            (header[3].toInt() and 0xFF)
        if (bksVersion == 1 || bksVersion == 2) {
            val typeCandidates = if (bksVersion == 1) listOf("BKS-V1", "BKS") else listOf("BKS", "BKS-V1")
            var lastErr: Throwable? = null
            for (type in typeCandidates) {
                try {
                    return KeyStore.getInstance(type).apply {
                        FileInputStream(file).use { fis -> load(fis, password) }
                    }
                } catch (t: Throwable) {
                    lastErr = t
                }
            }
            throw IOException("加载 BKS 证书失败 (${file.name}): ${lastErr?.message}", lastErr)
        }

        throw IOException(
            "不支持的证书格式 (${file.name}, 文件头=${header.joinToString("") { "%02X".format(it) }})，请导入 .p12 / .pfx 或 .bks 证书"
        )
    }

    @SuppressLint("CustomX509TrustManager", "TrustAllX509TrustManager")
    private fun buildTrustAllManager(): X509TrustManager {
        return object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
    }
}

class MtlsMuxTunnelClient(override val profile: ProxyServerProfile) : ProxyTunnelClient {

    private val scopeExceptionHandler = CoroutineExceptionHandler { _, throwable ->
        if (throwable !is CancellationException && !shutdownFlag.get()) {
            ProxyTelemetryBus.log(LogLevel.ERROR, "mTLS", "隧道协程异常: ${throwable.message}")
        }
    }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO + scopeExceptionHandler)
    private val connectMutex = Mutex()
    private val shutdownFlag = AtomicBoolean(false)

    @Volatile
    private var transport: ActiveTransport? = null

    override suspend fun connectIfNeeded(socketProtector: ((Socket) -> Boolean)?) = withContext(Dispatchers.IO) {
        if (shutdownFlag.get()) {
            throw IOException("mTLS tunnel client is shut down")
        }
        val active = ensureConnected(socketProtector)
        active.enqueueFrame(Frame(type = FrameType.HEARTBEAT))
        ProxyTelemetryBus.log(
            LogLevel.PROTOCOL,
            "mTLS",
            "mTLS 复用隧道已就绪，已向 ${profile.endpoint} 发送初始心跳"
        )
    }

    override suspend fun openStream(
        targetHost: String,
        targetPort: Int,
        socketProtector: ((Socket) -> Boolean)?
    ): ProxyStream = withContext(Dispatchers.IO) {
        if (shutdownFlag.get()) {
            throw IOException("mTLS tunnel client is shut down")
        }

        val active = ensureConnected(socketProtector)
        val token = BugByCodeCodec.generateTokenHex()
        val connectDeferred = CompletableDeferred<Boolean>()
        val stream = MuxProxyStream(token = token, onWrite = { data ->
            active.enqueueFrame(
                Frame(
                    type = FrameType.TRANSFER_DATA,
                    token = token,
                    data = data
                )
            )
        }, onClose = {
            active.removeStream(token, sendClose = true)
        })

        active.registerStream(token, "$targetHost:$targetPort", stream, connectDeferred)

        val sent = active.enqueueFrame(
            Frame(
                type = FrameType.CONNECTION,
                token = token,
                targetHost = targetHost,
                targetPort = targetPort
            )
        )
        if (!sent) {
            active.removeStream(token, sendClose = false)
            throw IOException("发送 mTLS CONNECTION 报文失败")
        }

        ProxyTelemetryBus.log(
            LogLevel.PROTOCOL,
            "mTLS-TX",
            "发送 CONNECTION -> $targetHost:$targetPort (${token.take(8)})"
        )

        val ok = try {
            withTimeout(STREAM_OPEN_TIMEOUT_MS) {
                connectDeferred.await()
            }
        } catch (t: Throwable) {
            active.removeStream(token, sendClose = true)
            ProxyTelemetryBus.log(
                LogLevel.WARN,
                "mTLS",
                "目标流建连超时或异常 -> $targetHost:$targetPort (${token.take(8)}): ${t.message ?: t.javaClass.simpleName}"
            )
            throw IOException("目标连接 $targetHost:$targetPort 建连超时或失败: ${t.message}", t)
        }

        if (!ok) {
            active.removeStream(token, sendClose = false)
            throw IOException("服务端返回 CONNECTION_ERROR ($targetHost:$targetPort)")
        }

        stream
    }

    override suspend fun testServerHandshake(timeoutMs: Int): Result<Long> = withContext(Dispatchers.IO) {
        val start = System.currentTimeMillis()
        var rawSocket: Socket? = null
        var sslSocket: SSLSocket? = null
        try {
            val sslContext = MtlsSslFactory.buildSslContext(profile)
            rawSocket = Socket()
            rawSocket.tcpNoDelay = true
            rawSocket.soTimeout = timeoutMs
            rawSocket.connect(InetSocketAddress(profile.host, profile.port), timeoutMs)

            sslSocket = sslContext.socketFactory.createSocket(
                rawSocket,
                profile.host,
                profile.port,
                true
            ) as SSLSocket
            sslSocket.soTimeout = timeoutMs
            sslSocket.useClientMode = true
            sslSocket.startHandshake()

            // Send one HEARTBEAT frame matching MessageEncoder to verify Netty pipeline accepts it
            val heartbeatBytes = BugByCodeCodec.encodeFrame(
                Frame(type = FrameType.HEARTBEAT)
            )
            val output = sslSocket.getOutputStream()
            output.write(heartbeatBytes)
            output.flush()

            // Brief probe read: server shouldn't throw TLS alert or EOF immediately
            sslSocket.soTimeout = 450
            try {
                val read = sslSocket.getInputStream().read()
                if (read < 0) {
                    return@withContext Result.failure(IOException("服务端在心跳后主动断开连接（请检查客户端证书信任或解码日志）"))
                }
            } catch (_: SocketTimeoutException) {
                // Expected when server stays connected silently after receiving heartbeat
            }

            val elapsed = (System.currentTimeMillis() - start).coerceAtLeast(1L)
            Result.success(elapsed)
        } catch (t: Throwable) {
            Result.failure(t)
        } finally {
            runCatching { sslSocket?.close() }
            runCatching { rawSocket?.close() }
        }
    }

    override fun shutdown() {
        if (!shutdownFlag.compareAndSet(false, true)) return
        transport?.closeAll("VPN 隧道停止")
        transport = null
        scope.cancel()
    }

    private suspend fun ensureConnected(socketProtector: ((Socket) -> Boolean)?): ActiveTransport {
        val current = transport
        if (current != null && current.isAlive()) {
            return current
        }

        return connectMutex.withLock {
            val rechecked = transport
            if (rechecked != null && rechecked.isAlive()) {
                return@withLock rechecked
            }

            rechecked?.closeAll("重建 mTLS 连接")
            val created = openNewTransport(socketProtector)
            transport = created
            created
        }
    }

    private fun openNewTransport(socketProtector: ((Socket) -> Boolean)?): ActiveTransport {
        val sslContext = MtlsSslFactory.buildSslContext(profile)
        val rawSocket = Socket()
        try {
            if (socketProtector != null && !socketProtector(rawSocket)) {
                throw IOException("VpnService.protect() failed for mTLS tunnel socket")
            }
            rawSocket.tcpNoDelay = true
            rawSocket.keepAlive = true
            rawSocket.soTimeout = HANDSHAKE_TIMEOUT_MS
            rawSocket.connect(InetSocketAddress(profile.host, profile.port), HANDSHAKE_TIMEOUT_MS)

            val sslSocket = sslContext.socketFactory.createSocket(
                rawSocket,
                profile.host,
                profile.port,
                true
            ) as SSLSocket
            sslSocket.useClientMode = true
            sslSocket.soTimeout = HANDSHAKE_TIMEOUT_MS
            sslSocket.startHandshake()
            sslSocket.soTimeout = 0

            ProxyTelemetryBus.log(
                LogLevel.INFO,
                "mTLS",
                "mTLS 双向 SSL 握手成功 -> ${profile.endpoint} (${sslSocket.session.protocol})"
            )

            return ActiveTransport(sslSocket, scope).also { it.startLoops() }
        } catch (t: Throwable) {
            ProxyTelemetryBus.log(
                LogLevel.ERROR,
                "mTLS",
                "mTLS 握手/建连失败 -> ${profile.endpoint}: ${t.message ?: t.javaClass.simpleName}"
            )
            runCatching { rawSocket.close() }
            throw t
        }
    }

    private inner class ActiveTransport(
        private val sslSocket: SSLSocket,
        private val parentScope: CoroutineScope
    ) {
        private val alive = AtomicBoolean(true)
        private val writeQueue = Channel<Frame>(capacity = 1024)
        private val pendingConnects = ConcurrentHashMap<String, CompletableDeferred<Boolean>>()
        private val activeStreams = ConcurrentHashMap<String, MuxProxyStream>()
        private val streamTargets = ConcurrentHashMap<String, String>()
        private val lastWriteMs = AtomicLong(System.currentTimeMillis())
        private val lastReadMs = AtomicLong(System.currentTimeMillis())

        private var writerJob: Job? = null
        private var readerJob: Job? = null
        private var heartbeatJob: Job? = null

        fun isAlive(): Boolean = alive.get() && !sslSocket.isClosed

        fun registerStream(
            token: String,
            target: String,
            stream: MuxProxyStream,
            deferred: CompletableDeferred<Boolean>
        ) {
            streamTargets[token] = target
            pendingConnects[token] = deferred
            activeStreams[token] = stream
        }

        fun removeStream(token: String, sendClose: Boolean) {
            val target = streamTargets.remove(token) ?: "未知目标"
            pendingConnects.remove(token)?.cancel()
            val removed = activeStreams.remove(token)
            removed?.markClosedInternal()
            if (sendClose && alive.get()) {
                ProxyTelemetryBus.log(
                    LogLevel.PROTOCOL,
                    "mTLS-TX",
                    "发送 CLOSE_CONNECTION -> $target (${token.take(8)})"
                )
                enqueueFrame(Frame(type = FrameType.CLOSE_CONNECTION, token = token))
            }
        }

        fun enqueueFrame(frame: Frame): Boolean {
            if (!alive.get()) return false
            return writeQueue.trySend(frame).isSuccess
        }

        fun startLoops() {
            // Single writer coroutine to prevent frame interleaving
            writerJob = parentScope.launch {
                val out = sslSocket.getOutputStream()
                try {
                    for (frame in writeQueue) {
                        if (!alive.get()) break
                        val bytes = BugByCodeCodec.encodeFrame(frame)
                        out.write(bytes)
                        out.flush()
                        lastWriteMs.set(System.currentTimeMillis())
                    }
                } catch (t: Throwable) {
                    if (alive.get()) {
                        ProxyTelemetryBus.log(LogLevel.ERROR, "mTLS-TX", "写入失败: ${t.message}")
                        closeAll("mTLS 写入异常: ${t.message}")
                    }
                }
            }

            // Reader coroutine dispatching by token
            readerJob = parentScope.launch {
                val input = sslSocket.getInputStream()
                try {
                    while (isActive && alive.get()) {
                        val frame = BugByCodeCodec.readFrame(input)
                        lastReadMs.set(System.currentTimeMillis())
                        when (frame.type) {
                            FrameType.HEARTBEAT -> Unit
                            FrameType.CONNECTION_SUCCESS -> {
                                val target = streamTargets[frame.token] ?: "未知目标"
                                ProxyTelemetryBus.log(
                                    LogLevel.PROTOCOL,
                                    "mTLS-RX",
                                    "收到 CONNECTION_SUCCESS -> $target (${frame.token.take(8)})"
                                )
                                pendingConnects.remove(frame.token)?.complete(true)
                            }
                            FrameType.CONNECTION_ERROR -> {
                                val target = streamTargets.remove(frame.token) ?: "未知目标"
                                ProxyTelemetryBus.log(
                                    LogLevel.WARN,
                                    "mTLS-RX",
                                    "服务端拒绝目标建连 -> $target (${frame.token.take(8)})"
                                )
                                pendingConnects.remove(frame.token)?.complete(false)
                                activeStreams.remove(frame.token)?.markClosedInternal()
                            }
                            FrameType.TRANSFER_DATA -> {
                                val stream = activeStreams[frame.token]
                                if (stream != null) {
                                    stream.deliverUpstreamData(frame.data)
                                } else {
                                    enqueueFrame(Frame(type = FrameType.CLOSE_CONNECTION, token = frame.token))
                                }
                            }
                            FrameType.CLOSE_CONNECTION -> {
                                val target = streamTargets.remove(frame.token) ?: "未知目标"
                                ProxyTelemetryBus.log(
                                    LogLevel.PROTOCOL,
                                    "mTLS-RX",
                                    "收到服务端 CLOSE_CONNECTION -> $target (${frame.token.take(8)})"
                                )
                                pendingConnects.remove(frame.token)?.complete(false)
                                activeStreams.remove(frame.token)?.markClosedInternal()
                            }
                            FrameType.CONNECTION -> Unit
                        }
                    }
                } catch (t: Throwable) {
                    if (alive.get()) {
                        ProxyTelemetryBus.log(LogLevel.WARN, "mTLS-RX", "连接断开: ${t.message}")
                        closeAll("mTLS 读取断开: ${t.message}")
                    }
                }
            }

            // IdleState heartbeat (20s write idle) & 60s read idle watchdog while streams are waiting/active
            heartbeatJob = parentScope.launch {
                try {
                    while (isActive && alive.get()) {
                        delay(5_000)
                        val now = System.currentTimeMillis()
                        if (now - lastWriteMs.get() >= WRITE_IDLE_HEARTBEAT_MS) {
                            enqueueFrame(Frame(type = FrameType.HEARTBEAT))
                        }
                        val hasPendingOrActive = pendingConnects.isNotEmpty() || activeStreams.isNotEmpty()
                        if (hasPendingOrActive && now - lastReadMs.get() >= READ_IDLE_TIMEOUT_MS) {
                            ProxyTelemetryBus.log(LogLevel.WARN, "mTLS", "活跃会话超过 60s 未收到服务端响应，重连隧道")
                            closeAll("60s 读超时")
                            break
                        }
                    }
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: Throwable) {
                }
            }
        }

        fun closeAll(reason: String) {
            if (!alive.compareAndSet(true, false)) return
            ProxyTelemetryBus.log(LogLevel.INFO, "mTLS", "关闭复用通道: $reason")
            for ((_, deferred) in pendingConnects) {
                deferred.complete(false)
            }
            pendingConnects.clear()
            for ((_, stream) in activeStreams) {
                stream.markClosedInternal()
            }
            activeStreams.clear()
            streamTargets.clear()
            writeQueue.close()
            heartbeatJob?.cancel()
            writerJob?.cancel()
            readerJob?.cancel()
            runCatching { sslSocket.close() }
        }
    }

    private class MuxProxyStream(
        private val token: String,
        private val onWrite: (ByteArray) -> Boolean,
        private val onClose: () -> Unit
    ) : ProxyStream {

        private val inboundChunks = Channel<ByteArray>(capacity = 256)
        private val closed = AtomicBoolean(false)
        private var currentChunk: ByteArray? = null
        private var currentOffset: Int = 0
        @Volatile
        private var readTimeoutMs: Int = 0

        fun deliverUpstreamData(data: ByteArray) {
            if (closed.get() || data.isEmpty()) return
            inboundChunks.trySend(data)
        }

        fun markClosedInternal() {
            if (closed.compareAndSet(false, true)) {
                inboundChunks.close()
            }
        }

        override fun read(buffer: ByteArray): Int {
            while (true) {
                val active = currentChunk
                if (active != null && currentOffset < active.size) {
                    val toCopy = minOf(buffer.size, active.size - currentOffset)
                    System.arraycopy(active, currentOffset, buffer, 0, toCopy)
                    currentOffset += toCopy
                    if (currentOffset >= active.size) {
                        currentChunk = null
                        currentOffset = 0
                    }
                    return toCopy
                }

                val next = runBlocking {
                    val timeout = readTimeoutMs
                    if (timeout > 0) {
                        try {
                            withTimeout(timeout.toLong()) {
                                inboundChunks.receiveCatching().getOrNull()
                            }
                        } catch (_: Throwable) {
                            throw SocketTimeoutException("Mux stream read timed out")
                        }
                    } else {
                        inboundChunks.receiveCatching().getOrNull()
                    }
                } ?: return -1

                currentChunk = next
                currentOffset = 0
            }
        }

        override fun write(data: ByteArray) {
            if (closed.get()) throw IOException("Mux stream $token is closed")
            if (data.isEmpty()) return
            if (!onWrite(data)) {
                throw IOException("Failed to enqueue TRANSFER_DATA for stream $token")
            }
        }

        override fun setReadTimeoutMs(timeoutMs: Int) {
            readTimeoutMs = timeoutMs
        }

        override fun close() {
            if (closed.compareAndSet(false, true)) {
                inboundChunks.close()
                onClose()
            }
        }
    }

    companion object {
        private const val HANDSHAKE_TIMEOUT_MS = 10_000
        private const val STREAM_OPEN_TIMEOUT_MS = 10_000L
        private const val WRITE_IDLE_HEARTBEAT_MS = 20_000L
        private const val READ_IDLE_TIMEOUT_MS = 60_000L
    }
}
