package com.example.proxy

import com.example.model.LogLevel
import com.example.model.ProxyProtocol
import com.example.model.ProxyServerProfile
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets

interface ProxyStream : Closeable {
    fun read(buffer: ByteArray): Int
    suspend fun readSuspending(buffer: ByteArray): Int = read(buffer)
    fun write(data: ByteArray)
    suspend fun writeSuspending(data: ByteArray) = write(data)
    fun setReadTimeoutMs(timeoutMs: Int)
    fun shutdownOutput() {}
}

class SocketProxyStream(
    private val socket: Socket,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) : ProxyStream {
    private val input = socket.getInputStream()
    private val output = socket.getOutputStream()

    override fun read(buffer: ByteArray): Int {
        return input.read(buffer)
    }

    override suspend fun readSuspending(buffer: ByteArray): Int = withContext(ioDispatcher) {
        input.read(buffer)
    }

    override fun write(data: ByteArray) {
        output.write(data)
        output.flush()
    }

    override suspend fun writeSuspending(data: ByteArray) = withContext(ioDispatcher) {
        output.write(data)
        output.flush()
    }

    override fun setReadTimeoutMs(timeoutMs: Int) {
        socket.soTimeout = timeoutMs
    }

    override fun shutdownOutput() {
        runCatching {
            if (!socket.isClosed && !socket.isOutputShutdown) {
                socket.shutdownOutput()
            }
        }
    }

    override fun close() {
        runCatching { socket.close() }
    }
}

interface ProxyTunnelClient {
    val profile: ProxyServerProfile

    suspend fun connectIfNeeded(socketProtector: ((Socket) -> Boolean)? = null) {}

    suspend fun openStream(
        targetHost: String,
        targetPort: Int,
        socketProtector: ((Socket) -> Boolean)? = null
    ): ProxyStream

    suspend fun testServerHandshake(timeoutMs: Int = 5000): Result<Long>

    fun shutdown() {}
}

object ProxyClientFactory {
    fun create(profile: ProxyServerProfile): ProxyTunnelClient {
        return when (profile.protocol) {
            ProxyProtocol.MTLS_MUX -> MtlsMuxTunnelClient(profile)
            ProxyProtocol.SOCKS5 -> Socks5TunnelClient(profile)
            ProxyProtocol.HTTP_CONNECT -> HttpConnectTunnelClient(profile)
        }
    }
}

class Socks5TunnelClient(override val profile: ProxyServerProfile) : ProxyTunnelClient {

    override suspend fun openStream(
        targetHost: String,
        targetPort: Int,
        socketProtector: ((Socket) -> Boolean)?
    ): ProxyStream = withContext(Dispatchers.IO) {
        val socket = Socket()
        try {
            if (socketProtector != null && !socketProtector(socket)) {
                throw IOException("VpnService.protect() failed for SOCKS5 socket")
            }
            socket.tcpNoDelay = true
            socket.soTimeout = CONNECT_TIMEOUT_MS
            socket.connect(InetSocketAddress(profile.host, profile.port), CONNECT_TIMEOUT_MS)

            val output = socket.getOutputStream()
            val input = socket.getInputStream()

            output.write(buildGreetingPacket(profile.hasCredentials))
            output.flush()

            val version = input.read()
            val method = input.read()
            if (version != 0x05) {
                throw IOException("Invalid SOCKS version from server: $version")
            }
            when (method) {
                0x00 -> Unit
                0x02 -> {
                    if (!profile.hasCredentials) {
                        throw IOException("SOCKS5 server requires username/password authentication")
                    }
                    output.write(buildUsernamePasswordPacket(profile.username, profile.password))
                    output.flush()
                    val authVer = input.read()
                    val authStatus = input.read()
                    if (authVer != 0x01 || authStatus != 0x00) {
                        throw IOException("SOCKS5 authentication failed (status=$authStatus)")
                    }
                }
                0xFF -> throw IOException("SOCKS5 server rejected authentication methods (0xFF)")
                else -> throw IOException("Unsupported SOCKS5 auth method: $method")
            }

            output.write(buildConnectPacket(targetHost, targetPort))
            output.flush()

            val repVer = input.read()
            val repCode = input.read()
            val repRsv = input.read()
            val atyp = input.read()
            if (repVer != 0x05 || repRsv < 0 || atyp < 0) {
                throw IOException("Malformed SOCKS5 CONNECT reply")
            }
            when (atyp) {
                0x01 -> readExact(input, 4)
                0x03 -> {
                    val domainLen = input.read()
                    if (domainLen < 0) throw EOFException("Unexpected EOF reading BND.ADDR length")
                    readExact(input, domainLen)
                }
                0x04 -> readExact(input, 16)
                else -> throw IOException("Unknown SOCKS5 address type in reply: $atyp")
            }
            readExact(input, 2)

            if (repCode != 0x00) {
                throw IOException("SOCKS5 CONNECT failed: ${describeReplyCode(repCode)}")
            }

            socket.soTimeout = 0
            ProxyTelemetryBus.log(
                LogLevel.PROTOCOL,
                "SOCKS5",
                "隧道建连成功 -> $targetHost:$targetPort (节点 ${profile.endpoint})"
            )
            SocketProxyStream(socket)
        } catch (t: Throwable) {
            ProxyTelemetryBus.log(
                LogLevel.WARN,
                "SOCKS5",
                "隧道建连失败 -> $targetHost:$targetPort (节点 ${profile.endpoint}): ${t.message ?: t.javaClass.simpleName}"
            )
            runCatching { socket.close() }
            throw t
        }
    }

    override suspend fun testServerHandshake(timeoutMs: Int): Result<Long> = withContext(Dispatchers.IO) {
        val start = System.currentTimeMillis()
        val socket = Socket()
        try {
            socket.tcpNoDelay = true
            socket.soTimeout = timeoutMs
            socket.connect(InetSocketAddress(profile.host, profile.port), timeoutMs)
            val output = socket.getOutputStream()
            val input = socket.getInputStream()

            output.write(buildGreetingPacket(profile.hasCredentials))
            output.flush()
            val ver = input.read()
            val method = input.read()
            if (ver != 0x05) {
                return@withContext Result.failure(IOException("服务端返回非 SOCKS5 协议响应 (ver=$ver)"))
            }
            if (method == 0x02) {
                if (!profile.hasCredentials) {
                    return@withContext Result.failure(IOException("服务端要求用户名/密码认证"))
                }
                output.write(buildUsernamePasswordPacket(profile.username, profile.password))
                output.flush()
                val authVer = input.read()
                val authStatus = input.read()
                if (authVer != 0x01 || authStatus != 0x00) {
                    return@withContext Result.failure(IOException("SOCKS5 账号或密码认证失败"))
                }
            } else if (method == 0xFF) {
                return@withContext Result.failure(IOException("SOCKS5 服务端拒绝当前认证方式"))
            }
            val elapsed = (System.currentTimeMillis() - start).coerceAtLeast(1L)
            Result.success(elapsed)
        } catch (t: Throwable) {
            Result.failure(t)
        } finally {
            runCatching { socket.close() }
        }
    }

    companion object {
        private const val CONNECT_TIMEOUT_MS = 8000

        fun buildGreetingPacket(includeUserPass: Boolean): ByteArray {
            return if (includeUserPass) {
                byteArrayOf(0x05, 0x02, 0x00, 0x02)
            } else {
                byteArrayOf(0x05, 0x01, 0x00)
            }
        }

        fun buildUsernamePasswordPacket(username: String, password: String): ByteArray {
            val userBytes = username.toByteArray(StandardCharsets.UTF_8)
            val passBytes = password.toByteArray(StandardCharsets.UTF_8)
            val out = ByteArrayOutputStream(3 + userBytes.size + passBytes.size)
            out.write(0x01)
            out.write(userBytes.size.coerceAtMost(255))
            out.write(userBytes, 0, userBytes.size.coerceAtMost(255))
            out.write(passBytes.size.coerceAtMost(255))
            out.write(passBytes, 0, passBytes.size.coerceAtMost(255))
            return out.toByteArray()
        }

        fun buildConnectPacket(targetHost: String, targetPort: Int): ByteArray {
            val out = ByteArrayOutputStream()
            out.write(0x05)
            out.write(0x01)
            out.write(0x00)

            val ipv4Bytes = parseNumericIpv4(targetHost)
            if (ipv4Bytes != null) {
                out.write(0x01)
                out.write(ipv4Bytes)
            } else {
                val hostBytes = targetHost.toByteArray(StandardCharsets.UTF_8)
                out.write(0x03)
                out.write(hostBytes.size.coerceAtMost(255))
                out.write(hostBytes, 0, hostBytes.size.coerceAtMost(255))
            }

            out.write((targetPort ushr 8) and 0xFF)
            out.write(targetPort and 0xFF)
            return out.toByteArray()
        }

        private fun parseNumericIpv4(host: String): ByteArray? {
            val parts = host.split('.')
            if (parts.size != 4) return null
            val bytes = ByteArray(4)
            for (i in 0 until 4) {
                val value = parts[i].toIntOrNull() ?: return null
                if (value !in 0..255) return null
                bytes[i] = value.toByte()
            }
            return bytes
        }

        private fun readExact(input: InputStream, count: Int): ByteArray {
            val buffer = ByteArray(count)
            var offset = 0
            while (offset < count) {
                val read = input.read(buffer, offset, count - offset)
                if (read < 0) throw EOFException("Unexpected EOF from SOCKS5 server")
                offset += read
            }
            return buffer
        }

        private fun describeReplyCode(code: Int): String = when (code) {
            0x01 -> "General SOCKS server failure (0x01)"
            0x02 -> "Connection not allowed by ruleset (0x02)"
            0x03 -> "Network unreachable (0x03)"
            0x04 -> "Host unreachable (0x04)"
            0x05 -> "Connection refused (0x05)"
            0x06 -> "TTL expired (0x06)"
            0x07 -> "Command not supported (0x07)"
            0x08 -> "Address type not supported (0x08)"
            else -> "Reply code 0x${code.toString(16)}"
        }
    }
}

class HttpConnectTunnelClient(override val profile: ProxyServerProfile) : ProxyTunnelClient {

    override suspend fun openStream(
        targetHost: String,
        targetPort: Int,
        socketProtector: ((Socket) -> Boolean)?
    ): ProxyStream = withContext(Dispatchers.IO) {
        val socket = Socket()
        try {
            if (socketProtector != null && !socketProtector(socket)) {
                throw IOException("VpnService.protect() failed for HTTP proxy socket")
            }
            socket.tcpNoDelay = true
            socket.soTimeout = CONNECT_TIMEOUT_MS
            socket.connect(InetSocketAddress(profile.host, profile.port), CONNECT_TIMEOUT_MS)

            val output = socket.getOutputStream()
            val input = socket.getInputStream()

            val req = buildConnectRequest(
                targetHost = targetHost,
                targetPort = targetPort,
                username = profile.username,
                password = profile.password
            )
            output.write(req.toByteArray(StandardCharsets.ISO_8859_1))
            output.flush()

            val statusHeader = readHttpHeaderBlock(input)
            val statusLine = statusHeader.lineSequence().firstOrNull().orEmpty()
            val statusCode = parseStatusCode(statusLine)
            if (statusCode !in 200..299) {
                throw IOException("HTTP CONNECT rejected: $statusLine")
            }

            socket.soTimeout = 0
            ProxyTelemetryBus.log(
                LogLevel.PROTOCOL,
                "HTTP-CONNECT",
                "隧道建连成功 -> $targetHost:$targetPort (节点 ${profile.endpoint})"
            )
            SocketProxyStream(socket)
        } catch (t: Throwable) {
            ProxyTelemetryBus.log(
                LogLevel.WARN,
                "HTTP-CONNECT",
                "隧道建连失败 -> $targetHost:$targetPort (节点 ${profile.endpoint}): ${t.message ?: t.javaClass.simpleName}"
            )
            runCatching { socket.close() }
            throw t
        }
    }

    override suspend fun testServerHandshake(timeoutMs: Int): Result<Long> = withContext(Dispatchers.IO) {
        val start = System.currentTimeMillis()
        val socket = Socket()
        try {
            socket.tcpNoDelay = true
            socket.soTimeout = timeoutMs
            socket.connect(InetSocketAddress(profile.host, profile.port), timeoutMs)
            val output = socket.getOutputStream()
            val input = socket.getInputStream()
            val probe = buildString {
                append("OPTIONS * HTTP/1.1\r\n")
                append("Host: ${profile.host}:${profile.port}\r\n")
                if (profile.hasCredentials) {
                    val token = encodeBasicAuth(profile.username, profile.password)
                    append("Proxy-Authorization: Basic $token\r\n")
                }
                append("Connection: close\r\n\r\n")
            }
            output.write(probe.toByteArray(StandardCharsets.ISO_8859_1))
            output.flush()
            socket.soTimeout = 1500
            runCatching {
                val header = readHttpHeaderBlock(input)
                val code = parseStatusCode(header.lineSequence().firstOrNull().orEmpty())
                if (code == 407) {
                    return@withContext Result.failure(IOException("HTTP 代理认证失败 (407 Proxy Authentication Required)"))
                }
            }
            val elapsed = (System.currentTimeMillis() - start).coerceAtLeast(1L)
            Result.success(elapsed)
        } catch (t: Throwable) {
            Result.failure(t)
        } finally {
            runCatching { socket.close() }
        }
    }

    companion object {
        private const val CONNECT_TIMEOUT_MS = 8000

        fun buildConnectRequest(
            targetHost: String,
            targetPort: Int,
            username: String = "",
            password: String = ""
        ): String = buildString {
            append("CONNECT $targetHost:$targetPort HTTP/1.1\r\n")
            append("Host: $targetHost:$targetPort\r\n")
            append("Proxy-Connection: keep-alive\r\n")
            if (username.isNotBlank()) {
                val token = encodeBasicAuth(username, password)
                append("Proxy-Authorization: Basic $token\r\n")
            }
            append("\r\n")
        }

        private fun encodeBasicAuth(username: String, password: String): String {
            val raw = "$username:$password".toByteArray(StandardCharsets.UTF_8)
            return encodeBase64(raw)
        }

        private fun encodeBase64(input: ByteArray): String {
            val table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
            val out = StringBuilder(((input.size + 2) / 3) * 4)
            var i = 0
            while (i < input.size) {
                val b0 = input[i].toInt() and 0xFF
                val hasB1 = i + 1 < input.size
                val hasB2 = i + 2 < input.size
                val b1 = if (hasB1) input[i + 1].toInt() and 0xFF else 0
                val b2 = if (hasB2) input[i + 2].toInt() and 0xFF else 0

                out.append(table[b0 ushr 2])
                out.append(table[((b0 and 0x03) shl 4) or (b1 ushr 4)])
                out.append(if (hasB1) table[((b1 and 0x0F) shl 2) or (b2 ushr 6)] else '=')
                out.append(if (hasB2) table[b2 and 0x3F] else '=')
                i += 3
            }
            return out.toString()
        }

        private fun readHttpHeaderBlock(input: InputStream): String {
            val headerBytes = ByteArrayOutputStream()
            var state = 0
            while (headerBytes.size() < 16_384) {
                val b = input.read()
                if (b < 0) throw EOFException("Unexpected EOF reading HTTP CONNECT response")
                headerBytes.write(b)
                state = when {
                    state == 0 && b == '\r'.code -> 1
                    state == 1 && b == '\n'.code -> 2
                    state == 2 && b == '\r'.code -> 3
                    state == 3 && b == '\n'.code -> 4
                    b == '\r'.code -> 1
                    else -> 0
                }
                if (state == 4) break
            }
            return headerBytes.toString(StandardCharsets.ISO_8859_1.name())
        }

        fun parseStatusCode(statusLine: String): Int {
            val parts = statusLine.trim().split(' ')
            if (parts.size < 2) return -1
            return parts[1].toIntOrNull() ?: -1
        }
    }
}
