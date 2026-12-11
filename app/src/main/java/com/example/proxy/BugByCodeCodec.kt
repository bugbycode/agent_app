package com.example.proxy

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.TimeZone

/**
 * Exact binary wire codec matching com.bugbycode.handler.MessageEncoder / MessageDecoder:
 * [type(1B)] [totalLength(4B)] [timeLen(4B)=8] [time(8B)] [tzLen(4B)] [tz(UTF-8)] [tokenLen(4B)] [token(bytes)] [bodyLen(4B)] [body(bytes)]
 */
object BugByCodeCodec {

    const val MAX_FRAME_LENGTH = 4 * 1024 * 1024

    enum class FrameType(val code: Int, val label: String) {
        HEARTBEAT(0, "心跳通信"),
        CONNECTION(1, "连接目标设备"),
        CONNECTION_SUCCESS(2, "连接成功"),
        CONNECTION_ERROR(3, "连接失败"),
        TRANSFER_DATA(4, "流量转发"),
        CLOSE_CONNECTION(5, "断开与目标设备的连接");

        companion object {
            fun fromCode(code: Int): FrameType {
                return entries.firstOrNull { it.code == code }
                    ?: throw IOException("Unknown MessageType code: $code")
            }
        }
    }

    data class Frame(
        val type: FrameType,
        val token: String = DEFAULT_EMPTY_TOKEN,
        val targetHost: String? = null,
        val targetPort: Int = 0,
        val data: ByteArray = EMPTY_BYTES,
        val timeMillis: Long = System.currentTimeMillis(),
        val timezone: String = TimeZone.getDefault().id
    )

    private val EMPTY_BYTES = ByteArray(0)
    private val HEX_CHARS = "0123456789abcdef".toCharArray()
    private val random = SecureRandom()
    const val DEFAULT_EMPTY_TOKEN = "00000000000000000000000000000000"

    fun generateTokenHex(): String {
        val bytes = ByteArray(16)
        random.nextBytes(bytes)
        return bytesToHex(bytes)
    }

    fun encodeFrame(frame: Frame): ByteArray {
        val timeBytes = longToBigEndianBytes(frame.timeMillis)
        val tzBytes = frame.timezone.toByteArray(StandardCharsets.UTF_8)
        val tokenBytes = if (frame.token.isBlank()) {
            ByteArray(16)
        } else {
            hexToBytes(frame.token)
        }

        val bodyBytes: ByteArray = when (frame.type) {
            FrameType.HEARTBEAT -> EMPTY_BYTES
            FrameType.CONNECTION -> {
                val host = frame.targetHost
                    ?: throw IllegalArgumentException("CONNECTION frame requires targetHost")
                val hostBytes = host.toByteArray(StandardCharsets.UTF_8)
                val port = frame.targetPort and 0xFFFF
                ByteArray(2 + hostBytes.size).also { out ->
                    out[0] = ((port ushr 8) and 0xFF).toByte()
                    out[1] = (port and 0xFF).toByte()
                    System.arraycopy(hostBytes, 0, out, 2, hostBytes.size)
                }
            }
            FrameType.TRANSFER_DATA -> frame.data
            FrameType.CONNECTION_SUCCESS,
            FrameType.CONNECTION_ERROR,
            FrameType.CLOSE_CONNECTION -> EMPTY_BYTES
        }

        val totalLength =
            4 + timeBytes.size +
                4 + tzBytes.size +
                4 + tokenBytes.size +
                4 + bodyBytes.size

        val baos = ByteArrayOutputStream(1 + 4 + totalLength)
        val dos = DataOutputStream(baos)
        dos.writeByte(frame.type.code)
        dos.writeInt(totalLength)
        dos.writeInt(timeBytes.size)
        dos.write(timeBytes)
        dos.writeInt(tzBytes.size)
        dos.write(tzBytes)
        dos.writeInt(tokenBytes.size)
        dos.write(tokenBytes)
        dos.writeInt(bodyBytes.size)
        dos.write(bodyBytes)
        dos.flush()
        return baos.toByteArray()
    }

    fun readFrame(input: InputStream): Frame {
        val dis = DataInputStream(input)
        val rawType = dis.read()
        if (rawType < 0) throw EOFException("Stream closed while reading frame type")
        val frameType = FrameType.fromCode(rawType and 0xFF)
        val totalLength = dis.readInt()
        if (totalLength < 16 || totalLength > MAX_FRAME_LENGTH) {
            throw IOException("Invalid frame totalLength: $totalLength")
        }

        val payload = ByteArray(totalLength)
        dis.readFully(payload)
        return decodePayload(frameType, payload)
    }

    internal fun decodePayload(frameType: FrameType, payload: ByteArray): Frame {
        var offset = 0
        fun readInt(): Int {
            if (offset + 4 > payload.size) throw IOException("Truncated frame integer field")
            val v = ((payload[offset].toInt() and 0xFF) shl 24) or
                ((payload[offset + 1].toInt() and 0xFF) shl 16) or
                ((payload[offset + 2].toInt() and 0xFF) shl 8) or
                (payload[offset + 3].toInt() and 0xFF)
            offset += 4
            return v
        }

        fun readBytes(len: Int): ByteArray {
            if (len < 0 || offset + len > payload.size) {
                throw IOException("Invalid field length $len in frame (remaining=${payload.size - offset})")
            }
            val slice = payload.copyOfRange(offset, offset + len)
            offset += len
            return slice
        }

        val timeLen = readInt()
        val timeBytes = readBytes(timeLen)
        val timeMillis = if (timeBytes.size == 8) bigEndianBytesToLong(timeBytes) else 0L

        val tzLen = readInt()
        val tzBytes = readBytes(tzLen)
        val timezone = String(tzBytes, StandardCharsets.UTF_8)

        val tokenLen = readInt()
        val tokenBytes = readBytes(tokenLen)
        val token = bytesToHex(tokenBytes)

        val bodyLen = readInt()
        val bodyBytes = readBytes(bodyLen)

        return when (frameType) {
            FrameType.CONNECTION -> {
                if (bodyBytes.size < 2) {
                    throw IOException("Malformed CONNECTION body (len=${bodyBytes.size})")
                }
                val port = ((bodyBytes[0].toInt() and 0xFF) shl 8) or (bodyBytes[1].toInt() and 0xFF)
                val host = String(bodyBytes, 2, bodyBytes.size - 2, StandardCharsets.UTF_8)
                Frame(
                    type = frameType,
                    token = token,
                    targetHost = host,
                    targetPort = port,
                    timeMillis = timeMillis,
                    timezone = timezone
                )
            }
            FrameType.TRANSFER_DATA -> Frame(
                type = frameType,
                token = token,
                data = bodyBytes,
                timeMillis = timeMillis,
                timezone = timezone
            )
            else -> Frame(
                type = frameType,
                token = token,
                timeMillis = timeMillis,
                timezone = timezone
            )
        }
    }

    fun longToBigEndianBytes(value: Long): ByteArray {
        return byteArrayOf(
            (value ushr 56).toByte(),
            (value ushr 48).toByte(),
            (value ushr 40).toByte(),
            (value ushr 32).toByte(),
            (value ushr 24).toByte(),
            (value ushr 16).toByte(),
            (value ushr 8).toByte(),
            value.toByte()
        )
    }

    fun bigEndianBytesToLong(buf: ByteArray): Long {
        require(buf.size == 8) { "Expected 8 bytes for long, got ${buf.size}" }
        return ((buf[0].toLong() and 0xFFL) shl 56) or
            ((buf[1].toLong() and 0xFFL) shl 48) or
            ((buf[2].toLong() and 0xFFL) shl 40) or
            ((buf[3].toLong() and 0xFFL) shl 32) or
            ((buf[4].toLong() and 0xFFL) shl 24) or
            ((buf[5].toLong() and 0xFFL) shl 16) or
            ((buf[6].toLong() and 0xFFL) shl 8) or
            (buf[7].toLong() and 0xFFL)
    }

    fun bytesToHex(bytes: ByteArray): String {
        val chars = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            chars[i * 2] = HEX_CHARS[v ushr 4]
            chars[i * 2 + 1] = HEX_CHARS[v and 0x0F]
        }
        return String(chars)
    }

    fun hexToBytes(hex: String): ByteArray {
        val clean = hex.trim()
        if (clean.isEmpty() || clean.length % 2 != 0) return EMPTY_BYTES
        val result = ByteArray(clean.length / 2)
        for (i in result.indices) {
            val hi = hexDigit(clean[i * 2])
            val lo = hexDigit(clean[i * 2 + 1])
            result[i] = ((hi shl 4) or lo).toByte()
        }
        return result
    }

    private fun hexDigit(c: Char): Int = when (c) {
        in '0'..'9' -> c - '0'
        in 'a'..'f' -> c - 'a' + 10
        in 'A'..'F' -> c - 'A' + 10
        else -> 0
    }
}
