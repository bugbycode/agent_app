package com.example.vpn.packet

object IpPacketCodec {
    const val PROTO_ICMP = 1
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17

    const val TCP_FIN = 0x01
    const val TCP_SYN = 0x02
    const val TCP_RST = 0x04
    const val TCP_PSH = 0x08
    const val TCP_ACK = 0x10
    const val TCP_URG = 0x20

    private val EMPTY_BYTES = ByteArray(0)

    data class IpV4Header(
        val version: Int,
        val ihlBytes: Int,
        val totalLength: Int,
        val identification: Int,
        val ttl: Int,
        val protocol: Int,
        val srcIp: Int,
        val dstIp: Int
    )

    data class TcpSegment(
        val srcPort: Int,
        val dstPort: Int,
        val seqNum: Long,
        val ackNum: Long,
        val dataOffsetBytes: Int,
        val flags: Int,
        val windowSize: Int,
        val payload: ByteArray
    ) {
        val hasSyn: Boolean get() = (flags and TCP_SYN) != 0
        val hasAck: Boolean get() = (flags and TCP_ACK) != 0
        val hasFin: Boolean get() = (flags and TCP_FIN) != 0
        val hasRst: Boolean get() = (flags and TCP_RST) != 0
        val hasPsh: Boolean get() = (flags and TCP_PSH) != 0
    }

    data class UdpDatagram(
        val srcPort: Int,
        val dstPort: Int,
        val length: Int,
        val payload: ByteArray
    )

    sealed interface ParsedPacket {
        val ip: IpV4Header

        data class Tcp(override val ip: IpV4Header, val tcp: TcpSegment) : ParsedPacket
        data class Udp(override val ip: IpV4Header, val udp: UdpDatagram) : ParsedPacket
        data class Other(override val ip: IpV4Header) : ParsedPacket
    }

    fun parseIpV4(buffer: ByteArray, length: Int): ParsedPacket? {
        if (length < 20) return null
        val versionAndIhl = buffer[0].toInt() and 0xFF
        val version = versionAndIhl ushr 4
        if (version != 4) return null

        val ihlBytes = (versionAndIhl and 0x0F) * 4
        if (ihlBytes < 20 || length < ihlBytes) return null

        val totalLength = readU16(buffer, 2).coerceAtMost(length)
        if (totalLength < ihlBytes) return null

        val identification = readU16(buffer, 4)
        val ttl = buffer[8].toInt() and 0xFF
        val protocol = buffer[9].toInt() and 0xFF
        val srcIp = readI32(buffer, 12)
        val dstIp = readI32(buffer, 16)

        val ipHeader = IpV4Header(
            version = version,
            ihlBytes = ihlBytes,
            totalLength = totalLength,
            identification = identification,
            ttl = ttl,
            protocol = protocol,
            srcIp = srcIp,
            dstIp = dstIp
        )

        return when (protocol) {
            PROTO_TCP -> {
                if (totalLength < ihlBytes + 20) return null
                val srcPort = readU16(buffer, ihlBytes)
                val dstPort = readU16(buffer, ihlBytes + 2)
                val seqNum = readU32(buffer, ihlBytes + 4)
                val ackNum = readU32(buffer, ihlBytes + 8)
                val dataOffsetWords = (buffer[ihlBytes + 12].toInt() ushr 4) and 0x0F
                val dataOffsetBytes = dataOffsetWords * 4
                if (dataOffsetBytes < 20 || totalLength < ihlBytes + dataOffsetBytes) return null
                val flags = buffer[ihlBytes + 13].toInt() and 0x3F
                val windowSize = readU16(buffer, ihlBytes + 14)
                val payloadStart = ihlBytes + dataOffsetBytes
                val payloadLen = (totalLength - payloadStart).coerceAtLeast(0)
                val payload = if (payloadLen > 0) {
                    buffer.copyOfRange(payloadStart, payloadStart + payloadLen)
                } else {
                    EMPTY_BYTES
                }
                ParsedPacket.Tcp(
                    ip = ipHeader,
                    tcp = TcpSegment(
                        srcPort = srcPort,
                        dstPort = dstPort,
                        seqNum = seqNum,
                        ackNum = ackNum,
                        dataOffsetBytes = dataOffsetBytes,
                        flags = flags,
                        windowSize = windowSize,
                        payload = payload
                    )
                )
            }
            PROTO_UDP -> {
                if (totalLength < ihlBytes + 8) return null
                val srcPort = readU16(buffer, ihlBytes)
                val dstPort = readU16(buffer, ihlBytes + 2)
                val udpLength = readU16(buffer, ihlBytes + 4)
                val payloadStart = ihlBytes + 8
                val availableLen = (totalLength - payloadStart).coerceAtLeast(0)
                val declaredPayloadLen = (udpLength - 8).coerceAtLeast(0).coerceAtMost(availableLen)
                val payload = if (declaredPayloadLen > 0) {
                    buffer.copyOfRange(payloadStart, payloadStart + declaredPayloadLen)
                } else {
                    EMPTY_BYTES
                }
                ParsedPacket.Udp(
                    ip = ipHeader,
                    udp = UdpDatagram(
                        srcPort = srcPort,
                        dstPort = dstPort,
                        length = udpLength,
                        payload = payload
                    )
                )
            }
            else -> ParsedPacket.Other(ipHeader)
        }
    }

    fun buildTcpPacket(
        srcIp: Int,
        dstIp: Int,
        srcPort: Int,
        dstPort: Int,
        seqNum: Long,
        ackNum: Long,
        flags: Int,
        windowSize: Int = 65535,
        payload: ByteArray = EMPTY_BYTES,
        ipId: Int = 0
    ): ByteArray {
        val ipHeaderLen = 20
        val tcpHeaderLen = 20
        val totalLen = ipHeaderLen + tcpHeaderLen + payload.size
        val packet = ByteArray(totalLen)

        // IPv4 header
        packet[0] = 0x45.toByte()
        packet[1] = 0x00
        writeU16(packet, 2, totalLen)
        writeU16(packet, 4, ipId and 0xFFFF)
        writeU16(packet, 6, 0x4000) // Don't Fragment
        packet[8] = 64.toByte() // TTL
        packet[9] = PROTO_TCP.toByte()
        writeI32(packet, 12, srcIp)
        writeI32(packet, 16, dstIp)
        val ipChecksum = computeIpChecksum(packet, ipHeaderLen)
        writeU16(packet, 10, ipChecksum)

        // TCP header
        writeU16(packet, 20, srcPort)
        writeU16(packet, 22, dstPort)
        writeU32(packet, 24, seqNum)
        writeU32(packet, 28, ackNum)
        packet[32] = ((tcpHeaderLen / 4) shl 4).toByte()
        packet[33] = (flags and 0x3F).toByte()
        writeU16(packet, 34, windowSize.coerceIn(0, 65535))
        // Checksum (36..37) and urgent pointer (38..39) remain 0 before calculation

        if (payload.isNotEmpty()) {
            System.arraycopy(payload, 0, packet, 40, payload.size)
        }

        val tcpChecksum = computeTransportChecksum(
            packet = packet,
            ihlBytes = ipHeaderLen,
            protocol = PROTO_TCP,
            transportLen = tcpHeaderLen + payload.size
        )
        writeU16(packet, 36, tcpChecksum)

        return packet
    }

    fun buildUdpPacket(
        srcIp: Int,
        dstIp: Int,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
        ipId: Int = 0
    ): ByteArray {
        val ipHeaderLen = 20
        val udpLen = 8 + payload.size
        val totalLen = ipHeaderLen + udpLen
        val packet = ByteArray(totalLen)

        // IPv4 header
        packet[0] = 0x45.toByte()
        packet[1] = 0x00
        writeU16(packet, 2, totalLen)
        writeU16(packet, 4, ipId and 0xFFFF)
        writeU16(packet, 6, 0x4000)
        packet[8] = 64.toByte()
        packet[9] = PROTO_UDP.toByte()
        writeI32(packet, 12, srcIp)
        writeI32(packet, 16, dstIp)
        val ipChecksum = computeIpChecksum(packet, ipHeaderLen)
        writeU16(packet, 10, ipChecksum)

        // UDP header
        writeU16(packet, 20, srcPort)
        writeU16(packet, 22, dstPort)
        writeU16(packet, 24, udpLen)
        if (payload.isNotEmpty()) {
            System.arraycopy(payload, 0, packet, 28, payload.size)
        }

        val udpChecksum = computeTransportChecksum(
            packet = packet,
            ihlBytes = ipHeaderLen,
            protocol = PROTO_UDP,
            transportLen = udpLen
        )
        writeU16(packet, 26, if (udpChecksum == 0) 0xFFFF else udpChecksum)

        return packet
    }

    fun computeIpChecksum(packet: ByteArray, ihlBytes: Int): Int {
        var sum = 0L
        var i = 0
        while (i < ihlBytes) {
            if (i != 10) {
                sum += readU16(packet, i)
            }
            i += 2
        }
        return foldChecksum(sum)
    }

    fun computeTransportChecksum(
        packet: ByteArray,
        ihlBytes: Int,
        protocol: Int,
        transportLen: Int
    ): Int {
        var sum = 0L
        // Pseudo-header: srcIp (12..15), dstIp (16..19), zero+proto, transportLen
        sum += readU16(packet, 12)
        sum += readU16(packet, 14)
        sum += readU16(packet, 16)
        sum += readU16(packet, 18)
        sum += (protocol and 0xFF)
        sum += (transportLen and 0xFFFF)

        val end = ihlBytes + transportLen
        var i = ihlBytes
        val checksumFieldOffset = when (protocol) {
            PROTO_TCP -> ihlBytes + 16
            PROTO_UDP -> ihlBytes + 6
            else -> -1
        }
        while (i + 1 < end) {
            if (i != checksumFieldOffset) {
                sum += readU16(packet, i)
            }
            i += 2
        }
        if (i < end) {
            sum += ((packet[i].toInt() and 0xFF) shl 8)
        }
        return foldChecksum(sum)
    }

    private fun foldChecksum(initialSum: Long): Int {
        var sum = initialSum
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    fun ipIntToString(ip: Int): String {
        return "${(ip ushr 24) and 0xFF}.${(ip ushr 16) and 0xFF}.${(ip ushr 8) and 0xFF}.${ip and 0xFF}"
    }

    fun ipStringToInt(ip: String): Int {
        val parts = ip.split('.')
        require(parts.size == 4) { "Invalid IPv4 string: $ip" }
        return ((parts[0].toInt() and 0xFF) shl 24) or
            ((parts[1].toInt() and 0xFF) shl 16) or
            ((parts[2].toInt() and 0xFF) shl 8) or
            (parts[3].toInt() and 0xFF)
    }

    fun isPrivateOrReservedIp(ip: Int): Boolean {
        val b0 = (ip ushr 24) and 0xFF
        val b1 = (ip ushr 16) and 0xFF
        return when {
            b0 == 10 -> true // 10.0.0.0/8 (includes TUN 10.0.0.2)
            b0 == 127 -> true // 127.0.0.0/8 loopback
            b0 == 172 && b1 in 16..31 -> true // 172.16.0.0/12
            b0 == 192 && b1 == 168 -> true // 192.168.0.0/16
            b0 == 169 && b1 == 254 -> true // 169.254.0.0/16 link-local
            b0 in 224..255 -> true // multicast & broadcast
            else -> false
        }
    }

    private fun readU16(buf: ByteArray, offset: Int): Int {
        return ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)
    }

    private fun readI32(buf: ByteArray, offset: Int): Int {
        return ((buf[offset].toInt() and 0xFF) shl 24) or
            ((buf[offset + 1].toInt() and 0xFF) shl 16) or
            ((buf[offset + 2].toInt() and 0xFF) shl 8) or
            (buf[offset + 3].toInt() and 0xFF)
    }

    private fun readU32(buf: ByteArray, offset: Int): Long {
        return (((buf[offset].toLong() and 0xFFL) shl 24) or
            ((buf[offset + 1].toLong() and 0xFFL) shl 16) or
            ((buf[offset + 2].toLong() and 0xFFL) shl 8) or
            (buf[offset + 3].toLong() and 0xFFL))
    }

    private fun writeU16(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 1] = (value and 0xFF).toByte()
    }

    private fun writeI32(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = ((value ushr 24) and 0xFF).toByte()
        buf[offset + 1] = ((value ushr 16) and 0xFF).toByte()
        buf[offset + 2] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 3] = (value and 0xFF).toByte()
    }

    private fun writeU32(buf: ByteArray, offset: Int, value: Long) {
        buf[offset] = ((value ushr 24) and 0xFFL).toByte()
        buf[offset + 1] = ((value ushr 16) and 0xFFL).toByte()
        buf[offset + 2] = ((value ushr 8) and 0xFFL).toByte()
        buf[offset + 3] = (value and 0xFFL).toByte()
    }
}
