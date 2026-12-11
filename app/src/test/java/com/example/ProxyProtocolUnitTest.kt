package com.example

import com.example.proxy.BugByCodeCodec
import com.example.proxy.BugByCodeCodec.Frame
import com.example.proxy.BugByCodeCodec.FrameType
import com.example.proxy.HttpConnectTunnelClient
import com.example.proxy.Socks5TunnelClient
import com.example.vpn.packet.IpPacketCodec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream

class ProxyProtocolUnitTest {

    @Test
    fun `tcp packet build and parse roundtrip preserves ports seq ack flags and payload`() {
        val srcIp = IpPacketCodec.ipStringToInt("10.0.0.2")
        val dstIp = IpPacketCodec.ipStringToInt("93.184.216.34")
        val payload = "GET / HTTP/1.1\r\n\r\n".toByteArray()

        val raw = IpPacketCodec.buildTcpPacket(
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = 54321,
            dstPort = 443,
            seqNum = 1000L,
            ackNum = 2000L,
            flags = IpPacketCodec.TCP_PSH or IpPacketCodec.TCP_ACK,
            windowSize = 65535,
            payload = payload,
            ipId = 7
        )

        val parsed = IpPacketCodec.parseIpV4(raw, raw.size) as? IpPacketCodec.ParsedPacket.Tcp
        assertNotNull(parsed)
        requireNotNull(parsed)
        assertEquals(srcIp, parsed.ip.srcIp)
        assertEquals(dstIp, parsed.ip.dstIp)
        assertEquals(54321, parsed.tcp.srcPort)
        assertEquals(443, parsed.tcp.dstPort)
        assertEquals(1000L, parsed.tcp.seqNum)
        assertEquals(2000L, parsed.tcp.ackNum)
        assertTrue(parsed.tcp.hasPsh)
        assertTrue(parsed.tcp.hasAck)
        assertFalse(parsed.tcp.hasSyn)
        assertArrayEquals(payload, parsed.tcp.payload)
    }

    @Test
    fun `udp packet build and parse roundtrip preserves dns payload`() {
        val srcIp = IpPacketCodec.ipStringToInt("8.8.8.8")
        val dstIp = IpPacketCodec.ipStringToInt("10.0.0.2")
        val dnsPayload = byteArrayOf(0x12, 0x34, 0x01, 0x00, 0x00, 0x01)

        val raw = IpPacketCodec.buildUdpPacket(
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = 53,
            dstPort = 49152,
            payload = dnsPayload
        )

        val parsed = IpPacketCodec.parseIpV4(raw, raw.size) as? IpPacketCodec.ParsedPacket.Udp
        assertNotNull(parsed)
        requireNotNull(parsed)
        assertEquals(53, parsed.udp.srcPort)
        assertEquals(49152, parsed.udp.dstPort)
        assertArrayEquals(dnsPayload, parsed.udp.payload)
    }

    @Test
    fun `private ip detection accurately classifies lan vs public`() {
        assertTrue(IpPacketCodec.isPrivateOrReservedIp(IpPacketCodec.ipStringToInt("192.168.1.10")))
        assertTrue(IpPacketCodec.isPrivateOrReservedIp(IpPacketCodec.ipStringToInt("10.0.0.2")))
        assertTrue(IpPacketCodec.isPrivateOrReservedIp(IpPacketCodec.ipStringToInt("172.16.5.1")))
        assertFalse(IpPacketCodec.isPrivateOrReservedIp(IpPacketCodec.ipStringToInt("8.8.8.8")))
        assertFalse(IpPacketCodec.isPrivateOrReservedIp(IpPacketCodec.ipStringToInt("1.1.1.1")))
    }

    @Test
    fun `socks5 connect packet encodes ipv4 and port properly`() {
        val pkt = Socks5TunnelClient.buildConnectPacket("93.184.216.34", 443)
        assertArrayEquals(
            byteArrayOf(
                0x05, 0x01, 0x00, 0x01,
                93.toByte(), 184.toByte(), 216.toByte(), 34.toByte(),
                0x01, 0xBB.toByte()
            ),
            pkt
        )
    }

    @Test
    fun `http connect request encodes basic auth accurately`() {
        val req = HttpConnectTunnelClient.buildConnectRequest(
            targetHost = "93.184.216.34",
            targetPort = 443,
            username = "netty",
            password = "secret"
        )
        assertTrue(req.startsWith("CONNECT 93.184.216.34:443 HTTP/1.1\r\n"))
        assertTrue(req.contains("Proxy-Authorization: Basic bmV0dHk6c2VjcmV0\r\n"))
        assertTrue(req.endsWith("\r\n\r\n"))
    }

    @Test
    fun `bugbycode codec encodes and decodes CONNECTION frame matching Netty MessageEncoder`() {
        val token = "0123456789abcdef0123456789abcdef"
        val encoded = BugByCodeCodec.encodeFrame(
            Frame(
                type = FrameType.CONNECTION,
                token = token,
                targetHost = "example.com",
                targetPort = 443,
                timeMillis = 1700000000123L,
                timezone = "Asia/Shanghai"
            )
        )

        // First byte is type=1, next 4 bytes are totalLength matching HandlerConst.LENGTH_FIELD_OFFSET=1
        assertEquals(1, encoded[0].toInt())
        val totalLen = ((encoded[1].toInt() and 0xFF) shl 24) or
            ((encoded[2].toInt() and 0xFF) shl 16) or
            ((encoded[3].toInt() and 0xFF) shl 8) or
            (encoded[4].toInt() and 0xFF)
        assertEquals(encoded.size - 5, totalLen)

        val decoded = BugByCodeCodec.readFrame(ByteArrayInputStream(encoded))
        assertEquals(FrameType.CONNECTION, decoded.type)
        assertEquals(token, decoded.token)
        assertEquals("example.com", decoded.targetHost)
        assertEquals(443, decoded.targetPort)
        assertEquals(1700000000123L, decoded.timeMillis)
        assertEquals("Asia/Shanghai", decoded.timezone)
    }

    @Test
    fun `bugbycode codec encodes and decodes TRANSFER_DATA and HEARTBEAT frames`() {
        val token = BugByCodeCodec.generateTokenHex()
        val payload = byteArrayOf(0x16, 0x03, 0x01, 0x00, 0x2A)
        val dataBytes = BugByCodeCodec.encodeFrame(
            Frame(
                type = FrameType.TRANSFER_DATA,
                token = token,
                data = payload
            )
        )
        val decodedData = BugByCodeCodec.readFrame(ByteArrayInputStream(dataBytes))
        assertEquals(FrameType.TRANSFER_DATA, decodedData.type)
        assertEquals(token, decodedData.token)
        assertArrayEquals(payload, decodedData.data)

        val hbBytes = BugByCodeCodec.encodeFrame(Frame(type = FrameType.HEARTBEAT))
        val decodedHb = BugByCodeCodec.readFrame(ByteArrayInputStream(hbBytes))
        assertEquals(FrameType.HEARTBEAT, decodedHb.type)
        assertEquals(BugByCodeCodec.DEFAULT_EMPTY_TOKEN, decodedHb.token)
    }

    @Test
    fun `ipv6 tcp syn generates valid tcpv6 rst ack reply`() {
        val pkt = ByteArray(60)
        pkt[0] = 0x60.toByte()
        pkt[4] = 0x00
        pkt[5] = 20.toByte()
        pkt[6] = IpPacketCodec.PROTO_TCP.toByte()
        pkt[7] = 64.toByte()
        // src = fd00::2, dst = 2400::1
        pkt[8] = 0xFD.toByte()
        pkt[23] = 0x02
        pkt[24] = 0x24.toByte()
        pkt[39] = 0x01
        // srcPort = 40000, dstPort = 443, seq = 100, SYN
        pkt[40] = (40000 ushr 8).toByte()
        pkt[41] = (40000 and 0xFF).toByte()
        pkt[42] = (443 ushr 8).toByte()
        pkt[43] = (443 and 0xFF).toByte()
        pkt[47] = 100
        pkt[52] = 0x50
        pkt[53] = IpPacketCodec.TCP_SYN.toByte()

        val rst = IpPacketCodec.buildIpV6TcpRstForPacket(pkt, pkt.size)
        assertNotNull(rst)
        requireNotNull(rst)
        assertEquals(6, IpPacketCodec.parseIpVersion(rst, rst.size))
        assertEquals(60, rst.size)
        // Swapped addresses: src starts with 0x24, dst starts with 0xFD
        assertEquals(0x24.toByte(), rst[8])
        assertEquals(0xFD.toByte(), rst[24])
        // RST|ACK flags set
        assertEquals(IpPacketCodec.TCP_RST or IpPacketCodec.TCP_ACK, rst[53].toInt() and 0x3F)
    }

    @Test
    fun `ipv6 udp generates valid icmpv6 unreachable reply`() {
        val pkt = ByteArray(56)
        pkt[0] = 0x60.toByte()
        pkt[4] = 0x00
        pkt[5] = 16.toByte()
        pkt[6] = IpPacketCodec.PROTO_UDP.toByte()
        pkt[7] = 64.toByte()
        pkt[8] = 0xFD.toByte()
        pkt[24] = 0x20.toByte()
        pkt[42] = 0x00
        pkt[43] = 53.toByte()

        val icmp = IpPacketCodec.buildIpV6IcmpUnreachableForUdp(pkt, pkt.size)
        assertNotNull(icmp)
        requireNotNull(icmp)
        assertEquals(6, IpPacketCodec.parseIpVersion(icmp, icmp.size))
        assertEquals(58, icmp[6].toInt() and 0xFF)
        assertEquals(1, icmp[40].toInt() and 0xFF)
        assertEquals(1, icmp[41].toInt() and 0xFF)
    }
}
