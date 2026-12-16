package com.example

import com.example.data.ProxyConfigRepository
import com.example.model.DefaultRoutingMode
import com.example.model.ProxyProtocol
import com.example.model.ProxyServerProfile
import com.example.model.RoutingRule
import com.example.model.RoutingRuleAction
import com.example.proxy.BugByCodeCodec
import com.example.proxy.BugByCodeCodec.Frame
import com.example.proxy.BugByCodeCodec.FrameType
import com.example.proxy.DnsPacketParser
import com.example.proxy.HttpConnectTunnelClient
import com.example.proxy.LocalProbeEvaluator
import com.example.proxy.MtlsMuxTunnelClient
import com.example.proxy.ProxyTunnelManager
import com.example.proxy.RoutingRuleMatcher
import com.example.proxy.Socks5TunnelClient
import com.example.vpn.packet.IpPacketCodec
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.IOException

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

    @Test
    fun `routing rule matcher matches domain wildcard ip cidr and falls back to default mode`() {
        val rules = listOf(
            RoutingRule(id = "1", pattern = "*.google.com", action = RoutingRuleAction.PROXY),
            RoutingRule(id = "2", pattern = "api.github.com", action = RoutingRuleAction.DIRECT),
            RoutingRule(id = "3", pattern = "192.168.10.0/24", action = RoutingRuleAction.PROXY),
            RoutingRule(id = "4", pattern = "223.5.5.5", action = RoutingRuleAction.DIRECT)
        )

        assertEquals(
            RoutingRuleAction.PROXY,
            RoutingRuleMatcher.evaluate(
                domain = "www.google.com",
                ipInt = IpPacketCodec.ipStringToInt("142.250.1.1"),
                rules = rules,
                defaultMode = DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST,
                legacyBypassLan = false
            )
        )
        assertEquals(
            RoutingRuleAction.DIRECT,
            RoutingRuleMatcher.evaluate(
                domain = "api.github.com",
                ipInt = IpPacketCodec.ipStringToInt("20.205.243.168"),
                rules = rules,
                defaultMode = DefaultRoutingMode.PROXY_ALL,
                legacyBypassLan = false
            )
        )
        assertEquals(
            RoutingRuleAction.PROXY,
            RoutingRuleMatcher.evaluate(
                domain = null,
                ipInt = IpPacketCodec.ipStringToInt("192.168.10.88"),
                rules = rules,
                defaultMode = DefaultRoutingMode.DIRECT_ALL,
                legacyBypassLan = false
            )
        )
        assertEquals(
            RoutingRuleAction.DIRECT,
            RoutingRuleMatcher.evaluate(
                domain = null,
                ipInt = IpPacketCodec.ipStringToInt("223.5.5.5"),
                rules = rules,
                defaultMode = DefaultRoutingMode.PROXY_ALL,
                legacyBypassLan = false
            )
        )
        // Unmatched target defaults to AUTO when defaultMode is AUTO_PROBE_LOCAL_FIRST
        assertEquals(
            RoutingRuleAction.AUTO,
            RoutingRuleMatcher.evaluate(
                domain = "example.org",
                ipInt = IpPacketCodec.ipStringToInt("93.184.216.34"),
                rules = rules,
                defaultMode = DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST,
                legacyBypassLan = false
            )
        )
        assertNull(RoutingRuleMatcher.validatePattern("https://*.openai.com/chat"))
        assertNull(RoutingRuleMatcher.validatePattern("example.com:443"))
        assertNull(RoutingRuleMatcher.validatePattern("192.168.10.5:8080"))
        assertNotNull(RoutingRuleMatcher.validatePattern("example.com:99999"))
        assertEquals("*.openai.com", RoutingRuleMatcher.normalizePattern("https://*.OpenAI.com/chat"))
        assertEquals("example.com:443", RoutingRuleMatcher.normalizePattern("https://Example.com:443/api"))
        assertEquals("192.168.10.0/24", RoutingRuleMatcher.normalizePattern("192.168.10.0/24"))

        // Port-specific rules + manual override precedence over autoDetected rules
        val portRules = listOf(
            RoutingRule(id = "a1", pattern = "example.com:443", action = RoutingRuleAction.DIRECT, autoDetected = true),
            RoutingRule(id = "m1", pattern = "*.example.com", action = RoutingRuleAction.PROXY, autoDetected = false),
            RoutingRule(id = "m2", pattern = "sub.example.com:8443", action = RoutingRuleAction.DIRECT, autoDetected = false)
        )
        // Manual wildcard beats auto-detected host:port
        assertEquals(
            RoutingRuleAction.PROXY,
            RoutingRuleMatcher.evaluate(
                domain = "example.com",
                ipInt = IpPacketCodec.ipStringToInt("93.184.216.34"),
                rules = portRules,
                defaultMode = DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST,
                legacyBypassLan = false,
                port = 443
            )
        )
        // More specific manual host:port beats manual wildcard
        assertEquals(
            RoutingRuleAction.DIRECT,
            RoutingRuleMatcher.evaluate(
                domain = "sub.example.com",
                ipInt = IpPacketCodec.ipStringToInt("93.184.216.34"),
                rules = portRules,
                defaultMode = DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST,
                legacyBypassLan = false,
                port = 8443
            )
        )
        // Portless DNS lookup (port = null) does not match port-specific rule
        assertFalse(RoutingRuleMatcher.matches("sub.example.com:8443", "sub.example.com", null, port = null))
    }

    @Test
    fun `dns packet parser extracts query domain and A record ipv4 answers`() {
        // DNS response for "example.com" with compressed answer pointer 0xC00C -> 93.184.216.34
        val dnsResp = byteArrayOf(
            0x12, 0x34, // ID
            0x81.toByte(), 0x80.toByte(), // Flags: response
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x01, // ANCOUNT = 1
            0x00, 0x00, 0x00, 0x00,
            // QNAME: 7 example 3 com 0
            7, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(), 'm'.code.toByte(),
            'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
            3, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
            0,
            0x00, 0x01, // QTYPE A
            0x00, 0x01, // QCLASS IN
            // Answer: pointer to offset 12 (0xC00C)
            0xC0.toByte(), 0x0C,
            0x00, 0x01, // TYPE A
            0x00, 0x01, // CLASS IN
            0x00, 0x00, 0x00, 0x3C, // TTL
            0x00, 0x04, // RDLENGTH = 4
            93.toByte(), 184.toByte(), 216.toByte(), 34.toByte()
        )

        assertEquals("example.com", DnsPacketParser.extractQueryDomain(dnsResp))
        val parsed = DnsPacketParser.extractARecordIps(dnsResp)
        assertNotNull(parsed)
        requireNotNull(parsed)
        assertEquals("example.com", parsed.first)
        assertEquals(listOf(IpPacketCodec.ipStringToInt("93.184.216.34")), parsed.second)
        assertEquals(0, DnsPacketParser.extractResponseCode(dnsResp))
        assertFalse(DnsPacketParser.isHijackedLoopbackResponse(dnsResp))

        // Hijacked 127.0.0.1 answer for example.com should be flagged
        val hijacked = dnsResp.copyOf()
        hijacked[hijacked.size - 4] = 127
        hijacked[hijacked.size - 3] = 0
        hijacked[hijacked.size - 2] = 0
        hijacked[hijacked.size - 1] = 1
        assertTrue(DnsPacketParser.isHijackedLoopbackResponse(hijacked))
    }

    @Test
    fun `local probe evaluator flags 403 gateway errors and loopback hijacks as unreachable`() {
        assertTrue(LocalProbeEvaluator.isHttpPort(80))
        assertTrue(LocalProbeEvaluator.isHttpsPort(443))
        assertFalse(LocalProbeEvaluator.isHttpsPort(22))

        assertEquals(403, LocalProbeEvaluator.parseHttpStatusCode("HTTP/1.1 403 Forbidden"))
        assertEquals(502, LocalProbeEvaluator.parseHttpStatusCode("HTTP/2 502 Bad Gateway"))
        assertNull(LocalProbeEvaluator.parseHttpStatusCode("GARBAGE"))

        // Blocked & gateway unreachable codes must fail local probe -> fall over to proxy
        assertTrue(LocalProbeEvaluator.isBlockedOrUnreachableHttpStatus(403))
        assertTrue(LocalProbeEvaluator.isBlockedOrUnreachableHttpStatus(407))
        assertTrue(LocalProbeEvaluator.isBlockedOrUnreachableHttpStatus(451))
        assertTrue(LocalProbeEvaluator.isBlockedOrUnreachableHttpStatus(502))
        assertTrue(LocalProbeEvaluator.isBlockedOrUnreachableHttpStatus(503))
        assertTrue(LocalProbeEvaluator.isBlockedOrUnreachableHttpStatus(504))
        assertTrue(LocalProbeEvaluator.isBlockedOrUnreachableHttpStatus(522))

        // Normal application statuses are locally reachable
        assertFalse(LocalProbeEvaluator.isBlockedOrUnreachableHttpStatus(200))
        assertFalse(LocalProbeEvaluator.isBlockedOrUnreachableHttpStatus(301))
        assertFalse(LocalProbeEvaluator.isBlockedOrUnreachableHttpStatus(302))
        assertFalse(LocalProbeEvaluator.isBlockedOrUnreachableHttpStatus(401))
        assertFalse(LocalProbeEvaluator.isBlockedOrUnreachableHttpStatus(404))
        assertFalse(LocalProbeEvaluator.isBlockedOrUnreachableHttpStatus(405))

        // Loopback redirect hijack detection
        assertTrue(LocalProbeEvaluator.isLoopbackHijackRedirect(302, "http://127.0.0.1/blocked"))
        assertFalse(LocalProbeEvaluator.isLoopbackHijackRedirect(302, "https://www.example.com/"))
    }

    @Test
    fun `probed proxy rules lock as forced remote forwarding and are never reset or cleared by auto cache actions`() {
        var rules = emptyList<RoutingRule>()

        // 1. Probed remote forwarding -> locked with autoDetected = false
        rules = ProxyConfigRepository.applyAutoDetectedRule(
            current = rules,
            pattern = "blocked.example.com:443",
            action = RoutingRuleAction.PROXY,
            note = "探测本地不可达 · 已锁定强制远程转发",
            now = 1000L
        )
        // 2. Probed local direct -> remains autoDetected = true
        rules = ProxyConfigRepository.applyAutoDetectedRule(
            current = rules,
            pattern = "local.example.com:443",
            action = RoutingRuleAction.DIRECT,
            note = "首次探测: HTTP 200",
            now = 2000L
        )

        val blockedRule = rules.first { it.pattern == "blocked.example.com:443" }
        val localRule = rules.first { it.pattern == "local.example.com:443" }
        assertEquals(RoutingRuleAction.PROXY, blockedRule.action)
        assertFalse(blockedRule.autoDetected)
        assertEquals(RoutingRuleAction.DIRECT, localRule.action)
        assertTrue(localRule.autoDetected)

        // 3. Subsequent auto-probe cannot overwrite locked PROXY rule
        val afterRetryDirect = ProxyConfigRepository.applyAutoDetectedRule(
            current = rules,
            pattern = "blocked.example.com:443",
            action = RoutingRuleAction.DIRECT,
            note = "should not overwrite",
            now = 3000L
        )
        assertEquals(
            RoutingRuleAction.PROXY,
            afterRetryDirect.first { it.pattern == "blocked.example.com:443" }.action
        )

        // 4. Resetting probe cache resets auto DIRECT rule to AUTO, but keeps forced PROXY untouched
        val afterReset = ProxyConfigRepository.resetAutoRulesForReprobe(afterRetryDirect, now = 4000L)
        assertEquals(
            RoutingRuleAction.PROXY,
            afterReset.first { it.pattern == "blocked.example.com:443" }.action
        )
        assertEquals(
            RoutingRuleAction.AUTO,
            afterReset.first { it.pattern == "local.example.com:443" }.action
        )

        // 5. Clearing auto rules removes auto rules but preserves forced PROXY rule
        val afterClearAuto = ProxyConfigRepository.removeAutoRulesKeepingForced(afterReset)
        assertEquals(1, afterClearAuto.size)
        assertEquals("blocked.example.com:443", afterClearAuto.single().pattern)
        assertEquals(RoutingRuleAction.PROXY, afterClearAuto.single().action)

        // 6. Legacy PROXY rule with autoDetected=true is normalized to locked autoDetected=false
        val legacyRules = listOf(
            RoutingRule(
                id = "p1",
                pattern = "legacy.blocked.com:443",
                action = RoutingRuleAction.PROXY,
                autoDetected = true
            ),
            RoutingRule(
                id = "d1",
                pattern = "legacy.local.com:80",
                action = RoutingRuleAction.DIRECT,
                autoDetected = true
            )
        ).map { ProxyConfigRepository.normalizeDecodedRule(it) }
        assertFalse(legacyRules.first { it.pattern == "legacy.blocked.com:443" }.autoDetected)
        assertTrue(legacyRules.first { it.pattern == "legacy.local.com:80" }.autoDetected)
        val afterClearLegacy = ProxyConfigRepository.removeAutoRulesKeepingForced(legacyRules)
        assertEquals(listOf("legacy.blocked.com:443"), afterClearLegacy.map { it.pattern })

        // 7. Auto-detected cap (300) never evicts forced PROXY rules
        var manyRules = listOf(blockedRule)
        for (i in 1..305) {
            manyRules = ProxyConfigRepository.applyAutoDetectedRule(
                current = manyRules,
                pattern = "host$i.example.com:443",
                action = RoutingRuleAction.DIRECT,
                note = "auto",
                now = 5000L + i
            )
        }
        assertTrue(manyRules.any { it.pattern == "blocked.example.com:443" && it.action == RoutingRuleAction.PROXY })
        assertEquals(300, manyRules.count { it.autoDetected })

        // 8. RoutingRuleMatcher directly returns PROXY (never AUTO) for locked site on subsequent visits
        assertEquals(
            RoutingRuleAction.PROXY,
            RoutingRuleMatcher.evaluate(
                domain = "blocked.example.com",
                ipInt = IpPacketCodec.ipStringToInt("1.2.3.4"),
                rules = manyRules,
                defaultMode = DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST,
                legacyBypassLan = false,
                port = 443
            )
        )

        // 9. Manual switch to DIRECT immediately routes locally
        val manuallySwitched = manyRules.map {
            if (it.pattern == "blocked.example.com:443") {
                it.copy(action = RoutingRuleAction.DIRECT, autoDetected = false)
            } else {
                it
            }
        }
        assertEquals(
            RoutingRuleAction.DIRECT,
            RoutingRuleMatcher.evaluate(
                domain = "blocked.example.com",
                ipInt = IpPacketCodec.ipStringToInt("1.2.3.4"),
                rules = manuallySwitched,
                defaultMode = DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST,
                legacyBypassLan = false,
                port = 443
            )
        )
    }

    @Test
    fun `same root domain inherits remote proxy forwarding bidirectionally without re-probing`() {
        // Root domain extraction checks (including ccTLD second-level public suffixes)
        assertEquals("x.com", RoutingRuleMatcher.extractRootDomain("x.com"))
        assertEquals("x.com", RoutingRuleMatcher.extractRootDomain("api.x.com"))
        assertEquals("x.com", RoutingRuleMatcher.extractRootDomain("img.cdn.x.com"))
        assertEquals("bbc.co.uk", RoutingRuleMatcher.extractRootDomain("api.bbc.co.uk"))
        assertEquals("example.com.cn", RoutingRuleMatcher.extractRootDomain("cdn.example.com.cn"))
        assertEquals("other.com.cn", RoutingRuleMatcher.extractRootDomain("other.com.cn"))
        assertNull(RoutingRuleMatcher.extractRootDomain("192.168.1.1"))
        assertNull(RoutingRuleMatcher.extractRootDomain("localhost"))

        // Case A: root domain x.com:443 is PROXY -> api.x.com:443 and img.x.com:80 evaluate to PROXY directly
        val rootProxyRules = listOf(
            RoutingRule(id = "r1", pattern = "x.com:443", action = RoutingRuleAction.PROXY, autoDetected = false),
            RoutingRule(id = "ip1", pattern = "8.8.8.8:443", action = RoutingRuleAction.PROXY, autoDetected = false)
        )
        assertEquals(
            RoutingRuleAction.PROXY,
            RoutingRuleMatcher.evaluate(
                domain = "api.x.com",
                ipInt = IpPacketCodec.ipStringToInt("104.244.42.1"),
                rules = rootProxyRules,
                defaultMode = DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST,
                legacyBypassLan = false,
                port = 443
            )
        )
        assertEquals(
            RoutingRuleAction.PROXY,
            RoutingRuleMatcher.evaluate(
                domain = "img.x.com",
                ipInt = IpPacketCodec.ipStringToInt("104.244.42.2"),
                rules = rootProxyRules,
                defaultMode = DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST,
                legacyBypassLan = false,
                port = 80
            )
        )

        // Case B: subdomain api.x.com:443 is PROXY -> root x.com and sibling img.x.com evaluate to PROXY directly
        val subProxyRules = listOf(
            RoutingRule(id = "r2", pattern = "api.x.com:443", action = RoutingRuleAction.PROXY, autoDetected = false),
            RoutingRule(id = "r3", pattern = "local.x.com:443", action = RoutingRuleAction.DIRECT, autoDetected = false),
            RoutingRule(id = "r4", pattern = "a.com.cn:443", action = RoutingRuleAction.PROXY, autoDetected = false)
        )
        assertEquals(
            RoutingRuleAction.PROXY,
            RoutingRuleMatcher.evaluate(
                domain = "x.com",
                ipInt = IpPacketCodec.ipStringToInt("104.244.42.1"),
                rules = subProxyRules,
                defaultMode = DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST,
                legacyBypassLan = false,
                port = 443
            )
        )
        assertEquals(
            RoutingRuleAction.PROXY,
            RoutingRuleMatcher.evaluate(
                domain = "img.x.com",
                ipInt = IpPacketCodec.ipStringToInt("104.244.42.3"),
                rules = subProxyRules,
                defaultMode = DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST,
                legacyBypassLan = false,
                port = 443
            )
        )

        // Manual DIRECT on a specific subdomain still wins over same-domain PROXY inheritance
        assertEquals(
            RoutingRuleAction.DIRECT,
            RoutingRuleMatcher.evaluate(
                domain = "local.x.com",
                ipInt = IpPacketCodec.ipStringToInt("104.244.42.4"),
                rules = subProxyRules,
                defaultMode = DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST,
                legacyBypassLan = false,
                port = 443
            )
        )

        // Different domain sharing .com.cn suffix must NOT falsely inherit PROXY
        assertEquals(
            RoutingRuleAction.AUTO,
            RoutingRuleMatcher.evaluate(
                domain = "b.com.cn",
                ipInt = IpPacketCodec.ipStringToInt("1.2.3.5"),
                rules = subProxyRules,
                defaultMode = DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST,
                legacyBypassLan = false,
                port = 443
            )
        )

        // Unrelated domain stays AUTO (not affected by x.com or IP rule)
        assertEquals(
            RoutingRuleAction.AUTO,
            RoutingRuleMatcher.evaluate(
                domain = "unrelated.org",
                ipInt = IpPacketCodec.ipStringToInt("93.184.216.34"),
                rules = subProxyRules,
                defaultMode = DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST,
                legacyBypassLan = false,
                port = 443
            )
        )

        // Inherited subdomain without explicit rule must be detected as missing and persisted into rules list
        assertFalse(RoutingRuleMatcher.hasMatchingRule("api.x.com", null, rootProxyRules, port = 443))
        assertTrue(RoutingRuleMatcher.hasSameRootDomainProxyRule("api.x.com", rootProxyRules))
        val persistedWithSub = ProxyConfigRepository.applyAutoDetectedRule(
            current = rootProxyRules,
            pattern = "Api.X.Com.:443",
            action = RoutingRuleAction.PROXY,
            note = "同域名(x.com)已走远程 · 免测锁定强制远程转发",
            now = 9000L
        )
        val addedSubRule = persistedWithSub.firstOrNull { it.pattern == "api.x.com:443" }
        assertNotNull(addedSubRule)
        assertEquals(RoutingRuleAction.PROXY, addedSubRule!!.action)
        assertFalse(addedSubRule.autoDetected)

        // Wildcard *.x.com rule already explicitly matches api.x.com:443 (no duplicate rule needed)
        val wildcardRules = listOf(
            RoutingRule(id = "w1", pattern = "*.x.com", action = RoutingRuleAction.PROXY, autoDetected = false)
        )
        assertTrue(RoutingRuleMatcher.hasMatchingRule("api.x.com", null, wildcardRules, port = 443))
    }

    @Test
    fun `existing auto rules with same root domain automatically upgrade to forced proxy without clearing auto cache`() {
        // Scenario 1: img.x.com:443 (auto DIRECT) and cdn.x.com:443 (auto AUTO) exist alongside manual DIRECT local.x.com:443 and unrelated ok.org:443
        val initial = listOf(
            RoutingRule(id = "img", pattern = "img.x.com:443", action = RoutingRuleAction.DIRECT, autoDetected = true, updatedAtMillis = 100L),
            RoutingRule(id = "cdn", pattern = "cdn.x.com:443", action = RoutingRuleAction.AUTO, autoDetected = true, updatedAtMillis = 110L),
            RoutingRule(id = "local", pattern = "local.x.com:443", action = RoutingRuleAction.DIRECT, autoDetected = false, updatedAtMillis = 120L),
            RoutingRule(id = "other", pattern = "ok.org:443", action = RoutingRuleAction.DIRECT, autoDetected = true, updatedAtMillis = 130L)
        )

        // When x.com:443 is auto-probed as PROXY, img.x.com & cdn.x.com must upgrade to forced PROXY immediately
        val afterRootProbe = ProxyConfigRepository.applyAutoDetectedRule(
            current = initial,
            pattern = "x.com:443",
            action = RoutingRuleAction.PROXY,
            note = "探测本地不可达 · 已锁定强制远程转发",
            now = 2000L
        )

        val imgAfterProbe = afterRootProbe.first { it.pattern == "img.x.com:443" }
        val cdnAfterProbe = afterRootProbe.first { it.pattern == "cdn.x.com:443" }
        val localAfterProbe = afterRootProbe.first { it.pattern == "local.x.com:443" }
        val otherAfterProbe = afterRootProbe.first { it.pattern == "ok.org:443" }

        assertEquals(RoutingRuleAction.PROXY, imgAfterProbe.action)
        assertFalse(imgAfterProbe.autoDetected)
        assertEquals(RoutingRuleAction.PROXY, cdnAfterProbe.action)
        assertFalse(cdnAfterProbe.autoDetected)
        // Manual DIRECT rule and unrelated auto rule remain intact
        assertEquals(RoutingRuleAction.DIRECT, localAfterProbe.action)
        assertFalse(localAfterProbe.autoDetected)
        assertEquals(RoutingRuleAction.DIRECT, otherAfterProbe.action)
        assertTrue(otherAfterProbe.autoDetected)

        // Scenario 2: Manually adding/switching api.y.com:443 to PROXY also upgrades existing auto img.y.com:443 and y.com:443
        val yInitial = listOf(
            RoutingRule(id = "y1", pattern = "img.y.com:443", action = RoutingRuleAction.DIRECT, autoDetected = true, updatedAtMillis = 200L),
            RoutingRule(id = "y2", pattern = "y.com:443", action = RoutingRuleAction.AUTO, autoDetected = true, updatedAtMillis = 210L),
            RoutingRule(id = "y3", pattern = "direct.y.com:443", action = RoutingRuleAction.DIRECT, autoDetected = false, updatedAtMillis = 220L)
        )
        val afterManualProxy = ProxyConfigRepository.applyManualRoutingRule(
            current = yInitial,
            rule = RoutingRule(id = "", pattern = "api.y.com:443", action = RoutingRuleAction.PROXY, autoDetected = false),
            now = 3000L
        )
        assertEquals(RoutingRuleAction.PROXY, afterManualProxy.first { it.pattern == "img.y.com:443" }.action)
        assertFalse(afterManualProxy.first { it.pattern == "img.y.com:443" }.autoDetected)
        assertEquals(RoutingRuleAction.PROXY, afterManualProxy.first { it.pattern == "y.com:443" }.action)
        assertFalse(afterManualProxy.first { it.pattern == "y.com:443" }.autoDetected)
        assertEquals(RoutingRuleAction.DIRECT, afterManualProxy.first { it.pattern == "direct.y.com:443" }.action)

        // Scenario 3: RoutingRuleMatcher.evaluate dynamically treats unpromoted auto DIRECT/AUTO rules as PROXY when sibling PROXY exists
        val unpromotedRules = listOf(
            RoutingRule(id = "u1", pattern = "x.com:443", action = RoutingRuleAction.PROXY, autoDetected = false),
            RoutingRule(id = "u2", pattern = "img.x.com:443", action = RoutingRuleAction.DIRECT, autoDetected = true),
            RoutingRule(id = "u3", pattern = "cdn.x.com:443", action = RoutingRuleAction.AUTO, autoDetected = true),
            RoutingRule(id = "u4", pattern = "local.x.com:443", action = RoutingRuleAction.DIRECT, autoDetected = false)
        )
        assertEquals(
            RoutingRuleAction.PROXY,
            RoutingRuleMatcher.evaluate("img.x.com", null, unpromotedRules, DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST, false, port = 443)
        )
        assertEquals(
            RoutingRuleAction.PROXY,
            RoutingRuleMatcher.evaluate("cdn.x.com", null, unpromotedRules, DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST, false, port = 443)
        )
        assertEquals(
            RoutingRuleAction.DIRECT,
            RoutingRuleMatcher.evaluate("local.x.com", null, unpromotedRules, DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST, false, port = 443)
        )

        // Scenario 4: promoteSameDomainAutoRules upgrades existing mixed lists directly (e.g. on decode/load)
        val promoted = ProxyConfigRepository.promoteSameDomainAutoRules(unpromotedRules, now = 4000L)
        assertEquals(RoutingRuleAction.PROXY, promoted.first { it.pattern == "img.x.com:443" }.action)
        assertFalse(promoted.first { it.pattern == "img.x.com:443" }.autoDetected)
        assertEquals(RoutingRuleAction.PROXY, promoted.first { it.pattern == "cdn.x.com:443" }.action)
        assertFalse(promoted.first { it.pattern == "cdn.x.com:443" }.autoDetected)
        assertEquals(RoutingRuleAction.DIRECT, promoted.first { it.pattern == "local.x.com:443" }.action)
    }

    @Test
    fun `local probe evaluator accurately detects connection reset and peer reset exceptions`() {
        assertTrue(LocalProbeEvaluator.isConnectionResetThrowable(java.net.SocketException("Connection reset")))
        assertTrue(LocalProbeEvaluator.isConnectionResetThrowable(java.net.SocketException("Connection reset by peer")))
        assertTrue(LocalProbeEvaluator.isConnectionResetThrowable(java.net.SocketException("Software caused connection abort: recv failed")))
        assertTrue(LocalProbeEvaluator.isConnectionResetThrowable(java.io.IOException("Broken pipe")))
        assertTrue(LocalProbeEvaluator.isConnectionResetThrowable(java.io.EOFException("Unexpected EOF")))
        assertTrue(
            LocalProbeEvaluator.isConnectionResetThrowable(
                javax.net.ssl.SSLHandshakeException(
                    "Read error: I/O error during system call, Connection reset by peer"
                )
            )
        )
        assertTrue(
            LocalProbeEvaluator.isConnectionResetThrowable(
                java.io.IOException(
                    "TLS handshake failed",
                    java.net.SocketException("recvfrom failed: ECONNRESET (Connection reset by peer)")
                )
            )
        )

        assertFalse(LocalProbeEvaluator.isConnectionResetThrowable(null))
        assertFalse(LocalProbeEvaluator.isConnectionResetThrowable(java.net.SocketException("Socket closed")))
        assertFalse(LocalProbeEvaluator.isConnectionResetThrowable(java.net.SocketTimeoutException("connect timed out")))
        assertFalse(LocalProbeEvaluator.isConnectionResetThrowable(java.net.ConnectException("Connection refused")))

        // Probe ignores Connection reset after TCP connect succeeded (defers failover to live traffic)
        assertTrue(LocalProbeEvaluator.shouldIgnoreProbeException(tcpConnected = true, java.net.SocketException("Connection reset")))
        assertTrue(LocalProbeEvaluator.shouldIgnoreProbeException(tcpConnected = true, java.io.EOFException("Unexpected EOF")))
        assertFalse(LocalProbeEvaluator.shouldIgnoreProbeException(tcpConnected = false, java.net.SocketException("Connection reset")))
        assertFalse(LocalProbeEvaluator.shouldIgnoreProbeException(tcpConnected = true, java.net.SocketTimeoutException("Read timed out")))
        assertFalse(LocalProbeEvaluator.shouldIgnoreProbeException(tcpConnected = true, java.net.ConnectException("Connection refused")))

        // Formal access HTTP response evaluator detects blocked HTTP & loopback hijacks
        assertNotNull(
            LocalProbeEvaluator.describeUnreachableHttpResponse(
                "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".toByteArray()
            )
        )
        assertNotNull(
            LocalProbeEvaluator.describeUnreachableHttpResponse(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/blocked\r\n\r\n".toByteArray()
            )
        )
        assertNull(
            LocalProbeEvaluator.describeUnreachableHttpResponse(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n".toByteArray()
            )
        )
    }

    @Test
    fun `when remote forwarding also fails after local failure rule reverts to auto so next visit still probes local first`() {
        // 1. Initial port probe succeeded locally -> temporary auto DIRECT rule saved
        var rules = ProxyConfigRepository.applyAutoDetectedRule(
            current = emptyList(),
            pattern = "flaky.example.com:443",
            action = RoutingRuleAction.DIRECT,
            note = "首次探测: 本地端口可达（待正式访问验证）",
            now = 1000L
        )
        assertEquals(
            RoutingRuleAction.DIRECT,
            RoutingRuleMatcher.evaluate(
                domain = "flaky.example.com",
                ipInt = IpPacketCodec.ipStringToInt("93.184.216.34"),
                rules = rules,
                defaultMode = DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST,
                legacyBypassLan = false,
                port = 443
            )
        )

        // 2. Formal access fails locally AND remote forwarding also fails -> reverted back to AUTO (not PROXY)
        rules = ProxyConfigRepository.applyAutoDetectedRule(
            current = rules,
            pattern = "flaky.example.com:443",
            action = RoutingRuleAction.AUTO,
            note = "本地与远程转发均无法访问，下次仍先走本地探测",
            now = 2000L
        )
        val reverted = rules.first { it.pattern == "flaky.example.com:443" }
        assertEquals(RoutingRuleAction.AUTO, reverted.action)
        assertTrue(reverted.autoDetected)
        assertEquals(
            RoutingRuleAction.AUTO,
            RoutingRuleMatcher.evaluate(
                domain = "flaky.example.com",
                ipInt = IpPacketCodec.ipStringToInt("93.184.216.34"),
                rules = rules,
                defaultMode = DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST,
                legacyBypassLan = false,
                port = 443
            )
        )
        // Sibling domain must also stay AUTO (never falsely inherited as PROXY)
        assertEquals(
            RoutingRuleAction.AUTO,
            RoutingRuleMatcher.evaluate(
                domain = "img.example.com",
                ipInt = IpPacketCodec.ipStringToInt("93.184.216.35"),
                rules = rules,
                defaultMode = DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST,
                legacyBypassLan = false,
                port = 443
            )
        )

        // 3. When no prior rule exists and both local & remote fail, AUTO leaves rules list clean (still probes local first)
        val emptyAfterBothFail = ProxyConfigRepository.applyAutoDetectedRule(
            current = emptyList(),
            pattern = "dead.example.org:443",
            action = RoutingRuleAction.AUTO,
            note = "本地与远程转发均无法访问，下次仍先走本地探测",
            now = 3000L
        )
        assertTrue(emptyAfterBothFail.isEmpty())
        assertEquals(
            RoutingRuleAction.AUTO,
            RoutingRuleMatcher.evaluate(
                domain = "dead.example.org",
                ipInt = IpPacketCodec.ipStringToInt("93.184.216.36"),
                rules = emptyAfterBothFail,
                defaultMode = DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST,
                legacyBypassLan = false,
                port = 443
            )
        )
        // 4. Stale unverified DIRECT rules written before formal verification migrate back to AUTO
        val staleDirect = ProxyConfigRepository.normalizeDecodedRule(
            RoutingRule(
                id = "s1",
                pattern = "stale.example.com:443",
                action = RoutingRuleAction.DIRECT,
                autoDetected = true,
                note = "首次探测: 本地端口可达（待正式访问验证）"
            )
        )
        assertEquals(RoutingRuleAction.AUTO, staleDirect.action)
        assertTrue(staleDirect.autoDetected)

        // Verified local DIRECT rule stays DIRECT
        val verifiedDirect = ProxyConfigRepository.normalizeDecodedRule(
            RoutingRule(
                id = "v1",
                pattern = "local.example.cn:443",
                action = RoutingRuleAction.DIRECT,
                autoDetected = true,
                note = "正式访问本地直连正常 (端口可达)"
            )
        )
        assertEquals(RoutingRuleAction.DIRECT, verifiedDirect.action)
        assertTrue(verifiedDirect.autoDetected)
    }

    @Test
    fun `tunnel keepalive aligns with 20s heartbeat 60s read idle and backoff`() {
        assertEquals(20_000L, MtlsMuxTunnelClient.WRITE_IDLE_HEARTBEAT_MS)
        assertEquals(60_000L, MtlsMuxTunnelClient.CHANNEL_READ_IDLE_TIMEOUT_MS)
        assertEquals(400L, MtlsMuxTunnelClient.computeReconnectBackoffMs(0))
        assertEquals(2_000L, MtlsMuxTunnelClient.computeReconnectBackoffMs(1))
        assertEquals(4_000L, MtlsMuxTunnelClient.computeReconnectBackoffMs(2))
        assertEquals(8_000L, MtlsMuxTunnelClient.computeReconnectBackoffMs(3))
        assertEquals(16_000L, MtlsMuxTunnelClient.computeReconnectBackoffMs(4))
        assertEquals(30_000L, MtlsMuxTunnelClient.computeReconnectBackoffMs(5))
        assertEquals(30_000L, MtlsMuxTunnelClient.computeReconnectBackoffMs(10))
    }

    @Test
    fun `tunnel spec ignores latency and name updates but detects endpoint or cert changes`() {
        val base = ProxyServerProfile(
            id = "node-1",
            name = "Server A",
            protocol = ProxyProtocol.MTLS_MUX,
            host = "192.168.1.10",
            port = 8443,
            clientCertPath = "",
            clientCertPassword = "changeit"
        )
        val sameConnWithLatencyAndRename = base.copy(name = "Server A Renamed", latencyMs = 28L)
        assertEquals(
            ProxyTunnelManager.TunnelSpec.fromProfile(base),
            ProxyTunnelManager.TunnelSpec.fromProfile(sameConnWithLatencyAndRename)
        )

        val changedPort = base.copy(port = 9443)
        assertFalse(
            ProxyTunnelManager.TunnelSpec.fromProfile(base) ==
                ProxyTunnelManager.TunnelSpec.fromProfile(changedPort)
        )
    }

    @Test
    fun `telemetry bus tracks and removes per-node tunnel states independently`() {
        val nodeA = ProxyServerProfile(
            id = "node-a",
            name = "Node A",
            protocol = ProxyProtocol.MTLS_MUX,
            host = "10.0.0.10",
            port = 8443
        )
        val nodeB = ProxyServerProfile(
            id = "node-b",
            name = "Node B",
            protocol = ProxyProtocol.MTLS_MUX,
            host = "10.0.0.20",
            port = 9443
        )

        com.example.proxy.ProxyTelemetryBus.retainTunnelStates(emptySet())
        com.example.proxy.ProxyTelemetryBus.setTunnelConnected(
            profile = nodeA,
            tlsProtocol = "TLSv1.3",
            statusMessage = "已连接 A"
        )
        com.example.proxy.ProxyTelemetryBus.setTunnelConnecting(profile = nodeB, attempt = 0)

        assertEquals(
            com.example.model.TunnelConnectionStatus.CONNECTED,
            com.example.proxy.ProxyTelemetryBus.tunnels.value["node-a"]?.status
        )
        assertEquals(
            com.example.model.TunnelConnectionStatus.CONNECTING,
            com.example.proxy.ProxyTelemetryBus.tunnels.value["node-b"]?.status
        )

        com.example.proxy.ProxyTelemetryBus.setTunnelReconnecting(
            profile = nodeB,
            attempt = 2,
            statusMessage = "重连 B",
            errorMessage = "timeout"
        )
        assertEquals(
            com.example.model.TunnelConnectionStatus.CONNECTED,
            com.example.proxy.ProxyTelemetryBus.tunnels.value["node-a"]?.status
        )
        assertEquals(
            com.example.model.TunnelConnectionStatus.RECONNECTING,
            com.example.proxy.ProxyTelemetryBus.tunnels.value["node-b"]?.status
        )

        com.example.proxy.ProxyTelemetryBus.removeTunnelState("node-b")
        assertNull(com.example.proxy.ProxyTelemetryBus.tunnels.value["node-b"])
        assertEquals(
            com.example.model.TunnelConnectionStatus.CONNECTED,
            com.example.proxy.ProxyTelemetryBus.tunnels.value["node-a"]?.status
        )

        com.example.proxy.ProxyTelemetryBus.retainTunnelStates(emptySet())
    }

    @Test
    fun `dns packet parser truncates oversized responses with TC flag and ignores reserved label bits`() {
        val headerAndQuestion = byteArrayOf(
            0x22, 0x11, // ID
            0x81.toByte(), 0x80.toByte(), // Response, NOERROR
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x02, // ANCOUNT = 2
            0x00, 0x01, // NSCOUNT = 1
            0x00, 0x01, // ARCOUNT = 1
            // QNAME: brunhild.challenges.cloudflare.com
            8, 'b'.code.toByte(), 'r'.code.toByte(), 'u'.code.toByte(), 'n'.code.toByte(),
            'h'.code.toByte(), 'i'.code.toByte(), 'l'.code.toByte(), 'd'.code.toByte(),
            10, 'c'.code.toByte(), 'h'.code.toByte(), 'a'.code.toByte(), 'l'.code.toByte(),
            'l'.code.toByte(), 'e'.code.toByte(), 'n'.code.toByte(), 'g'.code.toByte(),
            'e'.code.toByte(), 's'.code.toByte(),
            10, 'c'.code.toByte(), 'l'.code.toByte(), 'o'.code.toByte(), 'u'.code.toByte(),
            'd'.code.toByte(), 'f'.code.toByte(), 'l'.code.toByte(), 'a'.code.toByte(),
            'r'.code.toByte(), 'e'.code.toByte(),
            3, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
            0,
            0x00, 65, // QTYPE = HTTPS (65)
            0x00, 0x01 // QCLASS = IN
        )
        val oversized = headerAndQuestion + ByteArray(1600) { 0x41 }

        val truncated = DnsPacketParser.truncateForUdp(oversized, maxBytes = 1472)
        assertNotNull(truncated)
        requireNotNull(truncated)
        assertEquals(headerAndQuestion.size, truncated.size)
        assertTrue((truncated[2].toInt() and 0x02) != 0) // TC bit set
        assertEquals(0, truncated[6].toInt())
        assertEquals(0, truncated[7].toInt())
        assertEquals(0, truncated[8].toInt())
        assertEquals(0, truncated[9].toInt())
        assertEquals(0, truncated[10].toInt())
        assertEquals(0, truncated[11].toInt())
        assertEquals("brunhild.challenges.cloudflare.com", DnsPacketParser.extractQueryDomain(truncated))

        // Reserved label type bits (0x40 / 0x80) must safely return null instead of corrupting
        val invalidLabel = byteArrayOf(
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x41, 'a'.code.toByte(), 0x00, 0x00, 0x01, 0x00, 0x01
        )
        assertNull(DnsPacketParser.extractQueryDomain(invalidLabel))
    }

    @Test
    fun `cloudflare challenge subdomain resolves root domain and inherits proxy rule cleanly`() {
        assertEquals("cloudflare.com", RoutingRuleMatcher.extractRootDomain("brunhild.challenges.cloudflare.com"))
        assertEquals("cloudflare.com", RoutingRuleMatcher.extractRootDomain("challenges.cloudflare.com"))
        val rules = listOf(
            RoutingRule(
                id = "cf1",
                pattern = "challenges.cloudflare.com:443",
                action = RoutingRuleAction.PROXY,
                autoDetected = false
            )
        )
        assertEquals(
            RoutingRuleAction.PROXY,
            RoutingRuleMatcher.evaluate(
                domain = "brunhild.challenges.cloudflare.com",
                ipInt = IpPacketCodec.ipStringToInt("104.16.123.96"),
                rules = rules,
                defaultMode = DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST,
                legacyBypassLan = false,
                port = 443
            )
        )
    }

    @Test
    fun `mux proxy stream returns immediately after token registration and suspends io until CONNECTION_SUCCESS or throws IOException on error`() = runBlocking {
        val deferred = CompletableDeferred<Boolean>()
        val written = mutableListOf<ByteArray>()
        val stream = MtlsMuxTunnelClient.MuxProxyStream(
            token = "0123456789abcdef0123456789abcdef",
            targetDesc = "example.com:443",
            connectDeferred = deferred,
            onWrite = { data ->
                written.add(data)
                true
            },
            onClose = {}
        )

        // Stream is usable immediately (for instant SYN-ACK) before CONNECTION_SUCCESS arrives
        val writeJob = async {
            stream.writeSuspending("hello".toByteArray())
        }
        val readJob = async {
            val buf = ByteArray(16)
            val n = stream.readSuspending(buf)
            String(buf, 0, n)
        }
        delay(30)
        assertFalse(writeJob.isCompleted)
        assertFalse(readJob.isCompleted)
        assertTrue(written.isEmpty())

        // CONNECTION_SUCCESS arrives -> write & read resume cleanly
        stream.markConnectedInternal()
        deferred.complete(true)
        stream.deliverUpstreamData("world".toByteArray())

        writeJob.await()
        assertEquals(1, written.size)
        assertEquals("hello", String(written[0]))
        assertEquals("world", readJob.await())
        stream.close()

        // CONNECTION_ERROR before CONNECTION_SUCCESS must throw IOException (not CancellationException)
        val failDeferred = CompletableDeferred<Boolean>()
        val failedStream = MtlsMuxTunnelClient.MuxProxyStream(
            token = "fedcba9876543210fedcba9876543210",
            targetDesc = "blocked.example.com:443",
            connectDeferred = failDeferred,
            onWrite = { true },
            onClose = {}
        )
        failedStream.markConnectFailedInternal("服务端拒绝目标建连 (blocked.example.com:443)")
        var caughtIo: IOException? = null
        try {
            failedStream.readSuspending(ByteArray(16))
        } catch (e: IOException) {
            caughtIo = e
        }
        assertNotNull(caughtIo)
        assertTrue(caughtIo!!.message!!.contains("服务端拒绝目标建连"))
    }

    @Test
    fun `blocking socket streams on synchronous queue executor do not starve default dispatcher past 8 concurrent connections`() = runBlocking {
        val executor = java.util.concurrent.ThreadPoolExecutor(
            8,
            64,
            10L,
            java.util.concurrent.TimeUnit.SECONDS,
            java.util.concurrent.SynchronousQueue()
        )
        val blockingDispatcher = executor.asCoroutineDispatcher()
        val server = java.net.ServerSocket(0, 32, java.net.InetAddress.getByName("127.0.0.1"))
        val accepted = mutableListOf<java.net.Socket>()
        val streams = mutableListOf<com.example.proxy.SocketProxyStream>()
        try {
            val acceptJob = async(kotlinx.coroutines.Dispatchers.IO) {
                repeat(12) {
                    accepted.add(server.accept())
                }
            }
            val readJobs = (0 until 12).map {
                val client = java.net.Socket("127.0.0.1", server.localPort)
                val stream = com.example.proxy.SocketProxyStream(client, blockingDispatcher)
                streams.add(stream)
                async(kotlinx.coroutines.Dispatchers.Default) {
                    runCatching { stream.readSuspending(ByteArray(16)) }.getOrDefault(-1)
                }
            }
            acceptJob.await()
            delay(60)
            // Even with 12 concurrent blocking socket reads (>8), Dispatchers.Default remains responsive
            val quickTask = async(kotlinx.coroutines.Dispatchers.Default) { 42 }
            assertEquals(42, quickTask.await())
            streams.forEach { it.close() }
            readJobs.forEach { it.await() }
        } finally {
            accepted.forEach { runCatching { it.close() } }
            streams.forEach { runCatching { it.close() } }
            runCatching { server.close() }
            runCatching { blockingDispatcher.close() }
            runCatching { executor.shutdownNow() }
        }
    }
}


