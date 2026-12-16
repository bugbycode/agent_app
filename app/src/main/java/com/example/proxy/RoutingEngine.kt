package com.example.proxy

import com.example.model.DefaultRoutingMode
import com.example.model.RoutingRule
import com.example.model.RoutingRuleAction
import com.example.vpn.packet.IpPacketCodec

enum class RuleTargetType(val label: String) {
    IP("IP"),
    CIDR("网段"),
    WILDCARD_DOMAIN("泛域名"),
    EXACT_DOMAIN("域名")
}

object RoutingRuleMatcher {

    fun normalizePattern(raw: String): String {
        var cleaned = raw.trim().lowercase()
        val hadScheme = cleaned.startsWith("http://") || cleaned.startsWith("https://")
        if (cleaned.startsWith("http://")) cleaned = cleaned.removePrefix("http://")
        if (cleaned.startsWith("https://")) cleaned = cleaned.removePrefix("https://")
        if (hadScheme) {
            cleaned = cleaned.substringBefore('/').substringBefore('?')
        } else if (cleaned.contains('/')) {
            val afterSlash = cleaned.substringAfter('/')
            val cidrPart = afterSlash.substringBefore(':')
            val isNumericCidr = cidrPart.isNotEmpty() && cidrPart.all { it.isDigit() }
            if (!isNumericCidr) {
                cleaned = cleaned.substringBefore('/').substringBefore('?')
            } else {
                cleaned = cleaned.substringBefore('?')
            }
        } else {
            cleaned = cleaned.substringBefore('?')
        }

        if (cleaned.startsWith('[')) {
            val closeBracket = cleaned.indexOf(']')
            if (closeBracket > 1) {
                val hostOnly = cleaned.substring(1, closeBracket)
                val suffix = cleaned.substring(closeBracket + 1)
                cleaned = if (suffix.startsWith(':')) "$hostOnly$suffix" else hostOnly
            }
        }

        val colonIdx = cleaned.lastIndexOf(':')
        if (colonIdx > 0) {
            val hostPart = cleaned.substring(0, colonIdx).trimEnd('.')
            val portPart = cleaned.substring(colonIdx + 1)
            return if (portPart.isEmpty()) hostPart else "$hostPart:$portPart"
        }
        return cleaned.trimEnd('.')
    }

    private fun splitTargetAndPort(normalized: String): Pair<String, String?> {
        val colonIdx = normalized.lastIndexOf(':')
        if (colonIdx <= 0) return normalized to null
        return normalized.substring(0, colonIdx) to normalized.substring(colonIdx + 1)
    }

    fun validatePattern(raw: String): String? {
        val normalized = normalizePattern(raw)
        if (normalized.isEmpty()) return "请输入域名、站点:端口、IP 或 CIDR 网段"
        if (normalized.any { it.isWhitespace() }) return "规则中不能包含空格"

        val (target, portStr) = splitTargetAndPort(normalized)
        if (portStr != null) {
            val portNum = portStr.toIntOrNull()
                ?: return "端口必须是 1-65535 之间的数字（例如 example.com:443）"
            if (portNum !in 1..65535) {
                return "端口范围必须在 1-65535 之间"
            }
        }
        if (target.isEmpty()) return "请输入有效的域名或 IP 地址"

        if (target.contains('/')) {
            val parts = target.split('/')
            if (parts.size != 2) return "CIDR 网段格式错误，例如 192.168.1.0/24"
            if (parseIpv4OrNull(parts[0]) == null) return "CIDR IPv4 地址无效"
            val prefix = parts[1].toIntOrNull() ?: return "CIDR 前缀长度必须是 0-32 的数字"
            if (prefix !in 0..32) return "CIDR 前缀长度必须在 0-32 之间"
            return null
        }

        if (parseIpv4OrNull(target) != null) return null

        val domainBody = when {
            target.startsWith("*.") -> target.removePrefix("*.")
            target.startsWith(".") -> target.removePrefix(".")
            else -> target
        }
        if (domainBody.isEmpty() || domainBody.contains('*')) {
            return "泛域名仅支持 *.example.com 格式"
        }
        if (!domainBody.contains('.')) {
            return "请输入完整域名（如 example.com:443）或 IPv4 地址"
        }
        val validChars = domainBody.all { it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '.' }
        if (!validChars || domainBody.startsWith('-') || domainBody.endsWith('-')) {
            return "域名格式不正确"
        }
        return null
    }

    fun classifyPattern(raw: String): RuleTargetType {
        val (target, _) = splitTargetAndPort(normalizePattern(raw))
        return when {
            target.contains('/') -> RuleTargetType.CIDR
            parseIpv4OrNull(target) != null -> RuleTargetType.IP
            target.startsWith("*.") || target.startsWith(".") -> RuleTargetType.WILDCARD_DOMAIN
            else -> RuleTargetType.EXACT_DOMAIN
        }
    }

    fun matches(rawPattern: String, domain: String?, ipInt: Int?, port: Int? = null): Boolean {
        val (target, portStr) = splitTargetAndPort(normalizePattern(rawPattern))
        if (target.isEmpty()) return false

        if (portStr != null) {
            val rulePort = portStr.toIntOrNull() ?: return false
            if (port == null || port != rulePort) return false
        }

        if (target.contains('/')) {
            val targetIp = ipInt ?: return false
            val parts = target.split('/')
            if (parts.size != 2) return false
            val networkIp = parseIpv4OrNull(parts[0]) ?: return false
            val prefix = parts[1].toIntOrNull() ?: return false
            if (prefix !in 0..32) return false
            if (prefix == 0) return true
            val mask = (-1 shl (32 - prefix))
            return (targetIp and mask) == (networkIp and mask)
        }

        val exactIp = parseIpv4OrNull(target)
        if (exactIp != null) {
            return ipInt != null && ipInt == exactIp
        }

        val cleanDomain = domain?.trim()?.lowercase()?.trimEnd('.') ?: return false
        if (cleanDomain.isEmpty()) return false

        return if (target.startsWith("*.")) {
            val suffix = target.removePrefix("*.")
            cleanDomain == suffix || cleanDomain.endsWith(".$suffix")
        } else if (target.startsWith(".")) {
            val suffix = target.removePrefix(".")
            cleanDomain == suffix || cleanDomain.endsWith(".$suffix")
        } else {
            cleanDomain == target
        }
    }

    fun findBestMatchingRule(
        domain: String?,
        ipInt: Int?,
        rules: List<RoutingRule>,
        port: Int? = null
    ): RoutingRule? {
        var bestRule: RoutingRule? = null
        var bestScore = -1

        for (rule in rules) {
            if (!rule.enabled) continue
            if (matches(rule.pattern, domain, ipInt, port)) {
                val score = ruleSpecificityScore(rule)
                if (score > bestScore) {
                    bestScore = score
                    bestRule = rule
                }
            }
        }
        return bestRule
    }

    fun evaluate(
        domain: String?,
        ipInt: Int?,
        rules: List<RoutingRule>,
        defaultMode: DefaultRoutingMode,
        legacyBypassLan: Boolean,
        port: Int? = null
    ): RoutingRuleAction {
        val bestRule = findBestMatchingRule(domain, ipInt, rules, port)

        if (bestRule != null) {
            if (
                defaultMode == DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST &&
                bestRule.autoDetected &&
                bestRule.action != RoutingRuleAction.PROXY &&
                hasSameRootDomainProxyRule(domain, rules)
            ) {
                return RoutingRuleAction.PROXY
            }
            return bestRule.action
        }

        return when (defaultMode) {
            DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST -> {
                if (hasSameRootDomainProxyRule(domain, rules)) {
                    RoutingRuleAction.PROXY
                } else {
                    RoutingRuleAction.AUTO
                }
            }
            DefaultRoutingMode.PROXY_ALL -> {
                if (legacyBypassLan && ipInt != null && IpPacketCodec.isPrivateOrReservedIp(ipInt)) {
                    RoutingRuleAction.DIRECT
                } else {
                    RoutingRuleAction.PROXY
                }
            }
            DefaultRoutingMode.DIRECT_ALL -> RoutingRuleAction.DIRECT
        }
    }

    private val SECOND_LEVEL_PUBLIC_LABELS = setOf(
        "com", "net", "org", "edu", "gov", "mil", "ac", "co", "ne", "or", "go", "ad", "me", "id", "biz", "info"
    )

    fun extractRootDomain(host: String?): String? {
        val clean = host?.trim()?.lowercase()?.trimEnd('.') ?: return null
        if (clean.isEmpty() || clean.contains('/') || clean.contains('*')) return null
        if (parseIpv4OrNull(clean) != null) return null
        val labels = clean.split('.')
        if (labels.size < 2 || labels.any { it.isEmpty() }) return null
        val last = labels.last()
        if (last == "localhost") return null
        return if (labels.size >= 3 && last.length == 2 && labels[labels.size - 2] in SECOND_LEVEL_PUBLIC_LABELS) {
            labels.takeLast(3).joinToString(".")
        } else {
            labels.takeLast(2).joinToString(".")
        }
    }

    fun extractRootDomainFromPattern(rawPattern: String): String? {
        val (target, _) = splitTargetAndPort(normalizePattern(rawPattern))
        if (target.isEmpty() || target.contains('/')) return null
        val cleanHost = when {
            target.startsWith("*.") -> target.removePrefix("*.")
            target.startsWith(".") -> target.removePrefix(".")
            else -> target
        }
        return extractRootDomain(cleanHost)
    }

    fun hasMatchingRule(
        domain: String?,
        ipInt: Int?,
        rules: List<RoutingRule>,
        port: Int? = null
    ): Boolean {
        return rules.any { it.enabled && matches(it.pattern, domain, ipInt, port) }
    }

    fun hasSameRootDomainProxyRule(
        domain: String?,
        rules: List<RoutingRule>
    ): Boolean {
        val root = extractRootDomain(domain) ?: return false
        return rules.any { rule ->
            rule.enabled &&
                rule.action == RoutingRuleAction.PROXY &&
                extractRootDomainFromPattern(rule.pattern) == root
        }
    }

    private fun ruleSpecificityScore(rule: RoutingRule): Int {
        val (target, portStr) = splitTargetAndPort(normalizePattern(rule.pattern))
        val manualBoost = if (rule.autoDetected) 0 else 100
        val portBoost = if (portStr != null) 20 else 0
        val targetRank = when {
            target.contains('/') -> 1
            target.startsWith("*.") || target.startsWith(".") -> 2
            parseIpv4OrNull(target) != null -> 3
            else -> 4
        }
        return manualBoost + portBoost + targetRank
    }

    private fun parseIpv4OrNull(host: String): Int? {
        val parts = host.split('.')
        if (parts.size != 4) return null
        var acc = 0
        for (part in parts) {
            val v = part.toIntOrNull() ?: return null
            if (v !in 0..255) return null
            acc = (acc shl 8) or v
        }
        return acc
    }
}

object DnsPacketParser {

    fun extractQueryDomain(dnsPayload: ByteArray): String? {
        if (dnsPayload.size < 13) return null
        val qdCount = ((dnsPayload[4].toInt() and 0xFF) shl 8) or (dnsPayload[5].toInt() and 0xFF)
        if (qdCount <= 0) return null
        val parsed = readDnsName(dnsPayload, 12) ?: return null
        return parsed.first.lowercase().ifBlank { null }
    }

    fun extractResponseCode(dnsPayload: ByteArray): Int? {
        if (dnsPayload.size < 12) return null
        return dnsPayload[3].toInt() and 0x0F
    }

    fun isHijackedLoopbackResponse(dnsPayload: ByteArray): Boolean {
        val parsed = extractARecordIps(dnsPayload) ?: return false
        val (domain, ips) = parsed
        if (domain == "localhost" || domain.endsWith(".localhost")) return false
        return ips.isNotEmpty() && ips.all { ip ->
            val b0 = (ip ushr 24) and 0xFF
            ip == 0 || b0 == 127
        }
    }

    fun extractARecordIps(dnsPayload: ByteArray): Pair<String, List<Int>>? {
        if (dnsPayload.size < 12) return null
        val qdCount = ((dnsPayload[4].toInt() and 0xFF) shl 8) or (dnsPayload[5].toInt() and 0xFF)
        val anCount = ((dnsPayload[6].toInt() and 0xFF) shl 8) or (dnsPayload[7].toInt() and 0xFF)
        if (qdCount <= 0 || anCount <= 0) return null

        var offset = 12
        var firstQueryDomain: String? = null
        for (q in 0 until qdCount) {
            val nameRes = readDnsName(dnsPayload, offset) ?: return null
            if (q == 0) {
                firstQueryDomain = nameRes.first.lowercase()
            }
            offset = nameRes.second + 4 // QTYPE (2B) + QCLASS (2B)
            if (offset > dnsPayload.size) return null
        }

        val domain = firstQueryDomain?.takeIf { it.isNotBlank() } ?: return null
        val ips = mutableListOf<Int>()

        for (a in 0 until anCount) {
            if (offset >= dnsPayload.size) break
            val nameRes = readDnsName(dnsPayload, offset) ?: break
            offset = nameRes.second
            if (offset + 10 > dnsPayload.size) break

            val type = ((dnsPayload[offset].toInt() and 0xFF) shl 8) or (dnsPayload[offset + 1].toInt() and 0xFF)
            val clazz = ((dnsPayload[offset + 2].toInt() and 0xFF) shl 8) or (dnsPayload[offset + 3].toInt() and 0xFF)
            val rdLength = ((dnsPayload[offset + 8].toInt() and 0xFF) shl 8) or (dnsPayload[offset + 9].toInt() and 0xFF)
            offset += 10
            if (offset + rdLength > dnsPayload.size) break

            if (type == 1 && clazz == 1 && rdLength == 4) {
                val ip = ((dnsPayload[offset].toInt() and 0xFF) shl 24) or
                    ((dnsPayload[offset + 1].toInt() and 0xFF) shl 16) or
                    ((dnsPayload[offset + 2].toInt() and 0xFF) shl 8) or
                    (dnsPayload[offset + 3].toInt() and 0xFF)
                ips.add(ip)
            }
            offset += rdLength
        }

        return if (ips.isNotEmpty()) domain to ips else null
    }

    fun truncateForUdp(dnsPayload: ByteArray, maxBytes: Int): ByteArray? {
        if (dnsPayload.size <= maxBytes) return dnsPayload
        if (dnsPayload.size < 12 || maxBytes < 12) return null

        val qdCount = ((dnsPayload[4].toInt() and 0xFF) shl 8) or (dnsPayload[5].toInt() and 0xFF)
        var offset = 12
        for (q in 0 until qdCount) {
            val nameRes = readDnsName(dnsPayload, offset) ?: return null
            offset = nameRes.second + 4
            if (offset > dnsPayload.size || offset > maxBytes) return null
        }

        return dnsPayload.copyOfRange(0, offset).also { truncated ->
            // Set TC (Truncated) bit (0x02) in flags byte 2 and zero AN/NS/AR counts
            truncated[2] = (truncated[2].toInt() or 0x02).toByte()
            truncated[6] = 0
            truncated[7] = 0
            truncated[8] = 0
            truncated[9] = 0
            truncated[10] = 0
            truncated[11] = 0
        }
    }

    private fun readDnsName(buf: ByteArray, startOffset: Int): Pair<String, Int>? {
        if (startOffset < 0 || startOffset >= buf.size) return null
        val sb = StringBuilder()
        var pos = startOffset
        var nextOffsetAfterName = -1
        var jumps = 0

        while (pos < buf.size) {
            val len = buf[pos].toInt() and 0xFF
            if (len == 0) {
                if (nextOffsetAfterName < 0) nextOffsetAfterName = pos + 1
                break
            }
            if ((len and 0xC0) == 0xC0) {
                if (pos + 1 >= buf.size) return null
                if (nextOffsetAfterName < 0) nextOffsetAfterName = pos + 2
                val pointer = ((len and 0x3F) shl 8) or (buf[pos + 1].toInt() and 0xFF)
                if (pointer >= buf.size || ++jumps > 16) return null
                pos = pointer
                continue
            }
            if ((len and 0xC0) != 0) {
                return null
            }
            pos += 1
            if (pos + len > buf.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 0 until len) {
                sb.append((buf[pos + i].toInt() and 0xFF).toChar())
            }
            pos += len
        }
        if (nextOffsetAfterName < 0) return null
        return sb.toString() to nextOffsetAfterName
    }
}

object LocalProbeEvaluator {
    private val HTTP_PORTS = setOf(80, 8080, 8000, 8008, 8880)
    private val HTTPS_PORTS = setOf(443, 8443)

    fun isHttpPort(port: Int): Boolean = port in HTTP_PORTS

    fun isHttpsPort(port: Int): Boolean = port in HTTPS_PORTS

    fun parseHttpStatusCode(statusLine: String?): Int? {
        if (statusLine.isNullOrBlank()) return null
        val trimmed = statusLine.trim()
        if (!trimmed.startsWith("HTTP/", ignoreCase = true)) return null
        val parts = trimmed.split(Regex("\\s+"))
        if (parts.size < 2) return null
        return parts[1].toIntOrNull()?.takeIf { it in 100..599 }
    }

    fun isBlockedOrUnreachableHttpStatus(statusCode: Int): Boolean {
        return statusCode == 403 ||
            statusCode == 407 ||
            statusCode == 451 ||
            statusCode in 502..599
    }

    fun isLoopbackHijackRedirect(statusCode: Int, locationHeader: String?): Boolean {
        if (statusCode !in 300..399 || locationHeader.isNullOrBlank()) return false
        val lower = locationHeader.trim().lowercase()
        return lower.startsWith("http://127.0.0.1") ||
            lower.startsWith("https://127.0.0.1") ||
            lower.startsWith("http://localhost") ||
            lower.startsWith("https://localhost") ||
            lower.startsWith("http://0.0.0.0")
    }

    fun isConnectionResetThrowable(throwable: Throwable?): Boolean {
        if (throwable == null) return false
        val visited = HashSet<Throwable>()
        val queue = ArrayDeque<Throwable>()
        queue.addLast(throwable)
        while (queue.isNotEmpty() && visited.size < 32) {
            val current = queue.removeFirst()
            if (!visited.add(current)) continue
            if (current is java.io.EOFException) return true
            val msg = current.message?.lowercase()
            if (msg != null && (
                    msg.contains("connection reset") ||
                        msg.contains("reset by peer") ||
                        msg.contains("econnreset") ||
                        msg.contains("broken pipe") ||
                        msg.contains("epipe") ||
                        msg.contains("connection abort") ||
                        msg.contains("econnaborted")
                    )
            ) {
                return true
            }
            current.cause?.let { queue.addLast(it) }
            for (sup in current.suppressed) {
                queue.addLast(sup)
            }
        }
        return false
    }

    fun shouldIgnoreProbeException(tcpConnected: Boolean, throwable: Throwable?): Boolean {
        return tcpConnected && isConnectionResetThrowable(throwable)
    }

    fun parseHttpStatusAndLocationFromBytes(bytes: ByteArray): Pair<Int?, String?> {
        if (bytes.isEmpty()) return null to null
        val text = bytes.toString(Charsets.ISO_8859_1)
        val lines = text.lineSequence().toList()
        val statusLine = lines.firstOrNull { it.isNotBlank() }
        val code = parseHttpStatusCode(statusLine) ?: return null to null
        val location = lines.firstOrNull {
            it.startsWith("location:", ignoreCase = true)
        }?.substringAfter(':')?.trim()
        return code to location
    }

    fun describeUnreachableHttpResponse(bytes: ByteArray): String? {
        val (code, location) = parseHttpStatusAndLocationFromBytes(bytes)
        if (code == null) return null
        if (isBlockedOrUnreachableHttpStatus(code)) {
            return "本地返回异常 HTTP $code"
        }
        if (isLoopbackHijackRedirect(code, location)) {
            return "本地返回重定向劫持 ($code)"
        }
        return null
    }

    fun buildHeadProbeRequest(hostHeader: String): ByteArray {
        return buildString {
            append("HEAD / HTTP/1.1\r\n")
            append("Host: ").append(hostHeader).append("\r\n")
            append("User-Agent: Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36\r\n")
            append("Accept: */*\r\n")
            append("Connection: close\r\n\r\n")
        }.toByteArray(Charsets.ISO_8859_1)
    }
}
