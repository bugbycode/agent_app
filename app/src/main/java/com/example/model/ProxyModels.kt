package com.example.model

enum class ProxyProtocol(val displayName: String, val defaultPort: Int) {
    MTLS_MUX("mTLS 加密隧道", 8443),
    SOCKS5("SOCKS5", 1080),
    HTTP_CONNECT("HTTP / HTTPS", 8080)
}

enum class ConnectionStatus {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    ERROR
}

enum class LogLevel {
    INFO,
    PROTOCOL,
    WARN,
    ERROR
}

data class ProxyServerProfile(
    val id: String,
    val name: String,
    val protocol: ProxyProtocol,
    val host: String,
    val port: Int,
    val username: String = "",
    val password: String = "",
    val clientCertPath: String = "",
    val clientCertName: String = "",
    val clientCertPassword: String = "",
    val caCertPath: String = "",
    val caCertName: String = "",
    val trustAllServerCerts: Boolean = false,
    val latencyMs: Long? = null
) {
    val endpoint: String
        get() = "$host:$port"

    val hasCredentials: Boolean
        get() = username.isNotBlank()

    val hasClientCertificate: Boolean
        get() = clientCertPath.isNotBlank()
}

enum class RoutingRuleAction(val label: String, val shortLabel: String) {
    PROXY("通过服务端转发", "远程代理"),
    DIRECT("使用本地网络", "本地直连"),
    AUTO("智能探测（本地→远程→本地）", "智能探测")
}

enum class DefaultRoutingMode(val label: String, val description: String) {
    AUTO_PROBE_LOCAL_FIRST(
        "智能探测（首次测本地 → 远程锁定 → 本地）",
        "首次连接测本地；不可达则切远程并锁定，同主域名后续请求免测直走远程，除非手动改本地直连"
    ),
    PROXY_ALL(
        "默认通过服务端转发",
        "未命中规则的域名和 IP 一律走远程服务端转发"
    ),
    DIRECT_ALL(
        "默认使用本地网络",
        "仅规则指定远程转发的域名或 IP 走服务端，其余直连本地网络"
    )
}

enum class RouteOutcome(val label: String) {
    RULE_PROXY("规则 · 远程转发"),
    RULE_DIRECT("规则 · 本地直连"),
    AUTO_LOCAL("探测 · 本地可达"),
    AUTO_PROXY("探测 · 切换远程"),
    AUTO_FALLBACK_LOCAL("探测 · 均不可达回落本地")
}

data class RoutingRule(
    val id: String,
    val pattern: String,
    val action: RoutingRuleAction,
    val enabled: Boolean = true,
    val note: String = "",
    val autoDetected: Boolean = false,
    val updatedAtMillis: Long = 0L
)

data class RouteTraceRecord(
    val target: String,
    val resolvedIp: String,
    val port: Int,
    val outcome: RouteOutcome,
    val hitCount: Int = 1,
    val updatedAtMillis: Long = System.currentTimeMillis()
)

data class ProxySettings(
    val autoConnectOnLaunch: Boolean = true,
    val autoStartOnBoot: Boolean = false,
    val bypassLan: Boolean = false,
    val mtu: Int = 1500,
    val defaultRoutingMode: DefaultRoutingMode = DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST
)

enum class TunnelConnectionStatus {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    RECONNECTING,
    ERROR
}

data class TunnelSnapshot(
    val status: TunnelConnectionStatus = TunnelConnectionStatus.DISCONNECTED,
    val serverId: String = "",
    val serverName: String = "",
    val endpoint: String = "",
    val protocol: ProxyProtocol? = null,
    val tlsProtocol: String = "",
    val connectedSinceMillis: Long? = null,
    val lastHeartbeatSentMillis: Long? = null,
    val lastHeartbeatReceivedMillis: Long? = null,
    val reconnectAttempt: Int = 0,
    val statusMessage: String = "尚未配置代理节点",
    val errorMessage: String? = null
)

data class TrafficSnapshot(
    val status: ConnectionStatus = ConnectionStatus.DISCONNECTED,
    val activeServerName: String = "",
    val activeEndpoint: String = "",
    val activeProtocol: ProxyProtocol? = null,
    val activeDnsSummary: String = "本地网卡默认",
    val bytesUp: Long = 0L,
    val bytesDown: Long = 0L,
    val uploadBytesPerSec: Long = 0L,
    val downloadBytesPerSec: Long = 0L,
    val activeTcpSessions: Int = 0,
    val totalConnectionsHandled: Long = 0L,
    val dnsQueriesHandled: Long = 0L,
    val connectedSinceMillis: Long? = null,
    val errorMessage: String? = null
)

data class ProxyLogEntry(
    val id: Long,
    val timestampMillis: Long,
    val level: LogLevel,
    val tag: String,
    val message: String
)
