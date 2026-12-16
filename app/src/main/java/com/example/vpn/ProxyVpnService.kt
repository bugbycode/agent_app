package com.example.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.example.MainActivity
import com.example.R
import com.example.data.ProxyConfigRepository
import com.example.model.ConnectionStatus
import com.example.model.LogLevel
import com.example.model.ProxyServerProfile
import com.example.proxy.ProxyTelemetryBus
import com.example.proxy.ProxyTunnelManager
import com.example.vpn.engine.TunPacketEngine
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.net.Inet4Address
import java.net.Socket

class ProxyVpnService : VpnService() {

    private val serviceExceptionHandler = CoroutineExceptionHandler { _, throwable ->
        if (throwable !is CancellationException) {
            ProxyTelemetryBus.log(LogLevel.ERROR, "VPN", "后台服务异常: ${throwable.message}")
            ProxyTelemetryBus.setDisconnected(throwable.message ?: "VPN 服务异常")
        }
    }

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO + serviceExceptionHandler)
    private var tunInterface: ParcelFileDescriptor? = null
    private var packetEngine: TunPacketEngine? = null
    private var notificationJob: Job? = null
    private var routingObserverJob: Job? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile
    private var vpnSocketProtector: ((Socket) -> Boolean)? = null

    override fun onCreate() {
        super.onCreate()
        ProxyTunnelManager.initialize(applicationContext)
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpnTunnel()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START, null -> {
                promoteToForeground(
                    title = getString(R.string.vpn_notification_title),
                    subtitle = getString(R.string.status_connecting)
                )
                serviceScope.launch {
                    startVpnTunnel()
                }
            }
        }
        return START_STICKY
    }

    private suspend fun startVpnTunnel() {
        try {
            val repository = ProxyConfigRepository(applicationContext)
            val profile = repository.getActiveServer()
            if (profile == null || profile.host.isBlank() || profile.port !in 1..65535) {
                val msg = "未配置有效的代理服务器地址或端口"
                ProxyTelemetryBus.log(LogLevel.ERROR, "VPN", msg)
                ProxyTelemetryBus.setDisconnected(msg)
                stopSelf()
                return
            }

            val settings = repository.getSettings()
            stopTunnelResourcesOnly()

            ProxyTelemetryBus.setConnecting(profile.name, profile.endpoint, profile.protocol)
            ProxyTelemetryBus.log(
                LogLevel.INFO,
                "VPN",
                "正在启动代理隧道: ${profile.name} (${profile.protocol.displayName} @ ${profile.endpoint})"
            )

            val detectedLocalDns = resolveUnderlyingIpv4DnsServers()

            val builder = Builder()
                .setSession("NetRelay - ${profile.name}")
                .setMtu(settings.mtu)
                .addAddress("10.0.0.2", 32)
                .addRoute("0.0.0.0", 0)

            if (detectedLocalDns.isNotEmpty()) {
                detectedLocalDns.forEach { dnsIp ->
                    runCatching { builder.addDnsServer(dnsIp) }
                }
            } else {
                builder.addDnsServer("223.5.5.5")
            }

            // Capture IPv6 as well so dual-stack Wi-Fi/5G apps cannot bypass VPN via IPv6
            runCatching {
                builder.addAddress("fd00:10:0:2::2", 128)
                builder.addRoute("::", 0)
            }

            // Prevent routing loop so our own proxy sockets bypass the TUN interface
            val selfDisallowed = runCatching {
                builder.addDisallowedApplication(packageName)
                true
            }.getOrDefault(false)

            val initialRules = repository.getRoutingRules()

            val fd = builder.establish()
                ?: throw IllegalStateException("系统未能创建 TUN 接口（请确认已授予 VPN 权限）")

            tunInterface = fd
            val protector: (Socket) -> Boolean = { socket -> protect(socket) }
            vpnSocketProtector = protector
            ProxyTunnelManager.attachVpnProtector(selfDisallowed, protector)
            val sharedClient = ProxyTunnelManager.borrowActiveClient(profile)

            val engine = TunPacketEngine(
                vpnService = this,
                tunFd = fd,
                profile = profile,
                settings = settings,
                initialRules = initialRules,
                initialLocalDnsServers = detectedLocalDns,
                selfDisallowed = selfDisallowed,
                sharedProxyClient = sharedClient,
                onAutoRouteResolved = { pattern, action, note ->
                    repository.saveAutoDetectedRule(pattern, action, note)
                }
            )
            packetEngine = engine
            engine.start()
            registerUnderlyingDnsCallback(engine)
            engine.warmUp()

            routingObserverJob?.cancel()
            routingObserverJob = serviceScope.launch {
                try {
                    combine(repository.settingsFlow, repository.routingRulesFlow) { s, rules ->
                        s to rules
                    }.collect { (s, rules) ->
                        engine.updateRoutingConfig(s, rules)
                    }
                } catch (ce: CancellationException) {
                    throw ce
                } catch (t: Throwable) {
                    ProxyTelemetryBus.log(LogLevel.WARN, "VPN", "规则热更新监听异常: ${t.message}")
                }
            }

            ProxyTelemetryBus.setConnected(profile.name, profile.endpoint, profile.protocol)
            ProxyTelemetryBus.log(LogLevel.INFO, "VPN", "全局流量接管成功，正在通过 ${profile.endpoint} 转发")
            startNotificationUpdater(profile)
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            val msg = t.message ?: "启动 VPN 失败"
            ProxyTelemetryBus.log(LogLevel.ERROR, "VPN", msg)
            ProxyTelemetryBus.setDisconnected(msg)
            stopTunnelResourcesOnly()
            stopSelf()
        }
    }

    private fun startNotificationUpdater(profile: ProxyServerProfile) {
        notificationJob?.cancel()
        notificationJob = serviceScope.launch {
            try {
                while (isActive) {
                    val snap = ProxyTelemetryBus.traffic.value
                    if (snap.status == ConnectionStatus.CONNECTED) {
                        val subtitle = "${profile.protocol.displayName} ${profile.endpoint} · ↑${formatRate(snap.uploadBytesPerSec)} ↓${formatRate(snap.downloadBytesPerSec)}"
                        val manager = getSystemService(NotificationManager::class.java)
                        manager?.notify(NOTIFICATION_ID, buildNotification(getString(R.string.vpn_notification_title), subtitle))
                    }
                    delay(1500)
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
            }
        }
    }

    private fun promoteToForeground(title: String, subtitle: String) {
        val notification = buildNotification(title, subtitle)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun buildNotification(title: String, subtitle: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, ProxyVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(title)
            .setContentText(subtitle)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openIntent)
            .addAction(0, getString(R.string.vpn_notification_stop), stopIntent)
            .build()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.vpn_notification_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = getString(R.string.vpn_notification_channel_desc)
            }
            getSystemService(NotificationManager::class.java)?.createNotificationChannel(channel)
        }
    }

    private fun resolveUnderlyingIpv4DnsServers(): List<String> {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return emptyList()
        val result = LinkedHashSet<String>()

        fun collectFromNetwork(network: Network?) {
            if (network == null) return
            val caps = cm.getNetworkCapabilities(network) ?: return
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) return
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
            val linkProps = cm.getLinkProperties(network) ?: return
            for (addr in linkProps.dnsServers) {
                if (addr is Inet4Address && !addr.isLoopbackAddress && !addr.isAnyLocalAddress) {
                    val host = addr.hostAddress
                    if (!host.isNullOrBlank() && host != "10.0.0.2") {
                        result.add(host)
                    }
                }
            }
        }

        collectFromNetwork(cm.activeNetwork)
        @Suppress("DEPRECATION")
        cm.allNetworks.forEach { collectFromNetwork(it) }
        return result.toList()
    }

    private fun registerUnderlyingDnsCallback(engine: TunPacketEngine) {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        networkCallback?.let { old ->
            runCatching { cm.unregisterNetworkCallback(old) }
        }
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                runCatching { engine.updateLocalDnsServers(resolveUnderlyingIpv4DnsServers()) }
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                runCatching { engine.updateLocalDnsServers(resolveUnderlyingIpv4DnsServers()) }
            }

            override fun onLost(network: Network) {
                runCatching { engine.updateLocalDnsServers(resolveUnderlyingIpv4DnsServers()) }
            }
        }
        networkCallback = callback
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        runCatching { cm.registerNetworkCallback(request, callback) }
    }

    private fun stopTunnelResourcesOnly() {
        vpnSocketProtector?.let { ProxyTunnelManager.detachVpnProtector(it) }
        vpnSocketProtector = null
        networkCallback?.let { cb ->
            val cm = getSystemService(ConnectivityManager::class.java)
            runCatching { cm?.unregisterNetworkCallback(cb) }
        }
        networkCallback = null
        routingObserverJob?.cancel()
        routingObserverJob = null
        notificationJob?.cancel()
        notificationJob = null
        packetEngine?.stop()
        packetEngine = null
        runCatching { tunInterface?.close() }
        tunInterface = null
    }

    private fun stopVpnTunnel() {
        stopTunnelResourcesOnly()
        ProxyTelemetryBus.log(LogLevel.INFO, "VPN", "已停止流量接管（服务端后台隧道继续保持连接）")
        ProxyTelemetryBus.setDisconnected(null)
    }

    override fun onRevoke() {
        ProxyTelemetryBus.log(LogLevel.WARN, "VPN", "系统撤销了 VPN 权限（可能有其他 VPN 启动）")
        stopVpnTunnel()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnelResourcesOnly()
        serviceScope.cancel()
        if (ProxyTelemetryBus.traffic.value.status == ConnectionStatus.CONNECTED ||
            ProxyTelemetryBus.traffic.value.status == ConnectionStatus.CONNECTING
        ) {
            ProxyTelemetryBus.setDisconnected(null)
        }
        super.onDestroy()
    }

    private fun formatRate(bytesPerSec: Long): String = when {
        bytesPerSec < 1024 -> "${bytesPerSec} B/s"
        bytesPerSec < 1024 * 1024 -> "${bytesPerSec / 1024} KB/s"
        else -> String.format("%.1f MB/s", bytesPerSec / (1024f * 1024f))
    }

    companion object {
        const val ACTION_START = "com.example.vpn.ACTION_START"
        const val ACTION_STOP = "com.example.vpn.ACTION_STOP"
        private const val CHANNEL_ID = "netrelay_vpn_status"
        private const val NOTIFICATION_ID = 1001

        fun start(context: Context) {
            runCatching {
                val intent = Intent(context, ProxyVpnService::class.java).apply { action = ACTION_START }
                ContextCompat.startForegroundService(context, intent)
            }
        }

        fun stop(context: Context) {
            runCatching {
                val intent = Intent(context, ProxyVpnService::class.java).apply { action = ACTION_STOP }
                context.startService(intent)
            }
        }
    }
}
