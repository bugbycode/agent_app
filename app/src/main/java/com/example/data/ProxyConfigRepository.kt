package com.example.data

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.example.model.DnsForwardMode
import com.example.model.ProxyProtocol
import com.example.model.ProxyServerProfile
import com.example.model.ProxySettings
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.UUID

private val Context.proxyDataStore: DataStore<Preferences> by preferencesDataStore(name = "netrelay_proxy_prefs")

class ProxyConfigRepository(private val context: Context) {

    private object Keys {
        val SERVERS_JSON = stringPreferencesKey("servers_json")
        val ACTIVE_SERVER_ID = stringPreferencesKey("active_server_id")
        val AUTO_CONNECT_ON_LAUNCH = booleanPreferencesKey("auto_connect_on_launch")
        val AUTO_START_ON_BOOT = booleanPreferencesKey("auto_start_on_boot")
        val DNS_FORWARD_MODE = stringPreferencesKey("dns_forward_mode")
        val DNS_SERVER_IP = stringPreferencesKey("dns_server_ip")
        val BYPASS_LAN = booleanPreferencesKey("bypass_lan")
        val MTU = intPreferencesKey("mtu")
    }

    val serversFlow: Flow<List<ProxyServerProfile>> = context.proxyDataStore.data.map { prefs ->
        decodeServers(prefs[Keys.SERVERS_JSON])
    }

    val activeServerIdFlow: Flow<String?> = context.proxyDataStore.data.map { prefs ->
        val list = decodeServers(prefs[Keys.SERVERS_JSON])
        val storedId = prefs[Keys.ACTIVE_SERVER_ID]
        if (storedId != null && list.any { it.id == storedId }) {
            storedId
        } else {
            list.firstOrNull()?.id
        }
    }

    val settingsFlow: Flow<ProxySettings> = context.proxyDataStore.data.map { prefs ->
        ProxySettings(
            autoConnectOnLaunch = prefs[Keys.AUTO_CONNECT_ON_LAUNCH] ?: true,
            autoStartOnBoot = prefs[Keys.AUTO_START_ON_BOOT] ?: false,
            dnsForwardMode = prefs[Keys.DNS_FORWARD_MODE]?.let { name ->
                DnsForwardMode.entries.firstOrNull { it.name == name }
            } ?: DnsForwardMode.PROXY_TCP,
            dnsServerIp = prefs[Keys.DNS_SERVER_IP]?.takeIf { it.isNotBlank() } ?: "8.8.8.8",
            bypassLan = prefs[Keys.BYPASS_LAN] ?: false,
            mtu = (prefs[Keys.MTU] ?: 1500).coerceIn(1280, 1500)
        )
    }

    suspend fun getActiveServer(): ProxyServerProfile? {
        val prefs = context.proxyDataStore.data.first()
        val list = decodeServers(prefs[Keys.SERVERS_JSON])
        val activeId = prefs[Keys.ACTIVE_SERVER_ID]
        return list.firstOrNull { it.id == activeId } ?: list.firstOrNull()
    }

    suspend fun getSettings(): ProxySettings = settingsFlow.first()

    suspend fun importCertificateFromUri(uri: Uri, prefix: String): Result<Pair<String, String>> =
        withContext(Dispatchers.IO) {
            runCatching {
                val displayName = resolveDisplayName(uri)
                val ext = displayName.substringAfterLast('.', "").lowercase()
                if (ext == "jks" || ext == "keystore") {
                    throw IllegalArgumentException(
                        "Android 不直接支持 JKS 格式，请在电脑使用 keytool 转为 PKCS12 (.p12)：\n" +
                            "keytool -importkeystore -srckeystore $displayName -destkeystore client.p12 -deststoretype PKCS12"
                    )
                }
                val certDir = File(context.filesDir, "certs").apply { mkdirs() }
                val safeExt = if (ext.isNotBlank()) ".$ext" else ""
                val destFile = File(certDir, "${prefix}_${UUID.randomUUID()}$safeExt")
                context.contentResolver.openInputStream(uri)?.use { input ->
                    destFile.outputStream().use { output ->
                        input.copyTo(output)
                    }
                } ?: throw IllegalStateException("无法读取所选证书文件")
                if (destFile.length() == 0L) {
                    destFile.delete()
                    throw IllegalArgumentException("所选证书文件为空")
                }
                destFile.absolutePath to displayName
            }
        }

    private fun resolveDisplayName(uri: Uri): String {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0) {
                    val name = cursor.getString(idx)
                    if (!name.isNullOrBlank()) return name
                }
            }
        }
        return uri.lastPathSegment?.substringAfterLast('/') ?: "certificate"
    }

    suspend fun saveServer(profile: ProxyServerProfile, setAsActive: Boolean = true) {
        context.proxyDataStore.edit { prefs ->
            val current = decodeServers(prefs[Keys.SERVERS_JSON]).toMutableList()
            val normalized = if (profile.id.isBlank()) {
                profile.copy(id = UUID.randomUUID().toString())
            } else {
                profile
            }
            val index = current.indexOfFirst { it.id == normalized.id }
            if (index >= 0) {
                current[index] = normalized
            } else {
                current.add(0, normalized)
            }
            prefs[Keys.SERVERS_JSON] = encodeServers(current)
            if (setAsActive || prefs[Keys.ACTIVE_SERVER_ID].isNullOrBlank()) {
                prefs[Keys.ACTIVE_SERVER_ID] = normalized.id
            }
        }
    }

    suspend fun deleteServer(serverId: String) {
        context.proxyDataStore.edit { prefs ->
            val current = decodeServers(prefs[Keys.SERVERS_JSON])
            val removed = current.firstOrNull { it.id == serverId }
            val updated = current.filterNot { it.id == serverId }
            prefs[Keys.SERVERS_JSON] = encodeServers(updated)
            if (prefs[Keys.ACTIVE_SERVER_ID] == serverId) {
                prefs[Keys.ACTIVE_SERVER_ID] = updated.firstOrNull()?.id ?: ""
            }
            if (removed != null) {
                cleanupUnusedCertFile(removed.clientCertPath, updated)
                cleanupUnusedCertFile(removed.caCertPath, updated)
            }
        }
    }

    private fun cleanupUnusedCertFile(path: String, remaining: List<ProxyServerProfile>) {
        if (path.isBlank()) return
        val stillUsed = remaining.any { it.clientCertPath == path || it.caCertPath == path }
        if (!stillUsed) {
            runCatching { File(path).delete() }
        }
    }

    suspend fun setActiveServer(serverId: String) {
        context.proxyDataStore.edit { prefs ->
            prefs[Keys.ACTIVE_SERVER_ID] = serverId
        }
    }

    suspend fun updateServerLatency(serverId: String, latencyMs: Long?) {
        context.proxyDataStore.edit { prefs ->
            val updated = decodeServers(prefs[Keys.SERVERS_JSON]).map {
                if (it.id == serverId) it.copy(latencyMs = latencyMs) else it
            }
            prefs[Keys.SERVERS_JSON] = encodeServers(updated)
        }
    }

    suspend fun updateSettings(transform: (ProxySettings) -> ProxySettings) {
        context.proxyDataStore.edit { prefs ->
            val current = ProxySettings(
                autoConnectOnLaunch = prefs[Keys.AUTO_CONNECT_ON_LAUNCH] ?: true,
                autoStartOnBoot = prefs[Keys.AUTO_START_ON_BOOT] ?: false,
                dnsForwardMode = prefs[Keys.DNS_FORWARD_MODE]?.let { name ->
                    DnsForwardMode.entries.firstOrNull { it.name == name }
                } ?: DnsForwardMode.PROXY_TCP,
                dnsServerIp = prefs[Keys.DNS_SERVER_IP]?.takeIf { it.isNotBlank() } ?: "8.8.8.8",
                bypassLan = prefs[Keys.BYPASS_LAN] ?: false,
                mtu = (prefs[Keys.MTU] ?: 1500).coerceIn(1280, 1500)
            )
            val next = transform(current)
            prefs[Keys.AUTO_CONNECT_ON_LAUNCH] = next.autoConnectOnLaunch
            prefs[Keys.AUTO_START_ON_BOOT] = next.autoStartOnBoot
            prefs[Keys.DNS_FORWARD_MODE] = next.dnsForwardMode.name
            prefs[Keys.DNS_SERVER_IP] = next.dnsServerIp.trim().ifBlank { "8.8.8.8" }
            prefs[Keys.BYPASS_LAN] = next.bypassLan
            prefs[Keys.MTU] = next.mtu.coerceIn(1280, 1500)
        }
    }

    companion object {
        fun encodeServers(servers: List<ProxyServerProfile>): String {
            val array = JSONArray()
            for (item in servers) {
                val obj = JSONObject().apply {
                    put("id", item.id)
                    put("name", item.name)
                    put("protocol", item.protocol.name)
                    put("host", item.host)
                    put("port", item.port)
                    put("username", item.username)
                    put("password", item.password)
                    put("clientCertPath", item.clientCertPath)
                    put("clientCertName", item.clientCertName)
                    put("clientCertPassword", item.clientCertPassword)
                    put("caCertPath", item.caCertPath)
                    put("caCertName", item.caCertName)
                    put("trustAllServerCerts", item.trustAllServerCerts)
                    if (item.latencyMs != null) {
                        put("latencyMs", item.latencyMs)
                    }
                }
                array.put(obj)
            }
            return array.toString()
        }

        fun decodeServers(rawJson: String?): List<ProxyServerProfile> {
            if (rawJson.isNullOrBlank()) return emptyList()
            return runCatching {
                val array = JSONArray(rawJson)
                buildList {
                    for (i in 0 until array.length()) {
                        val obj = array.getJSONObject(i)
                        val protocolName = obj.optString("protocol", ProxyProtocol.MTLS_MUX.name)
                        val protocol = ProxyProtocol.entries.firstOrNull { it.name == protocolName }
                            ?: ProxyProtocol.MTLS_MUX
                        add(
                            ProxyServerProfile(
                                id = obj.optString("id"),
                                name = obj.optString("name"),
                                protocol = protocol,
                                host = obj.optString("host"),
                                port = obj.optInt("port", protocol.defaultPort),
                                username = obj.optString("username", ""),
                                password = obj.optString("password", ""),
                                clientCertPath = obj.optString("clientCertPath", ""),
                                clientCertName = obj.optString("clientCertName", ""),
                                clientCertPassword = obj.optString("clientCertPassword", ""),
                                caCertPath = obj.optString("caCertPath", ""),
                                caCertName = obj.optString("caCertName", ""),
                                trustAllServerCerts = obj.optBoolean("trustAllServerCerts", false),
                                latencyMs = if (obj.has("latencyMs") && !obj.isNull("latencyMs")) {
                                    obj.optLong("latencyMs")
                                } else {
                                    null
                                }
                            )
                        )
                    }
                }
            }.getOrDefault(emptyList())
        }
    }
}
