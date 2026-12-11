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
import com.example.model.DefaultRoutingMode
import com.example.model.DnsForwardMode
import com.example.model.ProxyProtocol
import com.example.model.ProxyServerProfile
import com.example.model.ProxySettings
import com.example.model.RoutingRule
import com.example.model.RoutingRuleAction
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
        val DEFAULT_ROUTING_MODE = stringPreferencesKey("default_routing_mode")
        val ROUTING_RULES_JSON = stringPreferencesKey("routing_rules_json")
    }

    val serversFlow: Flow<List<ProxyServerProfile>> = context.proxyDataStore.data.map { prefs ->
        decodeServers(prefs[Keys.SERVERS_JSON])
    }

    val routingRulesFlow: Flow<List<RoutingRule>> = context.proxyDataStore.data.map { prefs ->
        decodeRoutingRules(prefs[Keys.ROUTING_RULES_JSON])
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
            mtu = (prefs[Keys.MTU] ?: 1500).coerceIn(1280, 1500),
            defaultRoutingMode = prefs[Keys.DEFAULT_ROUTING_MODE]?.let { name ->
                DefaultRoutingMode.entries.firstOrNull { it.name == name }
            } ?: DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST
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

    suspend fun getRoutingRules(): List<RoutingRule> = routingRulesFlow.first()

    suspend fun saveRoutingRule(rule: RoutingRule) {
        context.proxyDataStore.edit { prefs ->
            val current = decodeRoutingRules(prefs[Keys.ROUTING_RULES_JSON]).toMutableList()
            val normalizedId = rule.id.ifBlank { UUID.randomUUID().toString() }
            val normalizedRule = rule.copy(id = normalizedId)
            val idx = current.indexOfFirst { it.id == normalizedId || it.pattern.equals(normalizedRule.pattern, ignoreCase = true) }
            if (idx >= 0) {
                current[idx] = normalizedRule.copy(id = current[idx].id)
            } else {
                current.add(0, normalizedRule)
            }
            prefs[Keys.ROUTING_RULES_JSON] = encodeRoutingRules(current)
        }
    }

    suspend fun deleteRoutingRule(ruleId: String) {
        context.proxyDataStore.edit { prefs ->
            val updated = decodeRoutingRules(prefs[Keys.ROUTING_RULES_JSON]).filterNot { it.id == ruleId }
            prefs[Keys.ROUTING_RULES_JSON] = encodeRoutingRules(updated)
        }
    }

    suspend fun toggleRoutingRuleEnabled(ruleId: String, enabled: Boolean) {
        context.proxyDataStore.edit { prefs ->
            val updated = decodeRoutingRules(prefs[Keys.ROUTING_RULES_JSON]).map {
                if (it.id == ruleId) it.copy(enabled = enabled) else it
            }
            prefs[Keys.ROUTING_RULES_JSON] = encodeRoutingRules(updated)
        }
    }

    suspend fun saveAutoDetectedRule(
        pattern: String,
        action: RoutingRuleAction,
        note: String
    ) {
        val cleanPattern = pattern.trim().lowercase()
        if (cleanPattern.isEmpty()) return
        context.proxyDataStore.edit { prefs ->
            val current = decodeRoutingRules(prefs[Keys.ROUTING_RULES_JSON]).toMutableList()
            val now = System.currentTimeMillis()
            val existingIdx = current.indexOfFirst { it.pattern.equals(cleanPattern, ignoreCase = true) }
            if (existingIdx >= 0) {
                val existing = current[existingIdx]
                // Never overwrite a manual fixed rule (PROXY or DIRECT)
                if (!existing.autoDetected && existing.action != RoutingRuleAction.AUTO) {
                    return@edit
                }
                current[existingIdx] = existing.copy(
                    action = action,
                    enabled = true,
                    note = note,
                    autoDetected = existing.autoDetected || existing.action == RoutingRuleAction.AUTO,
                    updatedAtMillis = now
                )
            } else {
                current.add(
                    0,
                    RoutingRule(
                        id = UUID.randomUUID().toString(),
                        pattern = cleanPattern,
                        action = action,
                        enabled = true,
                        note = note,
                        autoDetected = true,
                        updatedAtMillis = now
                    )
                )
                // Keep at most 300 auto-detected rules to prevent unbounded preference growth
                val autoIndices = current.mapIndexedNotNull { idx, r -> if (r.autoDetected) idx else null }
                if (autoIndices.size > 300) {
                    val toRemove = autoIndices.drop(300).toSet()
                    val trimmed = current.filterIndexed { idx, _ -> idx !in toRemove }
                    prefs[Keys.ROUTING_RULES_JSON] = encodeRoutingRules(trimmed)
                    return@edit
                }
            }
            prefs[Keys.ROUTING_RULES_JSON] = encodeRoutingRules(current)
        }
    }

    suspend fun resetAutoDetectedRulesToAuto() {
        context.proxyDataStore.edit { prefs ->
            val updated = decodeRoutingRules(prefs[Keys.ROUTING_RULES_JSON]).map {
                if (it.autoDetected) {
                    it.copy(
                        action = RoutingRuleAction.AUTO,
                        note = "待重新探测本地可达性",
                        updatedAtMillis = System.currentTimeMillis()
                    )
                } else {
                    it
                }
            }
            prefs[Keys.ROUTING_RULES_JSON] = encodeRoutingRules(updated)
        }
    }

    suspend fun clearAutoDetectedRules() {
        context.proxyDataStore.edit { prefs ->
            val updated = decodeRoutingRules(prefs[Keys.ROUTING_RULES_JSON]).filterNot { it.autoDetected }
            prefs[Keys.ROUTING_RULES_JSON] = encodeRoutingRules(updated)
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
                mtu = (prefs[Keys.MTU] ?: 1500).coerceIn(1280, 1500),
                defaultRoutingMode = prefs[Keys.DEFAULT_ROUTING_MODE]?.let { name ->
                    DefaultRoutingMode.entries.firstOrNull { it.name == name }
                } ?: DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST
            )
            val next = transform(current)
            prefs[Keys.AUTO_CONNECT_ON_LAUNCH] = next.autoConnectOnLaunch
            prefs[Keys.AUTO_START_ON_BOOT] = next.autoStartOnBoot
            prefs[Keys.DNS_FORWARD_MODE] = next.dnsForwardMode.name
            prefs[Keys.DNS_SERVER_IP] = next.dnsServerIp.trim().ifBlank { "8.8.8.8" }
            prefs[Keys.BYPASS_LAN] = next.bypassLan
            prefs[Keys.MTU] = next.mtu.coerceIn(1280, 1500)
            prefs[Keys.DEFAULT_ROUTING_MODE] = next.defaultRoutingMode.name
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

        fun encodeRoutingRules(rules: List<RoutingRule>): String {
            val array = JSONArray()
            for (rule in rules) {
                val obj = JSONObject().apply {
                    put("id", rule.id)
                    put("pattern", rule.pattern)
                    put("action", rule.action.name)
                    put("enabled", rule.enabled)
                    put("note", rule.note)
                    put("autoDetected", rule.autoDetected)
                    put("updatedAtMillis", rule.updatedAtMillis)
                }
                array.put(obj)
            }
            return array.toString()
        }

        fun decodeRoutingRules(rawJson: String?): List<RoutingRule> {
            if (rawJson.isNullOrBlank()) return emptyList()
            return runCatching {
                val array = JSONArray(rawJson)
                val seenIds = HashSet<String>(array.length())
                buildList {
                    for (i in 0 until array.length()) {
                        val obj = array.getJSONObject(i)
                        val actionName = obj.optString("action", RoutingRuleAction.AUTO.name)
                        val action = RoutingRuleAction.entries.firstOrNull { it.name == actionName }
                            ?: RoutingRuleAction.AUTO
                        val pattern = obj.optString("pattern").trim()
                        if (pattern.isNotEmpty()) {
                            var ruleId = obj.optString("id").ifBlank { UUID.randomUUID().toString() }
                            if (!seenIds.add(ruleId)) {
                                ruleId = UUID.randomUUID().toString()
                                seenIds.add(ruleId)
                            }
                            add(
                                RoutingRule(
                                    id = ruleId,
                                    pattern = pattern,
                                    action = action,
                                    enabled = obj.optBoolean("enabled", true),
                                    note = obj.optString("note", ""),
                                    autoDetected = obj.optBoolean("autoDetected", false),
                                    updatedAtMillis = obj.optLong("updatedAtMillis", 0L)
                                )
                            )
                        }
                    }
                }
            }.getOrDefault(emptyList())
        }
    }
}
