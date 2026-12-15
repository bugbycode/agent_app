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
            val current = decodeRoutingRules(prefs[Keys.ROUTING_RULES_JSON])
            val updated = applyManualRoutingRule(
                current = current,
                rule = rule,
                now = System.currentTimeMillis()
            )
            prefs[Keys.ROUTING_RULES_JSON] = encodeRoutingRules(updated)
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
            var toggledRule: RoutingRule? = null
            val updated = decodeRoutingRules(prefs[Keys.ROUTING_RULES_JSON]).map {
                if (it.id == ruleId) {
                    val next = it.copy(enabled = enabled)
                    toggledRule = next
                    next
                } else {
                    it
                }
            }
            val finalRules = if (toggledRule?.enabled == true && toggledRule?.action == RoutingRuleAction.PROXY) {
                promoteSameDomainAutoRules(updated, sourcePattern = toggledRule!!.pattern)
            } else {
                updated
            }
            prefs[Keys.ROUTING_RULES_JSON] = encodeRoutingRules(finalRules)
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
            val current = decodeRoutingRules(prefs[Keys.ROUTING_RULES_JSON])
            val updated = applyAutoDetectedRule(
                current = current,
                pattern = cleanPattern,
                action = action,
                note = note,
                now = System.currentTimeMillis()
            )
            prefs[Keys.ROUTING_RULES_JSON] = encodeRoutingRules(updated)
        }
    }

    suspend fun resetAutoDetectedRulesToAuto() {
        context.proxyDataStore.edit { prefs ->
            val updated = resetAutoRulesForReprobe(
                current = decodeRoutingRules(prefs[Keys.ROUTING_RULES_JSON]),
                now = System.currentTimeMillis()
            )
            prefs[Keys.ROUTING_RULES_JSON] = encodeRoutingRules(updated)
        }
    }

    suspend fun clearAutoDetectedRules() {
        context.proxyDataStore.edit { prefs ->
            val updated = removeAutoRulesKeepingForced(
                current = decodeRoutingRules(prefs[Keys.ROUTING_RULES_JSON])
            )
            prefs[Keys.ROUTING_RULES_JSON] = encodeRoutingRules(updated)
        }
    }

    suspend fun updateSettings(transform: (ProxySettings) -> ProxySettings) {
        context.proxyDataStore.edit { prefs ->
            val current = ProxySettings(
                autoConnectOnLaunch = prefs[Keys.AUTO_CONNECT_ON_LAUNCH] ?: true,
                autoStartOnBoot = prefs[Keys.AUTO_START_ON_BOOT] ?: false,
                bypassLan = prefs[Keys.BYPASS_LAN] ?: false,
                mtu = (prefs[Keys.MTU] ?: 1500).coerceIn(1280, 1500),
                defaultRoutingMode = prefs[Keys.DEFAULT_ROUTING_MODE]?.let { name ->
                    DefaultRoutingMode.entries.firstOrNull { it.name == name }
                } ?: DefaultRoutingMode.AUTO_PROBE_LOCAL_FIRST
            )
            val next = transform(current)
            prefs[Keys.AUTO_CONNECT_ON_LAUNCH] = next.autoConnectOnLaunch
            prefs[Keys.AUTO_START_ON_BOOT] = next.autoStartOnBoot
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
                val decoded = buildList {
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
                            val rawAutoDetected = obj.optBoolean("autoDetected", false)
                            add(
                                normalizeDecodedRule(
                                    RoutingRule(
                                        id = ruleId,
                                        pattern = pattern,
                                        action = action,
                                        enabled = obj.optBoolean("enabled", true),
                                        note = obj.optString("note", ""),
                                        autoDetected = rawAutoDetected,
                                        updatedAtMillis = obj.optLong("updatedAtMillis", 0L)
                                    )
                                )
                            )
                        }
                    }
                }
                promoteSameDomainAutoRules(decoded)
            }.getOrDefault(emptyList())
        }

        fun normalizeDecodedRule(rule: RoutingRule): RoutingRule {
            // Any existing PROXY rule (even legacy autoDetected=true) is locked as forced remote forwarding
            if (rule.action == RoutingRuleAction.PROXY && rule.autoDetected) {
                return rule.copy(autoDetected = false)
            }
            // Migrate stale unverified DIRECT rules written before formal-access verification back to AUTO
            if (rule.autoDetected &&
                rule.action == RoutingRuleAction.DIRECT &&
                rule.note.contains("待正式访问验证")
            ) {
                return rule.copy(
                    action = RoutingRuleAction.AUTO,
                    note = "待重新探测验证"
                )
            }
            return rule
        }

        private const val MAX_AUTO_DETECTED_RULES = 300

        fun applyManualRoutingRule(
            current: List<RoutingRule>,
            rule: RoutingRule,
            now: Long = System.currentTimeMillis()
        ): List<RoutingRule> {
            val updatedList = current.toMutableList()
            val normalizedId = rule.id.ifBlank { UUID.randomUUID().toString() }
            val normalizedRule = rule.copy(id = normalizedId)
            val idx = updatedList.indexOfFirst {
                it.id == normalizedId || it.pattern.equals(normalizedRule.pattern, ignoreCase = true)
            }
            if (idx >= 0) {
                updatedList[idx] = normalizedRule.copy(id = updatedList[idx].id)
            } else {
                updatedList.add(0, normalizedRule)
            }
            return if (normalizedRule.enabled && normalizedRule.action == RoutingRuleAction.PROXY) {
                promoteSameDomainAutoRules(updatedList, sourcePattern = normalizedRule.pattern, now = now)
            } else {
                updatedList
            }
        }

        fun applyAutoDetectedRule(
            current: List<RoutingRule>,
            pattern: String,
            action: RoutingRuleAction,
            note: String,
            now: Long = System.currentTimeMillis()
        ): List<RoutingRule> {
            val cleanPattern = com.example.proxy.RoutingRuleMatcher.normalizePattern(pattern)
            if (cleanPattern.isEmpty()) return current

            val updatedList = current.toMutableList()
            val idx = updatedList.indexOfFirst { it.pattern.equals(cleanPattern, ignoreCase = true) }
            val existing = if (idx >= 0) updatedList[idx] else null

            // Forced rules (manual rules or probe-locked PROXY rules) are never overwritten by auto-probing
            // unless explicitly reset to AUTO for re-probing.
            if (existing != null && !existing.autoDetected && existing.action != RoutingRuleAction.AUTO) {
                return current
            }
            if (existing == null && action == RoutingRuleAction.AUTO) {
                return current
            }

            // Once auto-probe determines remote proxy forwarding, promote and lock it as a forced PROXY rule
            // so future visits always go via remote proxy without re-probing unless manually switched to DIRECT.
            val autoDetectedFlag = action != RoutingRuleAction.PROXY

            val newRule = RoutingRule(
                id = existing?.id ?: UUID.randomUUID().toString(),
                pattern = cleanPattern,
                action = action,
                enabled = true,
                note = note,
                autoDetected = autoDetectedFlag,
                updatedAtMillis = now
            )

            if (idx >= 0) {
                updatedList[idx] = newRule
            } else {
                updatedList.add(0, newRule)
            }

            val afterPromotion = if (action == RoutingRuleAction.PROXY) {
                promoteSameDomainAutoRules(updatedList, sourcePattern = cleanPattern, now = now)
            } else {
                updatedList
            }

            // Cap only autoDetected=true (local/auto) rules; never evict forced PROXY or manual rules.
            val autoRules = afterPromotion.filter { it.autoDetected }
            if (autoRules.size > MAX_AUTO_DETECTED_RULES) {
                val toRemoveCount = autoRules.size - MAX_AUTO_DETECTED_RULES
                val oldestAutoIds = autoRules
                    .sortedBy { it.updatedAtMillis }
                    .take(toRemoveCount)
                    .map { it.id }
                    .toSet()
                return afterPromotion.filterNot { it.id in oldestAutoIds }
            }
            return afterPromotion
        }

        fun promoteSameDomainAutoRules(
            current: List<RoutingRule>,
            sourcePattern: String? = null,
            now: Long = System.currentTimeMillis()
        ): List<RoutingRule> {
            val proxyRoots: Set<String> = if (sourcePattern != null) {
                val root = com.example.proxy.RoutingRuleMatcher.extractRootDomainFromPattern(sourcePattern)
                    ?: return current
                setOf(root)
            } else {
                current.asSequence()
                    .filter { it.enabled && it.action == RoutingRuleAction.PROXY }
                    .mapNotNull { com.example.proxy.RoutingRuleMatcher.extractRootDomainFromPattern(it.pattern) }
                    .toSet()
            }
            if (proxyRoots.isEmpty()) return current

            var changed = false
            val result = current.map { rule ->
                if (rule.autoDetected && rule.action != RoutingRuleAction.PROXY) {
                    val ruleRoot = com.example.proxy.RoutingRuleMatcher.extractRootDomainFromPattern(rule.pattern)
                    if (ruleRoot != null && ruleRoot in proxyRoots) {
                        changed = true
                        rule.copy(
                            action = RoutingRuleAction.PROXY,
                            enabled = true,
                            autoDetected = false,
                            note = "同域名($ruleRoot)已走远程 · 自动升级为强制远程转发",
                            updatedAtMillis = now
                        )
                    } else {
                        rule
                    }
                } else {
                    rule
                }
            }
            return if (changed) result else current
        }

        fun resetAutoRulesForReprobe(
            current: List<RoutingRule>,
            now: Long = System.currentTimeMillis()
        ): List<RoutingRule> {
            return current.map { rule ->
                if (rule.autoDetected && rule.action != RoutingRuleAction.PROXY) {
                    rule.copy(
                        action = RoutingRuleAction.AUTO,
                        note = "缓存已重置，待重新探测",
                        updatedAtMillis = now
                    )
                } else {
                    rule
                }
            }
        }

        fun removeAutoRulesKeepingForced(current: List<RoutingRule>): List<RoutingRule> {
            return current.filterNot { it.autoDetected && it.action != RoutingRuleAction.PROXY }
        }
    }
}
