package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.AltRoute
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowLeft
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import com.example.model.DefaultRoutingMode
import com.example.model.RouteOutcome
import com.example.model.RouteTraceRecord
import com.example.model.RoutingRule
import com.example.model.RoutingRuleAction
import com.example.proxy.RoutingRuleMatcher
import com.example.ui.ProxyUiState
import com.example.ui.theme.AmberConnecting
import com.example.ui.theme.CoralError
import com.example.ui.theme.ElectricCyan
import com.example.ui.theme.EmeraldConnected
import com.example.ui.theme.IndigoAccent
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID

private enum class RuleFilterOption(val label: String) {
    ALL("全部"),
    PROXY("远程转发"),
    DIRECT("本地直连"),
    AUTO("智能探测")
}

@Composable
fun RoutingScreen(
    state: ProxyUiState,
    isWideLayout: Boolean,
    onDefaultModeChanged: (DefaultRoutingMode) -> Unit,
    onSaveRule: (RoutingRule) -> Unit,
    onDeleteRule: (String) -> Unit,
    onToggleRuleEnabled: (String, Boolean) -> Unit,
    onQuickSetTargetRoute: (String, RoutingRuleAction) -> Unit,
    onClearProbeCache: () -> Unit,
    onClearAutoRules: () -> Unit,
    modifier: Modifier = Modifier
) {
    var showRuleDialog by remember { mutableStateOf(false) }
    var editingRule by remember { mutableStateOf<RoutingRule?>(null) }

    var selectedTab by remember { mutableIntStateOf(0) }
    val horizontalPadding = if (isWideLayout) 24.dp else 14.dp

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            TabRow(
                selectedTabIndex = selectedTab,
                containerColor = MaterialTheme.colorScheme.surface
            ) {
                Tab(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    text = {
                        Text(
                            text = "分流规则 (${state.routingRules.size})",
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    },
                    modifier = Modifier.testTag("routing_tab_rules")
                )
                Tab(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    text = {
                        Text(
                            text = "实时探测 (${state.routeRecords.size})",
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    },
                    modifier = Modifier.testTag("routing_tab_probes")
                )
                Tab(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    text = {
                        Text(
                            text = "默认策略",
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    },
                    modifier = Modifier.testTag("routing_tab_policy")
                )
            }

            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth(),
                contentAlignment = Alignment.TopCenter
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .widthIn(max = 920.dp)
                        .padding(horizontal = horizontalPadding)
                ) {
                    when (selectedTab) {
                        0 -> {
                            RulesListPane(
                                rules = state.routingRules,
                                onAddRule = {
                                    editingRule = null
                                    showRuleDialog = true
                                },
                                onEditRule = { rule ->
                                    editingRule = rule
                                    showRuleDialog = true
                                },
                                onDeleteRule = onDeleteRule,
                                onToggleRuleEnabled = onToggleRuleEnabled,
                                onQuickChangeAction = { rule, nextAction ->
                                    onSaveRule(
                                        rule.copy(
                                            action = nextAction,
                                            autoDetected = nextAction == RoutingRuleAction.AUTO && rule.autoDetected,
                                            note = if (nextAction == RoutingRuleAction.AUTO) {
                                                "待重新探测本地可达性"
                                            } else {
                                                "手动强制: ${nextAction.shortLabel}"
                                            }
                                        )
                                    )
                                },
                                onClearAutoRules = onClearAutoRules,
                                modifier = Modifier.fillMaxSize()
                            )
                        }

                        1 -> {
                            RecentProbesCard(
                                records = state.routeRecords,
                                onQuickSetRoute = onQuickSetTargetRoute,
                                onClearProbeCache = onClearProbeCache,
                                modifier = Modifier.fillMaxSize()
                            )
                        }

                        else -> {
                            Column(
                                modifier = Modifier
                                    .fillMaxSize()
                                    .verticalScroll(rememberScrollState())
                                    .padding(top = 12.dp, bottom = 24.dp),
                                verticalArrangement = Arrangement.spacedBy(14.dp)
                            ) {
                                DefaultPolicyCard(
                                    selectedMode = state.settings.defaultRoutingMode,
                                    rules = state.routingRules,
                                    probeCount = state.routeRecords.size,
                                    onModeSelected = onDefaultModeChanged,
                                    onClearProbeCache = onClearProbeCache
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    if (showRuleDialog) {
        RoutingRuleEditorDialog(
            initialRule = editingRule,
            onDismiss = { showRuleDialog = false },
            onSave = { rule ->
                showRuleDialog = false
                onSaveRule(rule)
            }
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun DefaultPolicyCard(
    selectedMode: DefaultRoutingMode,
    rules: List<RoutingRule>,
    probeCount: Int,
    onModeSelected: (DefaultRoutingMode) -> Unit,
    onClearProbeCache: () -> Unit
) {
    val proxyCount = rules.count { it.enabled && it.action == RoutingRuleAction.PROXY }
    val directCount = rules.count { it.enabled && it.action == RoutingRuleAction.DIRECT }

    Surface(
        shape = RoundedCornerShape(20.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Rounded.AltRoute,
                        contentDescription = null,
                        tint = ElectricCyan,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "默认分流策略",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }

                TextButton(
                    onClick = onClearProbeCache,
                    modifier = Modifier
                        .minimumInteractiveComponentSize()
                        .testTag("clear_probe_cache_button")
                ) {
                    Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("重测缓存")
                }
            }

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                SummaryBadge("远程规则 $proxyCount", EmeraldConnected)
                SummaryBadge("本地规则 $directCount", IndigoAccent)
                SummaryBadge("已记录目标 $probeCount", AmberConnecting)
            }

            DefaultRoutingMode.entries.forEach { mode ->
                val isSelected = selectedMode == mode
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = if (isSelected) {
                        ElectricCyan.copy(alpha = 0.10f)
                    } else {
                        MaterialTheme.colorScheme.surface.copy(alpha = 0.55f)
                    },
                    border = BorderStroke(
                        1.dp,
                        if (isSelected) ElectricCyan.copy(alpha = 0.65f)
                        else MaterialTheme.colorScheme.outline.copy(alpha = 0.25f)
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .clickable { onModeSelected(mode) }
                        .testTag("default_routing_mode_${mode.name}")
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        RadioButton(
                            selected = isSelected,
                            onClick = { onModeSelected(mode) }
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = mode.label,
                                style = MaterialTheme.typography.bodyLarge,
                                color = MaterialTheme.colorScheme.onSurface,
                                fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Normal
                            )
                            Text(
                                text = mode.description,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SummaryBadge(text: String, color: androidx.compose.ui.graphics.Color) {
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = color.copy(alpha = 0.14f)
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            color = color,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun RulesListPane(
    rules: List<RoutingRule>,
    onAddRule: () -> Unit,
    onEditRule: (RoutingRule) -> Unit,
    onDeleteRule: (String) -> Unit,
    onToggleRuleEnabled: (String, Boolean) -> Unit,
    onQuickChangeAction: (RoutingRule, RoutingRuleAction) -> Unit,
    onClearAutoRules: () -> Unit,
    modifier: Modifier = Modifier
) {
    var filter by remember { mutableStateOf(RuleFilterOption.ALL) }
    var searchQuery by remember { mutableStateOf("") }
    val hasAutoRules = remember(rules) { rules.any { it.autoDetected } }

    val filtered = remember(rules, filter, searchQuery) {
        val cleanQuery = searchQuery.trim().lowercase()
        rules.filter { rule ->
            val matchFilter = when (filter) {
                RuleFilterOption.ALL -> true
                RuleFilterOption.PROXY -> rule.action == RoutingRuleAction.PROXY
                RuleFilterOption.DIRECT -> rule.action == RoutingRuleAction.DIRECT
                RuleFilterOption.AUTO -> rule.action == RoutingRuleAction.AUTO
            }
            val matchSearch = cleanQuery.isEmpty() ||
                rule.pattern.contains(cleanQuery, ignoreCase = true) ||
                rule.note.contains(cleanQuery, ignoreCase = true)
            matchFilter && matchSearch
        }
    }

    var currentPage by remember { mutableIntStateOf(1) }
    var pageSize by remember { mutableIntStateOf(10) }
    val listState = rememberLazyListState()

    val totalPages = maxOf(1, (filtered.size + pageSize - 1) / pageSize)
    val safePage = currentPage.coerceIn(1, totalPages)
    val pagedRules = remember(filtered, safePage, pageSize) {
        if (filtered.isEmpty()) {
            emptyList()
        } else {
            val fromIndex = (safePage - 1) * pageSize
            val toIndex = minOf(fromIndex + pageSize, filtered.size)
            filtered.subList(fromIndex, toIndex)
        }
    }

    LaunchedEffect(filter, searchQuery, pageSize) {
        currentPage = 1
    }

    LaunchedEffect(safePage) {
        if (pagedRules.isNotEmpty()) {
            listState.scrollToItem(0)
        }
    }

    LazyColumn(
        state = listState,
        contentPadding = PaddingValues(top = 12.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        modifier = modifier.fillMaxSize()
    ) {
        item(key = "rules_controls") {
            Surface(
                shape = RoundedCornerShape(20.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(14.dp)) {
                    FlowRow(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.padding(vertical = 6.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Public,
                                contentDescription = null,
                                tint = EmeraldConnected,
                                modifier = Modifier.size(20.dp)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = "站点端口 / IP 分流规则",
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }

                        Row(verticalAlignment = Alignment.CenterVertically) {
                            if (hasAutoRules) {
                                TextButton(
                                    onClick = onClearAutoRules,
                                    modifier = Modifier
                                        .minimumInteractiveComponentSize()
                                        .testTag("clear_auto_rules_button")
                                ) {
                                    Text("清空自动")
                                }
                            }
                            OutlinedButton(
                                onClick = onAddRule,
                                modifier = Modifier
                                    .minimumInteractiveComponentSize()
                                    .testTag("header_add_rule_button")
                            ) {
                                Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(modifier = Modifier.width(4.dp))
                                Text("新增")
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(8.dp))

                    OutlinedTextField(
                        value = searchQuery,
                        onValueChange = { searchQuery = it },
                        placeholder = { Text("搜索域名、站点:端口、IP 或备注…") },
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("routing_search_input")
                    )

                    Spacer(modifier = Modifier.height(8.dp))

                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        RuleFilterOption.entries.forEach { option ->
                            FilterChip(
                                selected = filter == option,
                                onClick = { filter = option },
                                label = { Text(option.label) }
                            )
                        }
                    }
                }
            }
        }

        if (filtered.isEmpty()) {
            item(key = "rules_empty") {
                Surface(
                    shape = RoundedCornerShape(20.dp),
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(24.dp)
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.AltRoute,
                            contentDescription = null,
                            tint = ElectricCyan,
                            modifier = Modifier.size(40.dp)
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        Text(
                            text = if (rules.isEmpty()) "访问站点后会自动添加到此处" else "没有匹配的规则",
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = "首次访问站点端口时会自动测试本地网络是否可达；不可达将走服务端转发并锁定为强制远程规则（同主域名的根域或子域均免测直走远程），除非手动改为本地直连。",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (rules.isEmpty()) {
                            Spacer(modifier = Modifier.height(14.dp))
                            Button(onClick = onAddRule) {
                                Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("手动添加规则")
                            }
                        }
                    }
                }
            }
        } else {
            items(pagedRules, key = { it.id }) { rule ->
                RoutingRuleCard(
                    rule = rule,
                    onToggleEnabled = { onToggleRuleEnabled(rule.id, it) },
                    onSelectAction = { next ->
                        onQuickChangeAction(rule, next)
                    },
                    onEdit = { onEditRule(rule) },
                    onDelete = { onDeleteRule(rule.id) }
                )
            }

            item(key = "rules_pagination") {
                PaginationBar(
                    currentPage = safePage,
                    totalPages = totalPages,
                    totalItems = filtered.size,
                    pageSize = pageSize,
                    tagPrefix = "rules",
                    onPageChange = { currentPage = it },
                    onCyclePageSize = {
                        pageSize = when (pageSize) {
                            10 -> 20
                            20 -> 50
                            else -> 10
                        }
                    }
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun RoutingRuleCard(
    rule: RoutingRule,
    onToggleEnabled: (Boolean) -> Unit,
    onSelectAction: (RoutingRuleAction) -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit
) {
    val targetType = remember(rule.pattern) { RoutingRuleMatcher.classifyPattern(rule.pattern) }
    val actionColor = when (rule.action) {
        RoutingRuleAction.PROXY -> EmeraldConnected
        RoutingRuleAction.DIRECT -> IndigoAccent
        RoutingRuleAction.AUTO -> AmberConnecting
    }

    Surface(
        shape = RoundedCornerShape(14.dp),
        color = if (rule.enabled) {
            MaterialTheme.colorScheme.surfaceContainer
        } else {
            MaterialTheme.colorScheme.surfaceContainer.copy(alpha = 0.5f)
        },
        border = BorderStroke(
            1.dp,
            if (rule.enabled) actionColor.copy(alpha = 0.4f)
            else MaterialTheme.colorScheme.outline.copy(alpha = 0.25f)
        ),
        modifier = Modifier
            .fillMaxWidth()
            .testTag("routing_rule_card_${rule.id}")
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                    FlowRow(
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Surface(
                            shape = RoundedCornerShape(6.dp),
                            color = ElectricCyan.copy(alpha = 0.14f)
                        ) {
                            Text(
                                text = targetType.label,
                                style = MaterialTheme.typography.labelSmall,
                                color = ElectricCyan,
                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                            )
                        }
                        Surface(
                            shape = RoundedCornerShape(6.dp),
                            color = if (rule.autoDetected) {
                                AmberConnecting.copy(alpha = 0.14f)
                            } else {
                                EmeraldConnected.copy(alpha = 0.14f)
                            }
                        ) {
                            Text(
                                text = if (rule.autoDetected) "自动探测" else "强制生效",
                                style = MaterialTheme.typography.labelSmall,
                                color = if (rule.autoDetected) AmberConnecting else EmeraldConnected,
                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                            )
                        }
                    }
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = rule.pattern,
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.onSurface,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                    if (rule.note.isNotBlank()) {
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = rule.note,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
                Switch(
                    checked = rule.enabled,
                    onCheckedChange = onToggleEnabled,
                    modifier = Modifier.testTag("toggle_rule_${rule.id}")
                )
            }

            Spacer(modifier = Modifier.height(8.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    listOf(
                        RoutingRuleAction.PROXY to "强制转发",
                        RoutingRuleAction.DIRECT to "强制本地",
                        RoutingRuleAction.AUTO to "重测"
                    ).forEach { (itemAction, pillLabel) ->
                        val selected = rule.action == itemAction
                        val pillColor = when (itemAction) {
                            RoutingRuleAction.PROXY -> EmeraldConnected
                            RoutingRuleAction.DIRECT -> IndigoAccent
                            RoutingRuleAction.AUTO -> AmberConnecting
                        }
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = if (selected) pillColor.copy(alpha = 0.22f) else MaterialTheme.colorScheme.surfaceContainer,
                            border = BorderStroke(
                                1.dp,
                                if (selected) pillColor.copy(alpha = 0.75f)
                                else MaterialTheme.colorScheme.outline.copy(alpha = 0.25f)
                            ),
                            modifier = Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .clickable { onSelectAction(itemAction) }
                        ) {
                            Text(
                                text = pillLabel,
                                style = MaterialTheme.typography.labelSmall,
                                color = if (selected) pillColor else MaterialTheme.colorScheme.onSurfaceVariant,
                                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
                            )
                        }
                    }
                }

                Row(verticalAlignment = Alignment.CenterVertically) {
                    IconButton(
                        onClick = onEdit,
                        modifier = Modifier
                            .minimumInteractiveComponentSize()
                            .testTag("edit_rule_${rule.id}")
                    ) {
                        Icon(Icons.Rounded.Edit, contentDescription = "编辑规则")
                    }
                    IconButton(
                        onClick = onDelete,
                        modifier = Modifier
                            .minimumInteractiveComponentSize()
                            .testTag("delete_rule_${rule.id}")
                    ) {
                        Icon(
                            Icons.Rounded.DeleteOutline,
                            contentDescription = "删除规则",
                            tint = MaterialTheme.colorScheme.error
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun RecentProbesCard(
    records: List<RouteTraceRecord>,
    onQuickSetRoute: (String, RoutingRuleAction) -> Unit,
    onClearProbeCache: () -> Unit,
    modifier: Modifier = Modifier
) {
    val timeFormatter = remember { SimpleDateFormat("HH:mm:ss", Locale.getDefault()) }
    var currentPage by remember { mutableIntStateOf(1) }
    var pageSize by remember { mutableIntStateOf(10) }
    val listState = rememberLazyListState()

    val totalPages = maxOf(1, (records.size + pageSize - 1) / pageSize)
    val safePage = currentPage.coerceIn(1, totalPages)
    val pagedRecords = remember(records, safePage, pageSize) {
        if (records.isEmpty()) {
            emptyList()
        } else {
            val fromIndex = (safePage - 1) * pageSize
            val toIndex = minOf(fromIndex + pageSize, records.size)
            records.subList(fromIndex, toIndex)
        }
    }

    LaunchedEffect(pageSize) {
        currentPage = 1
    }

    LaunchedEffect(safePage) {
        if (pagedRecords.isNotEmpty()) {
            listState.scrollToItem(0)
        }
    }

    LazyColumn(
        state = listState,
        contentPadding = PaddingValues(top = 12.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        modifier = modifier.fillMaxSize()
    ) {
        item(key = "probes_header") {
            Surface(
                shape = RoundedCornerShape(20.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 10.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Radar,
                            contentDescription = null,
                            tint = AmberConnecting,
                            modifier = Modifier.size(20.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "实时探测与分流记录",
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    if (records.isNotEmpty()) {
                        TextButton(
                            onClick = onClearProbeCache,
                            modifier = Modifier.minimumInteractiveComponentSize()
                        ) {
                            Text("清空")
                        }
                    }
                }
            }
        }

        if (records.isEmpty()) {
            item(key = "probes_empty") {
                Surface(
                    shape = RoundedCornerShape(20.dp),
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "代理运行后将在此显示每个域名/IP 的首次探测结果，可一键固定为「远程」或「本地」规则",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(24.dp)
                    )
                }
            }
        } else {
            items(pagedRecords, key = { "${it.target}:${it.port}" }) { item ->
                val outcomeColor = when (item.outcome) {
                    RouteOutcome.RULE_PROXY,
                    RouteOutcome.AUTO_PROXY -> EmeraldConnected
                    RouteOutcome.RULE_DIRECT,
                    RouteOutcome.AUTO_LOCAL -> IndigoAccent
                    RouteOutcome.AUTO_FALLBACK_LOCAL -> CoralError
                }
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    border = BorderStroke(1.dp, outcomeColor.copy(alpha = 0.3f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(12.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "${item.target}:${item.port}",
                                style = MaterialTheme.typography.titleSmall,
                                color = MaterialTheme.colorScheme.onSurface,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = "${timeFormatter.format(Date(item.updatedAtMillis))} · ${item.hitCount}次",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }

                        if (item.target != item.resolvedIp) {
                            Spacer(modifier = Modifier.height(2.dp))
                            Text(
                                text = "解析 IP: ${item.resolvedIp}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }

                        Spacer(modifier = Modifier.height(6.dp))

                        FlowRow(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Box(modifier = Modifier.padding(vertical = 4.dp)) {
                                SummaryBadge(item.outcome.label, outcomeColor)
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                TextButton(
                                    onClick = { onQuickSetRoute("${item.target}:${item.port}", RoutingRuleAction.PROXY) },
                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                                    modifier = Modifier.minimumInteractiveComponentSize()
                                ) {
                                    Text("走远程", color = EmeraldConnected)
                                }
                                TextButton(
                                    onClick = { onQuickSetRoute("${item.target}:${item.port}", RoutingRuleAction.DIRECT) },
                                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                                    modifier = Modifier.minimumInteractiveComponentSize()
                                ) {
                                    Text("走本地", color = IndigoAccent)
                                }
                            }
                        }
                    }
                }
            }

            item(key = "probes_pagination") {
                PaginationBar(
                    currentPage = safePage,
                    totalPages = totalPages,
                    totalItems = records.size,
                    pageSize = pageSize,
                    tagPrefix = "probes",
                    onPageChange = { currentPage = it },
                    onCyclePageSize = {
                        pageSize = when (pageSize) {
                            10 -> 20
                            20 -> 50
                            else -> 10
                        }
                    }
                )
            }
        }
    }
}

@Composable
private fun PaginationBar(
    currentPage: Int,
    totalPages: Int,
    totalItems: Int,
    pageSize: Int,
    tagPrefix: String,
    onPageChange: (Int) -> Unit,
    onCyclePageSize: () -> Unit
) {
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.25f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 6.dp, vertical = 2.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            IconButton(
                onClick = { if (currentPage > 1) onPageChange(currentPage - 1) },
                enabled = currentPage > 1,
                modifier = Modifier
                    .minimumInteractiveComponentSize()
                    .testTag("${tagPrefix}_prev_page")
            ) {
                Icon(
                    imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowLeft,
                    contentDescription = "上一页"
                )
            }

            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally),
                modifier = Modifier.weight(1f).padding(horizontal = 4.dp)
            ) {
                Text(
                    text = "第 $currentPage / $totalPages 页 · 共 $totalItems 条",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false)
                )
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = ElectricCyan.copy(alpha = 0.14f),
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .clickable(onClick = onCyclePageSize)
                        .testTag("${tagPrefix}_page_size")
                ) {
                    Text(
                        text = "$pageSize/页",
                        style = MaterialTheme.typography.labelSmall,
                        color = ElectricCyan,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp)
                    )
                }
            }

            IconButton(
                onClick = { if (currentPage < totalPages) onPageChange(currentPage + 1) },
                enabled = currentPage < totalPages,
                modifier = Modifier
                    .minimumInteractiveComponentSize()
                    .testTag("${tagPrefix}_next_page")
            ) {
                Icon(
                    imageVector = Icons.AutoMirrored.Rounded.KeyboardArrowRight,
                    contentDescription = "下一页"
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun RoutingRuleEditorDialog(
    initialRule: RoutingRule?,
    onDismiss: () -> Unit,
    onSave: (RoutingRule) -> Unit
) {
    var pattern by remember(initialRule) { mutableStateOf(initialRule?.pattern ?: "") }
    var action by remember(initialRule) { mutableStateOf(initialRule?.action ?: RoutingRuleAction.PROXY) }
    var note by remember(initialRule) { mutableStateOf(initialRule?.note ?: "") }
    var validationError by remember { mutableStateOf<String?>(null) }

    Dialog(onDismissRequest = onDismiss) {
        Surface(
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.45f)),
            modifier = Modifier
                .fillMaxWidth()
                .widthIn(max = 520.dp)
        ) {
            Column(
                modifier = Modifier
                    .verticalScroll(rememberScrollState())
                    .padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text(
                    text = if (initialRule == null) "添加域名 / IP 分流规则" else "编辑分流规则",
                    style = MaterialTheme.typography.titleLarge,
                    color = MaterialTheme.colorScheme.onSurface
                )

                OutlinedTextField(
                    value = pattern,
                    onValueChange = {
                        pattern = it
                        validationError = null
                    },
                    label = { Text("站点:端口、域名、泛域名、IP 或网段") },
                    placeholder = { Text("例如 example.com:443 / *.google.com / 192.168.1.0/24") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("routing_pattern_input")
                )

                Text(
                    text = "常用示例（点击填入）",
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    listOf("example.com:443", "192.168.1.10:8080", "*.google.com", "*.github.com", "192.168.0.0/16").forEach { sample ->
                        FilterChip(
                            selected = pattern.trim().equals(sample, ignoreCase = true),
                            onClick = {
                                pattern = sample
                                validationError = null
                            },
                            label = { Text(sample) }
                        )
                    }
                }

                Text(
                    text = "流量出口选择",
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                RoutingRuleAction.entries.forEach { item ->
                    val isSelected = action == item
                    val icon = when (item) {
                        RoutingRuleAction.PROXY -> Icons.Rounded.Public
                        RoutingRuleAction.DIRECT -> Icons.Rounded.Wifi
                        RoutingRuleAction.AUTO -> Icons.Rounded.Radar
                    }
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = if (isSelected) {
                            ElectricCyan.copy(alpha = 0.12f)
                        } else {
                            MaterialTheme.colorScheme.surfaceContainer
                        },
                        border = BorderStroke(
                            1.dp,
                            if (isSelected) ElectricCyan.copy(alpha = 0.65f)
                            else MaterialTheme.colorScheme.outline.copy(alpha = 0.3f)
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .clickable { action = item }
                            .testTag("rule_action_${item.name}")
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            RadioButton(selected = isSelected, onClick = { action = item })
                            Icon(icon, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(item.label, style = MaterialTheme.typography.bodyLarge)
                        }
                    }
                }

                OutlinedTextField(
                    value = note,
                    onValueChange = { note = it },
                    label = { Text("备注（可选）") },
                    placeholder = { Text("例如 公司内网 / 海外服务") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("routing_note_input")
                )

                if (validationError != null) {
                    Text(
                        text = validationError.orEmpty(),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.error
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.End
                ) {
                    TextButton(onClick = onDismiss) {
                        Text("取消")
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    Button(
                        onClick = {
                            val err = RoutingRuleMatcher.validatePattern(pattern)
                            if (err != null) {
                                validationError = err
                                return@Button
                            }
                            onSave(
                                RoutingRule(
                                    id = initialRule?.id ?: UUID.randomUUID().toString(),
                                    pattern = RoutingRuleMatcher.normalizePattern(pattern),
                                    action = action,
                                    enabled = initialRule?.enabled ?: true,
                                    note = note.trim(),
                                    autoDetected = action == RoutingRuleAction.AUTO && (initialRule?.autoDetected ?: false),
                                    updatedAtMillis = System.currentTimeMillis()
                                )
                            )
                        },
                        modifier = Modifier.testTag("save_routing_rule_button")
                    ) {
                        Text("保存规则")
                    }
                }
            }
        }
    }
}
