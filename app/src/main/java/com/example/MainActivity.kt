package com.example

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.AltRoute
import androidx.compose.material.icons.automirrored.rounded.AltRoute
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Terminal
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.example.model.ProxyServerProfile
import com.example.proxy.ProxyTunnelManager
import com.example.ui.ProxyViewModel
import com.example.ui.VpnUiEvent
import com.example.ui.screens.DashboardScreen
import com.example.ui.screens.LogsAndSettingsScreen
import com.example.ui.screens.RoutingScreen
import com.example.ui.screens.ServerEditorDialog
import com.example.ui.screens.ServersScreen
import com.example.ui.theme.NetRelayTheme

private const val ROUTE_DASHBOARD = "dashboard"
private const val ROUTE_SERVERS = "servers"
private const val ROUTE_ROUTING = "routing"
private const val ROUTE_LOGS_SETTINGS = "logs_settings"

private data class NavDestination(
    val route: String,
    val labelRes: Int,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector,
    val testTag: String
)

private val TopDestinations = listOf(
    NavDestination(
        route = ROUTE_DASHBOARD,
        labelRes = R.string.nav_dashboard,
        selectedIcon = Icons.Rounded.Shield,
        unselectedIcon = Icons.Outlined.Shield,
        testTag = "nav_dashboard"
    ),
    NavDestination(
        route = ROUTE_SERVERS,
        labelRes = R.string.nav_servers,
        selectedIcon = Icons.Rounded.Dns,
        unselectedIcon = Icons.Outlined.Dns,
        testTag = "nav_servers"
    ),
    NavDestination(
        route = ROUTE_ROUTING,
        labelRes = R.string.nav_routing,
        selectedIcon = Icons.AutoMirrored.Rounded.AltRoute,
        unselectedIcon = Icons.AutoMirrored.Outlined.AltRoute,
        testTag = "nav_routing"
    ),
    NavDestination(
        route = ROUTE_LOGS_SETTINGS,
        labelRes = R.string.nav_logs,
        selectedIcon = Icons.Rounded.Terminal,
        unselectedIcon = Icons.Outlined.Terminal,
        testTag = "nav_logs"
    )
)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            NetRelayTheme {
                NetRelayApp()
            }
        }
    }

    override fun onStart() {
        super.onStart()
        ProxyTunnelManager.ensureAliveOnForeground()
    }
}

@Composable
fun NetRelayApp(viewModel: ProxyViewModel = viewModel()) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val navController = rememberNavController()
    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = backStackEntry?.destination?.route ?: ROUTE_DASHBOARD
    val snackbarHostState = remember { SnackbarHostState() }
    val context = LocalContext.current

    var showServerEditor by remember { mutableStateOf(false) }
    var editingProfile by remember { mutableStateOf<ProxyServerProfile?>(null) }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        viewModel.onVpnPermissionResult(result.resultCode == Activity.RESULT_OK)
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { _ -> }

    LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    LaunchedEffect(Unit) {
        viewModel.events.collect { event ->
            when (event) {
                is VpnUiEvent.RequestVpnPermission -> vpnPermissionLauncher.launch(event.intent)
                is VpnUiEvent.ShowMessage -> snackbarHostState.showSnackbar(event.message)
                VpnUiEvent.OpenServerEditorForSetup -> {
                    editingProfile = null
                    showServerEditor = true
                }
            }
        }
    }

    fun navigateTo(route: String) {
        navController.navigate(route) {
            popUpTo(navController.graph.findStartDestination().id) {
                saveState = true
            }
            launchSingleTop = true
            restoreState = true
        }
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val isTabletOrWide = maxWidth >= 600.dp

        Scaffold(
            modifier = Modifier.fillMaxSize(),
            contentWindowInsets = WindowInsets.safeDrawing,
            snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
            topBar = {
                Surface(
                    color = MaterialTheme.colorScheme.background,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Box(
                        modifier = Modifier
                            .windowInsetsPadding(
                                WindowInsets.safeDrawing.only(
                                    WindowInsetsSides.Top + WindowInsetsSides.Horizontal
                                )
                            )
                            .fillMaxWidth()
                            .height(34.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = stringResource(R.string.app_name),
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        HorizontalDivider(
                            color = MaterialTheme.colorScheme.outline.copy(alpha = 0.14f),
                            modifier = Modifier.align(Alignment.BottomCenter)
                        )
                    }
                }
            },
            bottomBar = {
                if (!isTabletOrWide) {
                    NavigationBar {
                        TopDestinations.forEach { dest ->
                            val selected = currentRoute == dest.route
                            NavigationBarItem(
                                selected = selected,
                                onClick = { navigateTo(dest.route) },
                                icon = {
                                    Icon(
                                        imageVector = if (selected) dest.selectedIcon else dest.unselectedIcon,
                                        contentDescription = stringResource(dest.labelRes)
                                    )
                                },
                                label = { Text(stringResource(dest.labelRes)) },
                                modifier = Modifier.testTag(dest.testTag)
                            )
                        }
                    }
                }
            }
        ) { innerPadding ->
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                if (isTabletOrWide) {
                    NavigationRail(
                        containerColor = MaterialTheme.colorScheme.surface
                    ) {
                        TopDestinations.forEach { dest ->
                            val selected = currentRoute == dest.route
                            NavigationRailItem(
                                selected = selected,
                                onClick = { navigateTo(dest.route) },
                                icon = {
                                    Icon(
                                        imageVector = if (selected) dest.selectedIcon else dest.unselectedIcon,
                                        contentDescription = stringResource(dest.labelRes)
                                    )
                                },
                                label = { Text(stringResource(dest.labelRes)) },
                                modifier = Modifier.testTag(dest.testTag)
                            )
                        }
                    }
                }

                Box(modifier = Modifier.weight(1f).fillMaxSize()) {
                    NavHost(
                        navController = navController,
                        startDestination = ROUTE_DASHBOARD
                    ) {
                        composable(ROUTE_DASHBOARD) {
                            DashboardScreen(
                                state = state,
                                isWideLayout = isTabletOrWide,
                                onToggleConnection = viewModel::toggleConnection,
                                onReconnectTunnel = { viewModel.reconnectTunnel(state.activeServer?.id) },
                                onAutoConnectChanged = viewModel::setAutoConnectOnLaunch,
                                onTestActiveServer = viewModel::testServerHandshake,
                                onAddOrEditServer = {
                                    editingProfile = state.activeServer
                                    showServerEditor = true
                                },
                                onOpenServers = { navigateTo(ROUTE_SERVERS) },
                                onOpenRouting = { navigateTo(ROUTE_ROUTING) },
                                onOpenLogs = { navigateTo(ROUTE_LOGS_SETTINGS) }
                            )
                        }

                        composable(ROUTE_SERVERS) {
                            ServersScreen(
                                state = state,
                                isWideLayout = isTabletOrWide,
                                onSelectServer = viewModel::selectServer,
                                onAddServer = {
                                    editingProfile = null
                                    showServerEditor = true
                                },
                                onEditServer = { profile ->
                                    editingProfile = profile
                                    showServerEditor = true
                                },
                                onDeleteServer = viewModel::deleteServer,
                                onTestServer = viewModel::testServerHandshake,
                                onReconnectServer = { serverId -> viewModel.reconnectTunnel(serverId) }
                            )
                        }

                        composable(ROUTE_ROUTING) {
                            RoutingScreen(
                                state = state,
                                isWideLayout = isTabletOrWide,
                                onDefaultModeChanged = viewModel::setDefaultRoutingMode,
                                onSaveRule = viewModel::saveRoutingRule,
                                onDeleteRule = viewModel::deleteRoutingRule,
                                onToggleRuleEnabled = viewModel::toggleRoutingRuleEnabled,
                                onQuickSetTargetRoute = viewModel::quickSetTargetRoute,
                                onClearProbeCache = viewModel::clearProbeCache,
                                onClearAutoRules = viewModel::clearAutoDetectedRules
                            )
                        }

                        composable(ROUTE_LOGS_SETTINGS) {
                            LogsAndSettingsScreen(
                                state = state,
                                isWideLayout = isTabletOrWide,
                                onAutoConnectChanged = viewModel::setAutoConnectOnLaunch,
                                onAutoStartOnBootChanged = viewModel::setAutoStartOnBoot,
                                onBypassLanChanged = viewModel::setBypassLan,
                                onMtuChanged = viewModel::setMtu,
                                onClearLogs = viewModel::clearLogs
                            )
                        }
                    }
                }
            }
        }
    }

    if (showServerEditor) {
        ServerEditorDialog(
            initialProfile = editingProfile,
            onImportCertificate = viewModel::importCertificate,
            onDismiss = { showServerEditor = false },
            onSave = { profile, connectNow ->
                showServerEditor = false
                viewModel.saveServer(profile, connectNow = connectNow)
            }
        )
    }
}
