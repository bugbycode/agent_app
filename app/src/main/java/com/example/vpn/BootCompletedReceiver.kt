package com.example.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import com.example.data.ProxyConfigRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

class BootCompletedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val pendingResult = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val repo = ProxyConfigRepository(context.applicationContext)
                val settings = repo.getSettings()
                val activeServer = repo.getActiveServer()
                if (settings.autoStartOnBoot && activeServer != null && VpnService.prepare(context) == null) {
                    ProxyVpnService.start(context.applicationContext)
                }
            } finally {
                pendingResult.finish()
            }
        }
    }
}
