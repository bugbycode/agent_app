package com.example

import android.app.Application
import com.example.proxy.ProxyTunnelManager

class NetRelayApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        ProxyTunnelManager.initialize(this)
    }
}
