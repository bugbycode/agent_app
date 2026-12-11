package com.example

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.example.data.ProxyConfigRepository
import com.example.model.ProxyProtocol
import com.example.model.ProxyServerProfile
import com.example.proxy.HttpConnectTunnelClient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ExampleRobolectricTest {

    @Test
    fun `read app name from context`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val appName = context.getString(R.string.app_name)
        assertEquals("NetRelay", appName)
    }

    @Test
    fun `http connect request includes basic auth header when credentials set`() {
        val req = HttpConnectTunnelClient.buildConnectRequest(
            targetHost = "93.184.216.34",
            targetPort = 443,
            username = "netty",
            password = "secret"
        )
        assertTrue(req.startsWith("CONNECT 93.184.216.34:443 HTTP/1.1\r\n"))
        assertTrue(req.contains("Proxy-Authorization: Basic "))
        assertTrue(req.endsWith("\r\n\r\n"))
    }

    @Test
    fun `server profile json roundtrip preserves fields`() {
        val list = listOf(
            ProxyServerProfile(
                id = "srv-1",
                name = "Windows Netty",
                protocol = ProxyProtocol.SOCKS5,
                host = "192.168.1.88",
                port = 1080,
                username = "user",
                password = "pw",
                latencyMs = 14L
            )
        )
        val encoded = ProxyConfigRepository.encodeServers(list)
        val decoded = ProxyConfigRepository.decodeServers(encoded)
        assertEquals(list, decoded)
    }
}
