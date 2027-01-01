package com.bdallnet.vpn.model

import com.bdallnet.vpn.ui.validate
import org.junit.Assert.*
import org.junit.Test

class ProtocolDraftsTest {
    private val forms = ProtocolDrafts()
    // Distinct nil and example IDs make cross-protocol draft mix-ups visible.
    private val vless = Profile(name = "vless-test", server = "one.example", port = 8443,
        uuid = java.util.UUID(0L, 0L).toString(), sni = "sni.example", wsPath = "/vless",
        wsHost = "ws.example", multiplex = true, tlsFingerprint = "chrome", alpn = "http/1.1",
        slowDnsEnabled = false, dnsDomain = "dns.example", publicKey = "ab".repeat(32))

    @Test fun freshTabsDoNotInheritCredentialsOrTransport() {
        for (tab in listOf(Protocol.VMESS, Protocol.TROJAN, Protocol.SSH)) {
            val p = forms.select(vless, tab)
            assertEquals(tab, p.protocol)
            assertEquals(tab.defaultPort, p.port)
            assertTrue(listOf(p.name, p.server, p.uuid, p.password, p.sni, p.wsHost, p.wsPath,
                p.tlsFingerprint, p.alpn).all { it.isEmpty() })
            assertNull(p.multiplex)
            assertEquals(vless, forms.select(p, Protocol.VLESS))
        }
    }

    @Test fun roundTripPreservesIndependentDraftsAndSharesDns() {
        val vm = forms.select(vless, Protocol.VMESS).copy(server = "two.example", port = 81,
            uuid = java.util.UUID(0L, 1L).toString(), alterId = 7, vmessSecurity = "zero")
        val trojan = forms.select(vm, Protocol.TROJAN).copy(password = "trojan", server = "three.example")
        val ssh = forms.select(trojan, Protocol.SSH).copy(username = "user", password = "ssh",
            sshPayload = "CONNECT [host_port] HTTP/1.1", sshProxy = "proxy.example:80")
        val dns = ssh.toggleSlowDns(true).copy(dnsType = DnsType.TXT)
        var current = dns
        for (original in listOf(vless, vm, trojan, ssh)) {
            current = forms.select(current, original.protocol)
            assertEquals(original.toggleSlowDns(true).copy(dnsType = DnsType.TXT), current)
        }
    }

    @Test fun pastedProfileOnlyReplacesTheDestination() {
        val link = Profile(protocol = Protocol.TROJAN, password = "test", server = "three.example",
            wsPath = "/trojan", tlsFingerprint = "firefox", alpn = "h2")
        val result = forms.paste(vless, link)
        assertEquals("", result.uuid)
        assertEquals("test", result.password)
        assertEquals("firefox", result.tlsFingerprint)
        assertEquals("h2", result.alpn)
        assertEquals(vless, forms.select(result, Protocol.VLESS))
    }

    @Test fun validationUsesOnlySelectedProtocol() {
        assertNull(validate(vless))
        assertNotNull(validate(vless.copy(uuid = "bad")))
        val vm = vless.copy(protocol = Protocol.VMESS, vlessEncryption = "irrelevant")
        assertNull(validate(vm))
        assertNotNull(validate(vm.copy(alterId = 65536)))
        assertNotNull(validate(vm.copy(vmessSecurity = "invalid")))
        val trojan = vless.copy(protocol = Protocol.TROJAN, uuid = "", password = "secret")
        assertNull(validate(trojan))
        assertNotNull(validate(trojan.copy(password = "")))
        assertNotNull(validate(trojan.copy(alpn = "bad")))
        val ssh = trojan.copy(protocol = Protocol.SSH, alpn = "irrelevant", username = "test")
        assertNull(validate(ssh))
        assertNotNull(validate(ssh.copy(username = "")))
    }
}
