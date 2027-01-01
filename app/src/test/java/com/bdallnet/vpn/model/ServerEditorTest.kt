package com.bdallnet.vpn.model

import com.bdallnet.vpn.core.SlowDnsSupport
import com.bdallnet.vpn.net.SshHttp
import com.bdallnet.vpn.ui.showDnsFields
import com.bdallnet.vpn.data.LinkImporter
import org.junit.Assert.*
import org.junit.Test

class ServerEditorTest {
    @Test fun offHidesDnsEvenAfterExpansion() {
        val p = saved.toggleSlowDns(false)
        assertFalse(p.showDnsFields(true))
        assertFalse(p.usesDnstt)
    }

    @Test fun firstEnableUsesAutomaticModes() {
        val p = Profile().toggleSlowDns(true)
        assertTrue(p.showDnsFields(false))
        assertEquals(ResolverMode.AUTO, p.resolverMode)
        assertEquals(DnsType.AUTO, p.dnsType)
    }

    @Test fun restoredManualModesAreUnchanged() {
        val p = saved.toggleSlowDns(false).toggleSlowDns(true)
        assertEquals(saved.copy(slowDnsEnabled = true), p)
        assertTrue(p.showDnsFields(false))
    }

    @Test fun sshShowsItsOwnSettingsWithExpandableDns() {
        val ssh = saved.selectProtocol(Protocol.SSH)
        assertTrue(ssh.protocol.usesSsh && ssh.usesDnstt)
        assertFalse(ssh.showDnsFields(false))
        assertTrue(ssh.showDnsFields(true))
        val legacy = ssh.copy(sshProxy = "proxy.example:8080")
        assertTrue(legacy.proxyOn)
        assertFalse(legacy.copy(sshOptions = SshOptions(enabled = false)).proxyOn)
    }

    @Test fun vmessHasSameVisibilityAndRoutingAsOtherXrayProtocols() {
        for (proto in listOf(Protocol.VMESS, Protocol.VLESS, Protocol.TROJAN)) {
            val p = saved.selectProtocol(proto)
            assertFalse(p.protocol.usesSsh)
            assertTrue(p.showDnsFields(false) && p.usesDnstt)
            assertFalse(p.toggleSlowDns(false).usesDnstt)
        }
    }

    @Test fun sshClipboardRestoresCredentialsWithoutTouchingDns() {
        val link = LinkImporter.parse("ssh://name:p%40ss+%3A@[::1]#demo").profiles.single()
        assertEquals("p@ss+:", link.password)
        assertEquals(22, link.port)
        assertEquals("::1", link.server)
        for (enabled in listOf(true, false)) {
            val p = saved.toggleSlowDns(enabled).withServer(link)
            assertEquals(if (enabled) Protocol.SLOWDNS else Protocol.SSH, p.protocol)
            assertEquals(saved.publicKey, p.publicKey)
            assertEquals(saved.dnsDomain, p.dnsDomain)
            assertEquals(saved.resolver, p.resolver)
            assertEquals(enabled, p.usesDnstt)
        }
    }
    private val saved = Profile(dnsDomain = "ns.example.test", publicKey = "ab".repeat(32),
        dnsType = DnsType.VX, resolverMode = ResolverMode.MANUAL, hcMode = true,
        resolver = "1.1.1.1,8.8.8.8:53", mtu = 1200)

    @Test fun legacyAndNewProfiles() {
        assertTrue(saved.usesDnstt)
        assertFalse(saved.copy(protocol = Protocol.SSH).slowDnsOn)
        assertTrue(saved.copy(protocol = Protocol.SLOWDNS).slowDnsOn)
        val first = Profile().toggleSlowDns(true)
        assertTrue(first.hcMode && first.slowDnsOn)
        assertFalse(first.usesDnstt)
        assertEquals(ResolverMode.AUTO, first.resolverMode)
        assertEquals(DnsType.AUTO, first.dnsType)
    }

    @Test fun clipboardDoesNotReplaceExistingTunnelSettings() {
        for (proto in Protocol.entries.filter { it.usesXray }) for (enabled in listOf(false, true)) {
            val link = Profile(protocol = proto, server = "new.test", dnsDomain = "other.test", publicKey = "ef".repeat(32))
            val merged = saved.toggleSlowDns(enabled).withServer(link)
            assertEquals(proto, merged.protocol)
            assertEquals("new.test", merged.server)
            assertEquals(saved.id, merged.id)
            assertEquals(enabled, merged.usesDnstt)
            assertEquals(saved.publicKey, merged.publicKey)
            assertEquals(saved.dnsDomain, merged.dnsDomain)
            assertEquals(saved.resolver, merged.resolver)
            assertEquals(saved.resolverMode, merged.resolverMode)
            assertEquals(saved.dnsType, merged.dnsType)
            assertTrue(merged.hcMode)
            assertEquals(saved.mtu, merged.mtu)
        }
    }

    @Test fun switchAndProtocolChangesPreserveSavedSettings() {
        val direct = saved.toggleSlowDns(false)
        for (proto in Protocol.entries.filter { it != Protocol.SLOWDNS }) {
            val p = direct.selectProtocol(proto)
            assertFalse(p.usesDnstt)
            val active = p.toggleSlowDns(true)
            assertTrue(active.usesDnstt)
            assertEquals(if (proto == Protocol.SSH) Protocol.SLOWDNS else proto, active.protocol)
            assertEquals(saved.publicKey, active.publicKey)
            assertEquals(saved.dnsDomain, active.dnsDomain)
            assertEquals(p, active.toggleSlowDns(false))
        }
    }

    @Test fun manualDnsAndProxyValidation() {
        for (s in listOf("1.1.1.1", "dns.example:53", "[::1]:53", "2001:db8::1")) assertTrue(SlowDnsSupport.validResolver(s))
        for (s in listOf("auto", "", "1.2.3.999", "host:65536", "host:0", "a b", "host:xyz")) assertFalse(SlowDnsSupport.validResolver(s))
        assertNull(SshHttp.proxyAddress("proxy.test"))
        assertEquals("proxy.test" to 8080, SshHttp.proxyAddress("proxy.test:8080"))
    }
}
