package com.bdallnet.vpn.core

import com.bdallnet.vpn.model.Profile
import com.bdallnet.vpn.model.Protocol
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Guards the fix for the bundled core's rejection of `allowInsecure`.
 *
 * Every assertion here is about bytes the core actually receives, so a
 * regression that reintroduces the removed key fails the build instead of
 * failing on a phone.
 */
class XrayConfigBuilderTest {

    private val server = "example.test"
    private val uuid = java.util.UUID(0L, 0L).toString()
    private val pin = "aa".repeat(32)

    private fun vless(
        allowInsecure: Boolean = false,
        security: String = "tls",
        wsPath: String = "/tb-vless",
        sni: String = server,
        port: Int = 443
    ) = Profile(
        id = "p1",
        name = "test",
        protocol = Protocol.VLESS,
        server = server,
        port = port,
        uuid = uuid,
        security = security,
        sni = sni,
        wsPath = wsPath,
        allowInsecure = allowInsecure
    )

    @Test fun neverEmitsRemovedAllowInsecureKey() {
        for (flag in listOf(true, false)) {
            val json = XrayConfigBuilder.build(vless(allowInsecure = flag), 10808, pin = pin)
            assertFalse("allowInsecure must never be emitted (flag=$flag)", json.contains("allowInsecure"))
            assertFalse("insecure must never be emitted (flag=$flag)", json.contains("\"insecure\""))
        }
    }

    @Test fun defaultProfileUsesSystemCaVerification() {
        val plan = XrayConfigBuilder.tlsPlan(vless(allowInsecure = false), pin = null)
        assertEquals(XrayConfigBuilder.TlsMode.SYSTEM_CA, plan.mode)
        assertEquals(server, plan.serverName)
        assertEquals("", plan.pin)
        assertFalse(plan.degradedToSystemCa)
    }

    @Test fun relaxedProfileWithPinIsPinnedToLeaf() {
        val plan = XrayConfigBuilder.tlsPlan(vless(allowInsecure = true), pin = pin)
        assertEquals(XrayConfigBuilder.TlsMode.PINNED, plan.mode)
        assertEquals(pin, plan.pin)
        // A pin anchors one exact certificate; no separate name check is
        // emitted (measured: the core ignores it alongside a pin).
        assertEquals("", plan.verifyByName)
        assertFalse(plan.degradedToSystemCa)
    }

    @Test fun pinIsWrittenAsHexStringAndNeverAsArray() {
        val json = XrayConfigBuilder.build(vless(allowInsecure = true), 10808, pin = pin)
        assertTrue(
            "pin must be one hex string",
            json.contains("\"pinnedPeerCertSha256\":\"$pin\"")
        )
        assertFalse("array form is rejected by the core", json.contains("\"pinnedPeerCertSha256\":["))
    }

    @Test fun relaxedProfileWithoutPinFallsBackToSecureVerification() {
        val plan = XrayConfigBuilder.tlsPlan(vless(allowInsecure = true), pin = null)
        assertEquals(XrayConfigBuilder.TlsMode.SYSTEM_CA, plan.mode)
        assertTrue("must be reported honestly", plan.degradedToSystemCa)
        val json = XrayConfigBuilder.build(vless(allowInsecure = true), 10808, pin = null)
        assertFalse(json.contains("pinnedPeerCertSha256"))
        assertFalse(json.contains("allowInsecure"))
    }

    @Test fun invalidPinIsIgnoredRatherThanEmitted() {
        for (bad in listOf("", "zz", "Aa".repeat(32) + "00", "not-hex")) {
            val plan = XrayConfigBuilder.tlsPlan(vless(allowInsecure = true), pin = bad)
            assertEquals("bad pin '$bad' must not be pinned", XrayConfigBuilder.TlsMode.SYSTEM_CA, plan.mode)
        }
        // Upper-case hex is normalised rather than rejected.
        val upper = XrayConfigBuilder.tlsPlan(vless(allowInsecure = true), pin = pin.uppercase())
        assertEquals(XrayConfigBuilder.TlsMode.PINNED, upper.mode)
        assertEquals(pin, upper.pin)
    }

    @Test fun pinnedProfilesNeverEmitANameConstraint() {
        // The pin is the anchor; verifyPeerCertByName is not enforced alongside
        // a pin by the bundled core, so it must not be written.
        val plan = XrayConfigBuilder.tlsPlan(vless(allowInsecure = true), pin = pin)
        assertEquals(XrayConfigBuilder.TlsMode.PINNED, plan.mode)
        assertEquals("", plan.verifyByName)
        val json = XrayConfigBuilder.build(vless(allowInsecure = true), 10808, pin = pin)
        assertTrue(json.contains("pinnedPeerCertSha256"))
        assertFalse(json.contains("verifyPeerCertByName"))
    }

    @Test fun ipSniIsNotUsedAsVerifyName() {
        val plan = XrayConfigBuilder.tlsPlan(
            vless(allowInsecure = true, sni = "203.0.113.9"),
            pin = pin
        )
        assertEquals(XrayConfigBuilder.TlsMode.PINNED, plan.mode)
        assertEquals("", plan.verifyByName)
        val json = XrayConfigBuilder.build(
            vless(allowInsecure = true, sni = "203.0.113.9"),
            10808,
            pin = pin
        )
        assertFalse("bare IP cannot be a vcn entry", json.contains("verifyPeerCertByName"))
    }

    @Test fun sniFallsBackToServerAndWsHostFollowsSni() {
        val p = vless(sni = "", wsPath = "/x")
        assertEquals(server, XrayConfigBuilder.serverName(p))
        assertEquals(server, XrayConfigBuilder.wsHost(p))
        val withHost = p.copy(wsHost = "cdn.example.test")
        assertEquals("cdn.example.test", XrayConfigBuilder.wsHost(withHost))
    }

    @Test fun websocketGetsHttp11AlpnByDefault() {
        assertEquals(listOf("http/1.1"), XrayConfigBuilder.alpn(vless()))
        assertEquals(listOf("h2", "http/1.1"), XrayConfigBuilder.alpn(vless().copy(alpn = "h2, http/1.1")))
        assertEquals(
            "tcp transport has no implicit ALPN",
            emptyList<String>(),
            XrayConfigBuilder.alpn(vless(wsPath = ""))
        )
    }

    @Test fun endpointOverrideKeepsRealServerNameForTls() {
        val json = XrayConfigBuilder.build(
            vless(allowInsecure = true),
            10808,
            endpointHost = "127.0.0.1",
            endpointPort = 10086,
            pin = pin
        )
        assertTrue(json.contains("\"address\":\"127.0.0.1\""))
        assertTrue(json.contains("\"port\":10086"))
        assertTrue("SNI stays the real host", json.contains("\"serverName\":\"$server\""))
        assertTrue(json.contains("\"host\":\"$server\""))
    }

    @Test fun nonTlsTransportHasNoTlsSettings() {
        val plan = XrayConfigBuilder.tlsPlan(vless(security = "none", allowInsecure = true), pin = pin)
        assertEquals(XrayConfigBuilder.TlsMode.NONE, plan.mode)
        val json = XrayConfigBuilder.build(vless(security = "none", allowInsecure = true), 10808, pin = pin)
        assertFalse(json.contains("tlsSettings"))
        assertTrue(json.contains("\"security\":\"none\""))
    }

    @Test fun vmessKeepsSecurityAndMultiplexIsOptional() {
        val vmess = Profile(
            id = "p2",
            name = "vm",
            protocol = Protocol.VMESS,
            server = server,
            port = 443,
            uuid = uuid,
            security = "tls",
            sni = server,
            wsPath = "/tb-vmess",
            allowInsecure = true,
            vmessSecurity = "auto"
        )
        val plain = XrayConfigBuilder.build(vmess, 10808, pin = pin)
        assertFalse(plain.contains("multiplex"))
        assertTrue(plain.contains("\"protocol\":\"vmess\""))

        val mux = XrayConfigBuilder.build(vmess, 10808, multiplex = true, pin = pin)
        // settings.multiplex is the form the bundled core actually honours
        // (measured: 15 transport connections for 40 parallel streams, versus
        // 200 for the outbound.mux form).
        assertTrue(
            mux.contains(
                "\"multiplex\":{\"maxInnerConns\":${XrayConfigBuilder.MUX_MAX_INNER_CONNS}," +
                    "\"maxIdleMinutes\":${XrayConfigBuilder.MUX_MAX_IDLE_MINUTES}," +
                    "\"pingIntervalSeconds\":${XrayConfigBuilder.MUX_PING_INTERVAL_SECONDS}}"
            )
        )
    }

    @Test fun trojanUsesPasswordAndPinnedTls() {
        val trojan = Profile(
            id = "p3",
            name = "tj",
            protocol = Protocol.TROJAN,
            server = server,
            port = 443,
            password = "secret",
            security = "tls",
            sni = server,
            wsPath = "/tb-trojan",
            allowInsecure = true
        )
        val json = XrayConfigBuilder.build(trojan, 10808, pin = pin)
        assertTrue(json.contains("\"protocol\":\"trojan\""))
        assertTrue(json.contains("\"password\":\"secret\""))
        assertTrue(json.contains("\"pinnedPeerCertSha256\":\"$pin\""))
    }

    @Test fun routingSendsDnsThroughTheProxy() {
        val json = XrayConfigBuilder.build(vless(), 10808)
        assertTrue(json.contains("\"domainStrategy\":\"AsIs\""))
        assertTrue(json.contains("\"port\":\"53\""))
        assertTrue(json.contains("\"outboundTag\":\"proxy\""))
        assertTrue(json.contains("\"udp\":true"))
    }

    @Test fun keepaliveIsConfiguredForMobileNetworks() {
        val json = XrayConfigBuilder.build(vless(), 10808)
        assertTrue(json.contains("\"tcpNoDelay\":true"))
        assertTrue(json.contains("\"tcpKeepAliveInterval\":30"))
        assertTrue(json.contains("\"tcpKeepAliveIdle\":30"))
    }

    @Test fun jsonIsEscapedAndBalanced() {
        val p = vless(wsPath = "/a\"b\\c")
        val json = XrayConfigBuilder.build(p, 10808)
        assertTrue(json.contains("/a\\\"b\\\\c"))
        assertEquals(
            "braces must balance",
            json.count { it == '{' },
            json.count { it == '}' }
        )
        assertEquals(json.count { it == '[' }, json.count { it == ']' })
    }

    @Test fun sshProtocolIsRejectedByBuilder() {
        val ssh = Profile(id = "s", name = "ssh", protocol = Protocol.SSH, server = server, port = 22)
        val failed = runCatching { XrayConfigBuilder.build(ssh, 10808) }.isFailure
        assertTrue("only VLESS/VMess/Trojan are Xray protocols", failed)
    }

    // --- SlowDNS bridge multiplex policy -------------------------------

    private fun slowDnsProfile(multiplex: Boolean? = null) = Profile(
        id = "sd",
        name = "sd",
        protocol = Protocol.VLESS,
        server = server,
        port = 443,
        uuid = uuid,
        security = "tls",
        sni = server,
        wsPath = "/tb-vless",
        dnsDomain = "slowdns.example.test",
        publicKey = "bb".repeat(32),
        multiplex = multiplex
    )

    @Test fun onlyMultiplexedHcUsesSeparateDnsCarrier() {
        for (proto in listOf(Protocol.VLESS, Protocol.VMESS)) {
            val profile = slowDnsProfile().copy(hcMode = true, protocol = proto)
            fun config(p: Profile, mux: Boolean) = XrayConfigBuilder.build(
                p, 10808, endpointHost = "127.0.0.1", endpointPort = 10086, multiplex = mux, pin = pin)
            val json = config(profile, true)
            assertTrue(json.contains("\"outboundTag\":\"dns-proxy\""))
            assertTrue(json.contains("\"tag\":\"dns-proxy\""))
            assertEquals(2, json.split("\"port\":10086").size - 1)
            assertEquals(2, json.split("\"multiplex\":").size - 1)
            assertFalse(config(profile, false).contains("dns-proxy"))
            assertFalse(config(profile.copy(hcMode = false), true).contains("dns-proxy"))
        }
    }

    @Test fun slowDnsBridgeMultiplexIsOnByDefault() {
        // The bundled HC client stops serving once ~50 local connections are
        // open at once, so Xray must never dial the bridge once per
        // destination. Over a SlowDNS bridge mux is therefore the default.
        assertTrue(XrayConfigBuilder.shouldUseMultiplex(slowDnsProfile()))
        val json = XrayConfigBuilder.build(
            slowDnsProfile(),
            10808,
            endpointHost = "127.0.0.1",
            endpointPort = 10086,
            multiplex = XrayConfigBuilder.shouldUseMultiplex(slowDnsProfile()),
            pin = pin
        )
        assertTrue(
            json.contains(
                "\"multiplex\":{\"maxInnerConns\":${XrayConfigBuilder.MUX_MAX_INNER_CONNS}," +
                    "\"maxIdleMinutes\":${XrayConfigBuilder.MUX_MAX_IDLE_MINUTES}," +
                    "\"pingIntervalSeconds\":${XrayConfigBuilder.MUX_PING_INTERVAL_SECONDS}}"
            )
        )
        // A broken mux carrier must be replaced, not reused forever.
        assertTrue(XrayConfigBuilder.MUX_PING_INTERVAL_SECONDS in 1..60)
        assertTrue(XrayConfigBuilder.MUX_MAX_IDLE_MINUTES in 1..10)
    }

    @Test fun explicitSlowDnsMultiplexChoiceStillWins() {
        assertFalse(XrayConfigBuilder.shouldUseMultiplex(slowDnsProfile(multiplex = false)))
        assertTrue(XrayConfigBuilder.shouldUseMultiplex(slowDnsProfile(multiplex = true)))
    }

    @Test fun importedSlowDnsLinkCannotAccidentallyDisableMultiplex() {
        // LinkImporter writes `multiplex = false` for imported links and the
        // edit screen defaults to it, so a SlowDNS profile created that way
        // silently dialled the bridge once per destination (448 bridge dials
        // for 131 VLESS requests in the diagnostic). The service layer still
        // honours a user's explicit off switch through its own key; the
        // builder must keep the opt-out observable for that key to work.
        val imported = slowDnsProfile(multiplex = false)
        assertFalse(
            "explicit opt-out stays observable for the service-level switch",
            XrayConfigBuilder.shouldUseMultiplex(imported)
        )
        // ...but an ordinary (non-bridge) imported profile is unaffected:
        assertFalse(XrayConfigBuilder.shouldUseMultiplex(vless().copy(multiplex = false)))
        // A profile that never touched the control (null) always muxes.
        assertTrue(XrayConfigBuilder.shouldUseMultiplex(slowDnsProfile(multiplex = null)))
    }

    @Test fun directProfilesKeepMultiplexOptIn() {
        assertFalse(XrayConfigBuilder.shouldUseMultiplex(vless()))
        assertTrue(XrayConfigBuilder.shouldUseMultiplex(vless().copy(multiplex = true)))
        val trojan = Profile(
            id = "t",
            name = "t",
            protocol = Protocol.TROJAN,
            server = server,
            port = 443,
            password = "p",
            security = "tls",
            sni = server,
            wsPath = "/tb-trojan"
        )
        assertFalse(XrayConfigBuilder.shouldUseMultiplex(trojan))
    }
}
