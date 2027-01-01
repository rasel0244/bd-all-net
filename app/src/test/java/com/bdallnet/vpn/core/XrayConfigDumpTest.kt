package com.bdallnet.vpn.core

import com.bdallnet.vpn.model.Profile
import com.bdallnet.vpn.model.Protocol
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Writes the generated configs to disk so the bundled core binary can be run
 * against them (`xray run -test -c <file>`). A config the core refuses is a
 * hard regression, so this keeps the real validation reproducible instead of
 * trusting the unit assertions alone.
 */
class XrayConfigDumpTest {

    private val server = "example.test"
    private val uuid = java.util.UUID(0L, 0L).toString()
    private val pin = "aa".repeat(32)

    @Test fun dumpConfigsForCoreValidation() {
        val outDir = File("build/generated-xray-configs").apply { mkdirs() }
        val base = Profile(
            id = "dump",
            name = "dump",
            protocol = Protocol.VLESS,
            server = server,
            port = 443,
            uuid = uuid,
            security = "tls",
            sni = server,
            wsPath = "/tb-vless"
        )
        val cases = listOf(            Triple("vless-ws-tls-verify", base, null as String?),
            Triple("vless-ws-tls-pinned", base.copy(allowInsecure = true), pin),
            Triple(
                "vless-ws-tls-pinned-fp",
                base.copy(allowInsecure = true, tlsFingerprint = "chrome", alpn = "h2,http/1.1"),
                pin
            ),
            Triple("vless-ws-none", base.copy(security = "none", sni = ""), null),
            Triple("vless-tcp-tls", base.copy(wsPath = ""), null),
            Triple("vless-ws-tls-mux", base.copy(allowInsecure = true), pin),
            Triple("vmess-ws-tls", base.copy(protocol = Protocol.VMESS, wsPath = "/tb-vmess"), null),
            Triple(
                "vmess-ws-tls-pinned",
                base.copy(protocol = Protocol.VMESS, wsPath = "/tb-vmess", allowInsecure = true),
                pin
            ),
            Triple(
                "trojan-ws-tls",
                base.copy(protocol = Protocol.TROJAN, password = "secret", wsPath = "/tb-trojan"),
                null
            ),
            // SlowDNS bridge case: endpoint 127.0.0.1:10086 with multiplex
            // decided by the same policy the service uses, so the dumped config
            // is what the shipped core actually receives over a bridge.
            Triple(
                "vless-ws-tls-bridge",
                base.copy(allowInsecure = true, dnsDomain = "slowdns.example.test", publicKey = "bb".repeat(32)),
                pin
            )
        )
        val manifest = StringBuilder()
        for ((name, profile, casePin) in cases) {
            val json = XrayConfigBuilder.build(
                profile = profile,
                socksPort = 10808,
                endpointHost = if (name.endsWith("bridge")) "127.0.0.1" else null,
                endpointPort = if (name.endsWith("bridge")) 10086 else null,
                multiplex = if (name.endsWith("bridge")) {
                    XrayConfigBuilder.shouldUseMultiplex(profile)
                } else {
                    name.endsWith("mux")
                },
                pin = casePin
            )
            File(outDir, "$name.json").writeText(json)
            manifest.append(name).append('\n')
            assertTrue("$name must not carry allowInsecure", !json.contains("allowInsecure"))
        }
        File(outDir, "INDEX.txt").writeText(manifest.toString())
        assertTrue("configs were written", File(outDir, "INDEX.txt").isFile)
    }
}
