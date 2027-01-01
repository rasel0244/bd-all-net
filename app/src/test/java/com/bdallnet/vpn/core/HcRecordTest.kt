package com.bdallnet.vpn.core

import com.bdallnet.vpn.model.DnsType
import org.junit.Assert.*
import org.junit.Test

class HcRecordTest {
    @Test fun hcWireTypes() {
        for ((names, arg, code) in listOf(
            Triple("RX HTTPS", "RX", 65), Triple("VX SVCB 1F", "VX", 64),
            Triple("FT DNSKEY", "FT", 48), Triple("TXT", "TXT", 16), Triple("NULL", "NULL", 10)
        )) for (name in names.split(" ")) {
            val type = requireNotNull(DnsType.parseExact(name))
            assertTrue(type.hcSupported)
            assertEquals(arg, type.hcArg)
            assertEquals(code, type.qtype)
        }
    }
}
