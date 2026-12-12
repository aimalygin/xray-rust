package org.xrayrust.mobile

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class XrayTunBackendTest {
    @Test
    fun shutdownRetainsLaterFailuresAndStillAttemptsEveryStep() {
        val failures = XrayShutdownFailures()
        val stopped = IllegalStateException("synthetic stop failure")
        val freed = IllegalStateException("synthetic free failure")
        val closed = IllegalStateException("synthetic close failure")
        val steps = mutableListOf<String>()

        failures.capture { steps += "stop"; throw stopped }
        failures.capture { steps += "free"; throw freed }
        failures.capture { steps += "close"; throw closed }
        failures.capture { steps += "finish" }

        assertEquals(listOf("stop", "free", "close", "finish"), steps)
        val error = assertThrows(IllegalStateException::class.java) { failures.throwIfAny() }
        assertSame(stopped, error)
        assertEquals(listOf(freed, closed), error.suppressed.toList())
    }

    @Test
    fun shutdownDoesNotSuppressAnExceptionOntoItself() {
        val failures = XrayShutdownFailures()
        val error = IllegalStateException("synthetic shared failure")
        failures.capture { throw error }
        failures.capture { throw error }
        assertSame(error, assertThrows(IllegalStateException::class.java) { failures.throwIfAny() })
        assertTrue(error.suppressed.isEmpty())
    }

    @Test
    fun successfulShutdownHasNoFailure() {
        val failures = XrayShutdownFailures()
        var completed = false
        failures.capture { completed = true }
        failures.throwIfAny()
        assertTrue(completed)
    }

    @Test
    fun directFileDescriptorBackendIsTheDefault() {
        assertEquals(XrayTunBackend.FileDescriptor, DEFAULT_XRAY_TUN_BACKEND)
    }

    @Test
    fun packetPumpRemainsAnExplicitFallback() {
        assertTrue(XrayTunBackend.entries.contains(XrayTunBackend.PacketPump))
        assertTrue(XrayTunBackend.PacketPump != DEFAULT_XRAY_TUN_BACKEND)
    }

    @Test
    fun stateMachineExposesOnlyThePublishedRunningSession() {
        val lifecycle = XrayTunnelStateMachine<String>()
        assertNull(lifecycle.runningSession())

        val token = lifecycle.beginStart()
        assertNotNull(token)
        assertNull(lifecycle.runningSession())
        assertTrue(lifecycle.publish(checkNotNull(token), "session"))
        assertEquals("session", lifecycle.runningSession())

        assertEquals(
            XrayTunnelStopAction.StopSession("session"),
            lifecycle.requestStop(),
        )
        assertNull(lifecycle.runningSession())
        lifecycle.completeStop()
        assertNull(lifecycle.runningSession())
    }

    @Test
    fun dnsBootstrapModesMatchTheCAbiDiscriminants() {
        assertEquals(0, XrayDnsBootstrapMode.System.ffiValue)
        assertEquals(1, XrayDnsBootstrapMode.StaticOnly.ffiValue)
    }

    @Test
    fun ffiVersionValidationAcceptsCurrentAndNewerMinor() {
        validateXrayFfiVersion(XrayFfiVersion(major = 1, minor = 1))
        validateXrayFfiVersion(XrayFfiVersion(major = 1, minor = 2))
        validateXrayFfiVersion(XrayFfiVersion(major = 1, minor = 3))
        validateXrayFfiVersion(XrayFfiVersion(major = 1, minor = 4))
        validateXrayFfiVersion(XrayFfiVersion(major = 1, minor = 9))
    }

    @Test
    fun ffiVersionValidationRejectsWrongMajorAndOlderMinor() {
        val majorError = assertThrows(IllegalStateException::class.java) {
            validateXrayFfiVersion(XrayFfiVersion(major = 2, minor = 1))
        }
        assertTrue(majorError.message?.contains("expected 1, got 2") == true)

        val minorError = assertThrows(IllegalStateException::class.java) {
            validateXrayFfiVersion(XrayFfiVersion(major = 1, minor = 0))
        }
        assertTrue(minorError.message?.contains("at least 1, got 0") == true)
    }

    @Test
    fun ffiInfoPreservesUnknownBitsAndReportsKnownCapabilities() {
        val unknown = 1L shl 63
        val info = XrayFfiInfo(
            version = XrayFfiVersion(major = 1, minor = 1),
            capabilityMask = XrayFfiCapability.ConfigWarnings.mask or
                XrayFfiCapability.TunFileDescriptor.mask or unknown,
        )

        assertTrue(info.supports(XrayFfiCapability.ConfigWarnings))
        assertTrue(info.supports(XrayFfiCapability.TunFileDescriptor))
        assertFalse(info.supports(XrayFfiCapability.StartupProbe))
        assertEquals(unknown, info.capabilityMask and unknown)
    }

    @Test
    fun outboundCapabilitiesKeepStableAbiBits() {
        assertEquals(1L shl 12, XrayFfiCapability.OutboundSelection.mask)
        assertEquals(1L shl 13, XrayFfiCapability.OutboundHealth.mask)
        assertEquals(1L shl 14, XrayFfiCapability.ConnectionManagement.mask)
        assertEquals(1L shl 15, XrayFfiCapability.RoutingPolicyUpdate.mask)
        assertEquals(1L shl 22, XrayFfiCapability.OutboundProbe.mask)
        assertEquals(1L shl 28, XrayFfiCapability.OutboundProbeCancel.mask)
    }

    @Test
    fun outboundProbeResultDecodesNativeCarrier() {
        val reachable = outboundProbeResultFromNative(longArrayOf(42, 0, 0))
        assertTrue(reachable.isReachable)
        assertEquals(42L, reachable.delayMs)
        assertNull(reachable.failureKind)
        assertNull(reachable.httpStatus)

        val expected = listOf(
            1L to XrayOutboundHealthFailureKind.Timeout,
            2L to XrayOutboundHealthFailureKind.Transport,
            3L to XrayOutboundHealthFailureKind.Tls,
            4L to XrayOutboundHealthFailureKind.Io,
            5L to XrayOutboundHealthFailureKind.MalformedHttpResponse,
            6L to XrayOutboundHealthFailureKind.HttpStatus,
        )
        for ((nativeKind, kind) in expected) {
            val failed = outboundProbeResultFromNative(longArrayOf(0, nativeKind, 503))
            assertFalse(failed.isReachable)
            assertNull(failed.delayMs)
            assertEquals(kind, failed.failureKind)
            assertEquals(
                if (kind == XrayOutboundHealthFailureKind.HttpStatus) 503 else null,
                failed.httpStatus,
            )
        }

        assertThrows(IllegalStateException::class.java) {
            outboundProbeResultFromNative(longArrayOf(0, 7, 0))
        }
        assertThrows(IllegalStateException::class.java) {
            outboundProbeResultFromNative(longArrayOf(0, 0))
        }
    }

    @Test
    fun routingPolicySnapshotParsesVersionedWireContract() {
        for (strategy in XrayRoutingDomainStrategy.entries) {
            val snapshot = parseRoutingPolicySnapshot(
                """{"schemaVersion":1,"revision":4,"ruleCount":12,"domainStrategy":"${strategy.wireValue}"}""",
            )

            assertEquals(1, snapshot.schemaVersion)
            assertEquals(4L, snapshot.revision)
            assertEquals(12, snapshot.ruleCount)
            assertEquals(strategy, snapshot.domainStrategy)
        }
    }

    @Test
    fun outboundSelectionSnapshotParsesVersionedWireContract() {
        val snapshot = parseOutboundSelectionSnapshot(
            """{"schemaVersion":1,"revision":7,"groups":[{"tag":"auto","candidates":["proxy-a","proxy-b"],"overrideTag":"proxy-b"}]}""",
        )

        assertEquals(1, snapshot.schemaVersion)
        assertEquals(7L, snapshot.revision)
        assertEquals(1, snapshot.groups.size)
        assertEquals("auto", snapshot.groups[0].tag)
        assertEquals(listOf("proxy-a", "proxy-b"), snapshot.groups[0].candidates)
        assertEquals("proxy-b", snapshot.groups[0].overrideTag)
    }

    @Test
    fun outboundHealthSnapshotParsesRedactedWireContract() {
        val snapshot = parseOutboundHealthSnapshot(
            """{"schemaVersion":1,"revision":3,"outbounds":[{"tag":"proxy-a","state":"unhealthy","delayMs":null,"lastTryUnixMs":42,"lastSeenUnixMs":null,"consecutiveFailures":2,"lastFailureKind":"httpStatus","httpStatus":503}]}""",
        )

        assertEquals(1, snapshot.schemaVersion)
        assertEquals(3L, snapshot.revision)
        assertEquals(1, snapshot.outbounds.size)
        assertEquals(XrayOutboundHealthState.Unhealthy, snapshot.outbounds[0].state)
        assertEquals(2L, snapshot.outbounds[0].consecutiveFailures)
        assertEquals(
            XrayOutboundHealthFailureKind.HttpStatus,
            snapshot.outbounds[0].lastFailureKind,
        )
        assertEquals(503, snapshot.outbounds[0].httpStatus)
    }

    @Test
    fun connectionAndAccountingSnapshotsParseVersionedWireContracts() {
        val connections = parseConnectionSnapshot(
            """{"schemaVersion":1,"revision":9,"connections":[{"id":17,"state":"active","inboundTag":"tun-in","outboundTag":"direct","network":"udp","addressType":"ip","address":"127.0.0.1","port":53,"startedUnixMs":42}]}""",
        )
        assertEquals(9L, connections.revision)
        assertEquals(17L, connections.connections[0].id)
        assertEquals(XrayConnectionState.Active, connections.connections[0].state)
        assertEquals(XrayConnectionNetwork.Udp, connections.connections[0].network)
        assertEquals(XrayConnectionAddressType.Ip, connections.connections[0].addressType)
        assertEquals(53, connections.connections[0].port)

        val accounting = parseOutboundAccountingSnapshot(
            """{"schemaVersion":1,"revision":10,"outbounds":[{"outboundTag":"direct","openedConnections":3,"completedConnections":2,"hostClosedConnections":1,"uplinkBytes":64,"downlinkBytes":96}]}""",
        )
        assertEquals(10L, accounting.revision)
        assertEquals("direct", accounting.outbounds[0].outboundTag)
        assertEquals(1L, accounting.outbounds[0].hostClosedConnections)
        assertEquals(96L, accounting.outbounds[0].downlinkBytes)
        assertNull(accounting.outbounds[0].activeUplinkBytes)
        assertNull(accounting.outbounds[0].activeDownlinkBytes)

        val live = parseOutboundAccountingSnapshot(
            """{"schemaVersion":1,"revision":10,"outbounds":[{"outboundTag":null,"openedConnections":3,"completedConnections":2,"hostClosedConnections":1,"uplinkBytes":64,"downlinkBytes":96,"activeUplinkBytes":4096,"activeDownlinkBytes":1048576}]}""",
        ).outbounds.single()
        assertNull(live.outboundTag)
        assertEquals(64L, live.uplinkBytes)
        assertEquals(4096L, live.activeUplinkBytes)
        assertEquals(1048576L, live.activeDownlinkBytes)
    }

    @Test
    fun nativeTunDiagnosticsProjectToTypedKotlinEvents() {
        val tcpSlow = NativeTunDiagnosticEvent(
            kind = NativeTunDiagnosticKind.TcpSlowFlow.ffiValue,
            subtype = XrayTcpSlowFlowEventKind.FirstByte.ffiValue,
            target = "example.test:443",
            outboundTag = null,
            error = null,
            values = longArrayOf(12, 34),
        ).toTcpSlowFlowEvent()
        assertEquals(XrayTcpSlowFlowEventKind.FirstByte, tcpSlow.kind)
        assertEquals(34L, tcpSlow.firstByteDurationMs)

        val summary = NativeTunDiagnosticEvent(
            kind = NativeTunDiagnosticKind.TcpFlowSummary.ffiValue,
            subtype = 0,
            target = "example.test:443",
            outboundTag = "proxy-a",
            error = null,
            values = longArrayOf(1, 100, 10, 20, 64, 1, 2, 3, 4, 5),
        ).toTcpFlowSummaryEvent()
        assertTrue(summary.closed)
        assertEquals("proxy-a", summary.outboundTag)
        assertEquals(5L, summary.msTo1MiB)

        val slowWrite = NativeTunDiagnosticEvent(
            kind = NativeTunDiagnosticKind.TcpRemoteWriteSlow.ffiValue,
            subtype = 0,
            target = "example.test:443",
            outboundTag = "proxy-a",
            error = null,
            values = longArrayOf(75, 4096, 3),
        ).toTcpRemoteWriteSlowEvent()
        assertEquals(4096L, slowWrite.bytes)

        val openError = NativeTunDiagnosticEvent(
            kind = NativeTunDiagnosticKind.TcpOpenError.ffiValue,
            subtype = 0,
            target = "example.test:443",
            outboundTag = "proxy-a",
            error = "connect timeout",
            values = longArrayOf(),
        ).toTcpOpenErrorEvent()
        assertEquals("connect timeout", openError.error)

        val udpSlow = NativeTunDiagnosticEvent(
            kind = NativeTunDiagnosticKind.UdpSlowFlow.ffiValue,
            subtype = 0,
            target = "resolver.test:53",
            outboundTag = null,
            error = null,
            values = longArrayOf(50, 64, 96),
        ).toUdpSlowFlowEvent()
        assertEquals(50L, udpSlow.firstResponseDurationMs)

        val responseGap = NativeTunDiagnosticEvent(
            kind = NativeTunDiagnosticKind.UdpResponseGap.ffiValue,
            subtype = 0,
            target = "resolver.test:53",
            outboundTag = null,
            error = null,
            values = longArrayOf(80, 128, 256),
        ).toUdpResponseGapEvent()
        assertEquals(80L, responseGap.responseGapDurationMs)

        val quicBlocked = NativeTunDiagnosticEvent(
            kind = NativeTunDiagnosticKind.UdpQuicBlocked.ffiValue,
            subtype = 0,
            target = "example.test:443",
            outboundTag = null,
            error = null,
            values = longArrayOf(1200),
        ).toUdpQuicBlockedEvent()
        assertEquals(1200L, quicBlocked.bytes)
    }

    @Test
    fun nativeTunDiagnosticsRejectMismatchedShapes() {
        val wrongKind = NativeTunDiagnosticEvent(
            kind = NativeTunDiagnosticKind.UdpSlowFlow.ffiValue,
            subtype = 0,
            target = "resolver.test:53",
            outboundTag = null,
            error = null,
            values = longArrayOf(1, 2, 3),
        )
        assertThrows(IllegalStateException::class.java) {
            wrongKind.toTcpRemoteWriteSlowEvent()
        }

        val missingError = NativeTunDiagnosticEvent(
            kind = NativeTunDiagnosticKind.TcpOpenError.ffiValue,
            subtype = 0,
            target = "example.test:443",
            outboundTag = null,
            error = null,
            values = longArrayOf(),
        )
        assertThrows(IllegalStateException::class.java) {
            missingError.toTcpOpenErrorEvent()
        }
    }

    @Test
    fun outboundSnapshotParsersRejectUnknownSchemaVersions() {
        assertThrows(IllegalArgumentException::class.java) {
            parseRoutingPolicySnapshot(
                """{"schemaVersion":2,"revision":0,"ruleCount":0,"domainStrategy":"asIs"}""",
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            parseOutboundSelectionSnapshot(
                """{"schemaVersion":2,"revision":0,"groups":[]}""",
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            parseOutboundHealthSnapshot(
                """{"schemaVersion":2,"revision":0,"outbounds":[]}""",
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            parseConnectionSnapshot(
                """{"schemaVersion":2,"revision":0,"connections":[]}""",
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            parseOutboundAccountingSnapshot(
                """{"schemaVersion":2,"revision":0,"outbounds":[]}""",
            )
        }
    }

    @Test
    fun bootstrapDomainsUseCanonicalDnsIdentity() {
        assertEquals("server.example", normalizeBootstrapDomain("Server.Example."))
    }

    @Test
    fun domainDnsServerDropsPortBeforeBootstrap() {
        assertEquals(
            "dns.example",
            dnsServerBootstrapDomain("DNS.Example.:5353"),
        )
        assertEquals(
            AndroidDnsBootstrapDomain("dns.example", 5353),
            dnsServerBootstrapUpstreamDomain("DNS.Example.:5353"),
        )
    }

    @Test
    fun numericDnsServerDoesNotNeedBootstrap() {
        assertNull(dnsServerBootstrapDomain("[2001:db8::53]:5353"))
    }

    @Test
    fun scopedIpv6DnsServerDoesNotNeedBootstrap() {
        assertNull(dnsServerBootstrapDomain("[fe80::53%2]:5353"))
    }

    @Test
    fun objectDnsServerUsesAddressAndAcceptsXrayDefaultPort() {
        assertEquals(
            "dns.example",
            dnsServerBootstrapDomain(
                mapOf(
                    "address" to "DNS.Example.",
                    "port" to 0,
                    "domains" to listOf("domain:internal.example"),
                    "expectedIPs" to listOf("geoip:private", "!192.0.2.0/24"),
                    "expectIPs" to "geoip:private,geoip:cn",
                    "unexpectedIPs" to null,
                    "tag" to "dns-route",
                    "timeoutMs" to 1_750L,
                    "skipFallback" to true,
                    "queryStrategy" to "UseIPv4",
                    "finalQuery" to true,
                ),
            ),
        )
        assertNull(
            dnsServerBootstrapDomain(mapOf("address" to "2001:db8::53", "port" to 0)),
        )
        assertEquals(
            AndroidDnsBootstrapDomain("dns.example", 53),
            dnsServerBootstrapUpstreamDomain(
                mapOf("address" to "DNS.Example.", "port" to 0),
            ),
        )
    }

    @Test
    fun tcpDnsServerUrlsUseStrictAuthorityAndEmbeddedPortSemantics() {
        assertNull(dnsServerBootstrapUpstreamDomain("tcp://192.0.2.53"))
        assertNull(dnsServerBootstrapUpstreamDomain("TCP+LOCAL://[2001:db8::53]:5353"))
        assertEquals(
            AndroidDnsBootstrapDomain("resolver.example", 53, rejectsTunnelOwnedAddress = true),
            dnsServerBootstrapUpstreamDomain("Tcp://Resolver.Example."),
        )
        assertEquals(
            AndroidDnsBootstrapDomain("resolver.example", 5353, rejectsTunnelOwnedAddress = true),
            dnsServerBootstrapUpstreamDomain(
                mapOf(
                    "address" to "tcp+local://Resolver.Example.:5353",
                    "port" to 0,
                    "tag" to "dns-local",
                ),
            ),
        )
        assertEquals(
            AndroidDnsBootstrapDomain("secure.example", 853, rejectsTunnelOwnedAddress = true),
            dnsServerBootstrapUpstreamDomain("TLS://Secure.Example."),
        )
        assertNull(dnsServerBootstrapUpstreamDomain("tls://192.0.2.53"))
        assertEquals(
            AndroidDnsBootstrapDomain("doh.example", 443, rejectsTunnelOwnedAddress = true),
            dnsServerBootstrapUpstreamDomain("https://DoH.Example./dns-query"),
        )
        assertEquals(
            AndroidDnsBootstrapDomain("doh-local.example", 8443, rejectsTunnelOwnedAddress = true),
            dnsServerBootstrapUpstreamDomain(
                mapOf(
                    "address" to "HTTPS+LOCAL://DoH-Local.Example.:8443/custom?profile=mobile",
                    "port" to 0,
                ),
            ),
        )
        assertEquals(
            AndroidDnsBootstrapDomain("doq.example", 853, rejectsTunnelOwnedAddress = true),
            dnsServerBootstrapUpstreamDomain("QUIC+LOCAL://DoQ.Example."),
        )
        assertNull(dnsServerBootstrapUpstreamDomain("https://192.0.2.53/dns-query"))
        assertEquals(
            AndroidDnsBootstrapDomain("clear.example", 443, rejectsTunnelOwnedAddress = true),
            dnsServerBootstrapUpstreamDomain("h2c://Clear.Example.?profile=mobile"),
        )
        assertEquals(
            AndroidDnsBootstrapDomain("local.example", 8080, rejectsTunnelOwnedAddress = true),
            dnsServerBootstrapUpstreamDomain(
                mapOf("address" to "H2C+LOCAL://Local.Example.:8080/dns-query", "port" to 53),
            ),
        )
        assertNull(dnsServerBootstrapUpstreamDomain("h2c://[2001:db8::53]/dns-query"))
    }

    @Test
    fun malformedTcpDnsServerUrlsFailDuringBootstrapPreflight() {
        for (server in listOf<Any>(
            "tcp:/resolver.example",
            "tcp://",
            "tcp://user@resolver.example",
            "tcp://resolver.example/path",
            "tcp://resolver.example?query",
            "tcp://resolver.example#fragment",
            "tcp://resolver.example:0",
            "tcp://resolver.example:65536",
            "tcp://resolver.example:not-a-port",
            "tcp://resolver.example:+53",
            "tcp://resolver.example:٥٣",
            "tcp://2001:db8::53",
            "tcp://[192.0.2.53]",
            "tcp://[2001:db8::53",
            "tcp://resolver example",
            "tcp://resolver\u0001.example",
            "tcp://${XrayTunInterface.DNS_ANCHOR}",
            "tcp://${XrayTunInterface.DNS_ANCHOR}:5353",
            "tcp://10.7.0.1:5353",
            "tcp+local://[fd00:7872::1]:5353",
            "tls://resolver.example/dns-query",
            "tls://${XrayTunInterface.DNS_ANCHOR}",
            "https:/resolver.example/dns-query",
            "https://user@resolver.example/dns-query",
            "https://resolver.example:0/dns-query",
            "https://resolver.example/dns-query#fragment",
            "https://2001:db8::53/dns-query",
            "https://${XrayTunInterface.DNS_ANCHOR}/dns-query",
            "https+local://[fd00:7872::1]/dns-query",
            "h2c://resolver.example/dns-query#fragment",
            "h2c://${XrayTunInterface.DNS_ANCHOR}/dns-query",
            "h2c+local://[fd00:7872::1]/dns-query",
            "quic://resolver.example",
            "quic+local://resolver.example/dns-query",
            "quic+local://${XrayTunInterface.DNS_ANCHOR}",
            mapOf("address" to "tcp+local://resolver.example/path"),
            mapOf("address" to "tcp://resolver.example", "port" to "53"),
            mapOf("address" to "tcp://resolver.example", "port" to 65_536),
        )) {
            assertThrows(IllegalArgumentException::class.java) {
                dnsServerBootstrapUpstreamDomain(server)
            }
        }
    }

    @Test
    fun mixedStringAndObjectDnsServersExposeBootstrapDomainsInStableOrder() {
        val servers = listOf<Any>(
            mapOf("address" to "Object-DNS.Example.", "port" to 0),
            "String-DNS.Example.:5353",
            mapOf("address" to "2001:db8::53", "port" to 5353),
        )

        assertEquals(
            listOf("object-dns.example", "string-dns.example", null),
            servers.map(::dnsServerBootstrapDomain),
        )
    }

    @Test
    fun malformedObjectDnsServerFailsDuringBootstrapPreflight() {
        for (server in listOf<Any>(
            mapOf("port" to 53),
            mapOf("address" to 42),
            mapOf("address" to "resolver.example", "port" to true),
            mapOf("address" to "resolver.example", "port" to 53.0),
            mapOf("address" to "resolver.example", "port" to null),
            mapOf("address" to "resolver.example", "port" to -1),
            mapOf("address" to "resolver.example", "port" to 65_536),
            mapOf("address" to "resolver.example", "domains" to 42),
            mapOf("address" to "resolver.example", "domains" to listOf("domain:ok", 42)),
            mapOf("address" to "resolver.example", "expectedIPs" to 42),
            mapOf("address" to "resolver.example", "expectedIPs" to listOf("geoip:private", 42)),
            mapOf("address" to "resolver.example", "expectIPs" to true),
            mapOf("address" to "resolver.example", "expectIPs" to listOf(null)),
            mapOf("address" to "resolver.example", "unexpectedIPs" to mapOf("ip" to "192.0.2.1")),
            mapOf("address" to "resolver.example", "unexpectedIPs" to listOf("192.0.2.0/24", false)),
            mapOf("address" to "resolver.example", "tag" to 42),
            mapOf("address" to "resolver.example", "tag" to true),
            mapOf("address" to "resolver.example", "tag" to listOf("dns-route")),
            mapOf("address" to "resolver.example", "timeoutMs" to -1),
            mapOf("address" to "resolver.example", "timeoutMs" to 1.5),
            mapOf("address" to "resolver.example", "timeoutMs" to "1000"),
            mapOf("address" to "resolver.example", "timeoutMs" to true),
            mapOf("address" to "resolver.example", "timeoutMs" to 4_611_686_018_428L),
            mapOf("address" to "resolver.example", "skipFallback" to "true"),
            mapOf("address" to "resolver.example", "finalQuery" to 1),
            mapOf("address" to "resolver.example", "queryStrategy" to 42),
            mapOf("address" to "resolver.example", "queryStrategy" to "UseSystem"),
            mapOf("address" to "resolver.example", "unexpected" to true),
            mapOf("address" to "localhost", "unexpected" to true),
            mapOf("address" to XrayTunInterface.DNS_ANCHOR, "port" to 0),
        )) {
            assertThrows(IllegalArgumentException::class.java) {
                dnsServerBootstrapDomain(server)
            }
        }
    }

    @Test
    fun xrayLocalhostAndFakeDnsServersNeedNoBootstrap() {
        // The core answers `localhost` from its bootstrap resolver and maps
        // `fakedns` onto fake-IP; neither has an address to resolve first.
        for (server in listOf<Any>(
            "localhost",
            "LocalHost",
            "fakedns",
            "FakeDNS",
            mapOf("address" to "localhost"),
            mapOf("address" to "LOCALHOST", "port" to 53, "domains" to listOf("domain:lan")),
            mapOf("address" to "fakedns"),
            mapOf("address" to "FakeDns", "tag" to "dns-fake"),
        )) {
            assertNull(dnsServerBootstrapDomain(server))
        }
        assertTrue(isFakeDnsServer("FakeDNS"))
        assertTrue(isFakeDnsServer(mapOf("address" to "fakedns")))
        assertFalse(isFakeDnsServer("localhost"))
        assertFalse(isFakeDnsServer(mapOf("address" to "resolver.example")))
    }

    @Test
    fun localhostAndFakeDnsServersStartWithoutSystemLookups() {
        val resolver = BoundedAndroidDnsBootstrapResolver(maxConcurrentLookups = 1) { domain ->
            error("unexpected system lookup for $domain")
        }
        try {
            val prepared = prepareAndroidVpnConfigWithinDeadline(
                configJson = """
                    {"dns":{"servers":[
                      {"address":"fakedns"},
                      {"address":"localhost","domains":["domain:lan"]},
                      "192.0.2.53"
                    ]},"outbounds":[{"protocol":"freedom"}]}
                """.trimIndent(),
                resolver = resolver,
                deadline = AndroidDnsBootstrapDeadline(TimeUnit.SECONDS.toNanos(1)),
            )
            assertTrue(prepared.usesLocalDnsAnchor)
            assertFalse(JSONObject(prepared.json).getJSONObject("dns").has("hosts"))

            // `fakedns` turns fake-IP on and is no upstream, so without another
            // server a Freedom default has nothing to resolve restored names.
            assertThrows(IllegalArgumentException::class.java) {
                prepareAndroidVpnConfigWithinDeadline(
                    configJson =
                        """{"dns":{"servers":["fakedns"]},"outbounds":[{"protocol":"freedom"}]}""",
                    resolver = resolver,
                    deadline = AndroidDnsBootstrapDeadline(TimeUnit.SECONDS.toNanos(1)),
                )
            }
        } finally {
            resolver.close()
        }
    }

    @Test
    fun localhostServerIsNoUpstreamInsideTheVpn() {
        // Inside a VPN `localhost` answers from dns.hosts alone: the platform
        // resolver would ask the tunnel itself. Alone it would start a tunnel
        // in which no name resolves.
        val resolver = BoundedAndroidDnsBootstrapResolver(maxConcurrentLookups = 1) { domain ->
            error("unexpected system lookup for $domain")
        }
        val proxy = """{"protocol":"socks","settings":{"address":"192.0.2.10","port":1080}}"""
        val freedom = """{"protocol":"freedom"}"""
        fun prepare(servers: String, outbound: String = proxy) =
            prepareAndroidVpnConfigWithinDeadline(
                configJson = """{"dns":{"servers":$servers},"outbounds":[$outbound]}""",
                resolver = resolver,
                deadline = AndroidDnsBootstrapDeadline(TimeUnit.SECONDS.toNanos(1)),
            )
        try {
            assertTrue(isLocalhostDnsServer("LocalHost"))
            assertTrue(isLocalhostDnsServer(mapOf("address" to "localhost", "port" to 53)))
            assertFalse(isLocalhostDnsServer("fakedns"))
            for (servers in listOf(
                """["localhost"]""",
                """["LocalHost",{"address":"localhost","domains":["domain:lan"]}]""",
            )) {
                val error = assertThrows(IllegalArgumentException::class.java) { prepare(servers) }
                assertTrue(error.message, error.message!!.contains("only `localhost`"))
            }
            // Beside a server on the wire it is fine.
            prepare("""["localhost","192.0.2.53"]""", outbound = freedom)
            // Beside `fakedns` the tunnel resolves through fake-IP, and
            // `localhost` still gives Freedom nothing to resolve restored names.
            prepare("""["fakedns","localhost"]""")
            assertThrows(IllegalArgumentException::class.java) {
                prepare("""["fakedns","localhost"]""", outbound = freedom)
            }
        } finally {
            resolver.close()
        }
    }

    @Test
    fun malformedDnsIpPolicyStringListReportsTheFieldAndItemIndex() {
        val scalarError = assertThrows(IllegalArgumentException::class.java) {
            dnsServerBootstrapDomain(
                mapOf("address" to "resolver.example", "expectedIPs" to 42),
            )
        }
        assertTrue(scalarError.message?.contains("expectedIPs") == true)
        assertTrue(scalarError.message?.contains("string or an array") == true)

        val itemError = assertThrows(IllegalArgumentException::class.java) {
            dnsServerBootstrapDomain(
                mapOf(
                    "address" to "resolver.example",
                    "unexpectedIPs" to listOf("192.0.2.0/24", false),
                ),
            )
        }
        assertTrue(itemError.message?.contains("unexpectedIPs") == true)
        assertTrue(itemError.message?.contains("index 1") == true)
    }

    @Test
    fun dnsServerTimeoutAcceptsXrayZeroAndNullButRejectsUnsafeValues() {
        for (timeoutMs in listOf<Any?>(0, null, JSONObject.NULL, 1_750L, 4_611_686_018_427L)) {
            assertEquals(
                "resolver.example",
                dnsServerBootstrapDomain(
                    mapOf("address" to "resolver.example", "timeoutMs" to timeoutMs),
                ),
            )
        }

        for (timeoutMs in listOf<Any>(-1, 1.5, "1000", true, 4_611_686_018_428L)) {
            val error = assertThrows(IllegalArgumentException::class.java) {
                dnsServerBootstrapDomain(
                    mapOf("address" to "resolver.example", "timeoutMs" to timeoutMs),
                )
            }
            assertTrue(error.message?.contains("timeoutMs") == true)
        }
    }

    @Test
    fun dnsServerTagAcceptsXrayStringEmptyAndNullValues() {
        for (tag in listOf<Any?>(null, JSONObject.NULL, "", "dns-route", " dns route ")) {
            assertEquals(
                "resolver.example",
                dnsServerBootstrapDomain(mapOf("address" to "resolver.example", "tag" to tag)),
            )
        }

        for (tag in listOf<Any>(42, true, listOf("dns-route"))) {
            val error = assertThrows(IllegalArgumentException::class.java) {
                dnsServerBootstrapDomain(mapOf("address" to "resolver.example", "tag" to tag))
            }
            assertTrue(error.message?.contains("tag") == true)
        }
    }

    @Test
    fun dnsServerEndpointsRejectSurroundingWhitespace() {
        for (server in listOf<Any>(
            " resolver.example",
            "resolver.example ",
            mapOf("address" to " resolver.example"),
            mapOf("address" to "resolver.example "),
            mapOf("address" to " 192.0.2.53 "),
        )) {
            assertThrows(IllegalArgumentException::class.java) {
                dnsServerBootstrapDomain(server)
            }
        }
    }

    @Test
    fun directDnsServersRejectTunnelOwnedPort53ButAllowOtherPorts() {
        for (server in listOf<Any>(
            XrayTunInterface.DNS_ANCHOR,
            "${XrayTunInterface.DNS_ANCHOR}:53",
            mapOf("address" to XrayTunInterface.DNS_ANCHOR),
            mapOf("address" to "198.18.0.2", "port" to 0),
        )) {
            assertThrows(IllegalArgumentException::class.java) {
                dnsServerBootstrapDomain(server)
            }
        }

        assertNull(dnsServerBootstrapDomain("${XrayTunInterface.DNS_ANCHOR}:5353"))
        assertNull(
            dnsServerBootstrapDomain(mapOf("address" to "198.18.0.2", "port" to 5353)),
        )
    }

    @Test
    fun exactDnsHostMappingsCanonicalizeKeysAndPreserveTargets() {
        val canonical = canonicalizeExactDnsHostMappings(
            listOf("full:Proxy.Example." to "Alias.Example."),
        )

        assertTrue(canonical.modified)
        assertEquals(
            mapOf(
                "full:proxy.example" to AndroidDnsHostTarget.Alias("alias.example"),
            ),
            canonical.mappings,
        )
    }

    @Test
    fun bareDnsHostMappingsAreExactAndCanonicalizedLikeXray() {
        val canonical = canonicalizeExactDnsHostMappings(
            listOf<Pair<String, Any>>(
                "Proxy.Example." to "Alias.Example.",
                "alias.example" to listOf("192.0.2.7"),
            ),
        )

        assertTrue(canonical.modified)
        assertEquals(
            AndroidDnsHostTarget.Alias("alias.example"),
            canonical.mappings["full:proxy.example"],
        )
        assertEquals(
            AndroidDnsHostTarget.Addresses(listOf("192.0.2.7")),
            canonical.mappings["full:alias.example"],
        )
    }

    @Test
    fun bareAliasAndAddressArrayAvoidSystemBootstrapLookup() {
        val lookups = AtomicInteger()
        val canonical = canonicalizeExactDnsHostMappings(
            listOf<Pair<String, Any>>(
                "proxy.example" to "alias.example",
                "alias.example" to listOf("2001:db8::7", "192.0.2.7"),
            ),
        )
        val mappings = canonical.mappings.toMutableMap()

        val modified = ensureBootstrapHostMapping(
            domain = "proxy.example",
            exactMappings = mappings,
            resolvedAddresses = mutableMapOf(),
            activeAliases = mutableSetOf(),
            depth = 0,
        ) {
            lookups.incrementAndGet()
            error("unexpected system lookup for $it")
        }

        assertFalse(modified)
        assertEquals(
            AndroidDnsHostTarget.Addresses(listOf("2001:db8:0:0:0:0:0:7", "192.0.2.7")),
            mappings["full:alias.example"],
        )
        assertEquals(0, lookups.get())
    }

    @Test
    fun port53DnsBootstrapRejectsTunnelOwnedAddressAfterAliasResolution() {
        val mappings = canonicalizeExactDnsHostMappings(
            listOf<Pair<String, Any>>(
                "resolver.example" to "alias.example",
                "alias.example" to listOf(XrayTunInterface.DNS_ANCHOR),
            ),
        ).mappings.toMutableMap()

        assertThrows(IllegalArgumentException::class.java) {
            ensureBootstrapHostMapping(
                domain = "resolver.example",
                exactMappings = mappings,
                resolvedAddresses = mutableMapOf(),
                activeAliases = mutableSetOf(),
                depth = 0,
                dnsUpstreamPort = 53,
            ) {
                error("unexpected system lookup for $it")
            }
        }
    }

    @Test
    fun port53DnsBootstrapRejectsTunnelOwnedSystemResolutionBeforePublishingMapping() {
        val mappings = mutableMapOf<String, AndroidDnsHostTarget>()

        assertThrows(IllegalArgumentException::class.java) {
            ensureBootstrapHostMapping(
                domain = "resolver.example",
                exactMappings = mappings,
                resolvedAddresses = mutableMapOf(),
                activeAliases = mutableSetOf(),
                depth = 0,
                dnsUpstreamPort = 53,
            ) {
                listOf(XrayTunInterface.DNS_ANCHOR)
            }
        }
        assertFalse(mappings.containsKey("full:resolver.example"))
    }

    @Test
    fun nonstandardDnsPortMayResolveToTunnelOwnedAddress() {
        val mappings = mutableMapOf<String, AndroidDnsHostTarget>()

        assertTrue(
            ensureBootstrapHostMapping(
                domain = "resolver.example",
                exactMappings = mappings,
                resolvedAddresses = mutableMapOf(),
                activeAliases = mutableSetOf(),
                depth = 0,
                dnsUpstreamPort = 5353,
            ) {
                listOf(XrayTunInterface.DNS_ANCHOR)
            },
        )
        assertEquals(
            AndroidDnsHostTarget.Addresses(listOf(XrayTunInterface.DNS_ANCHOR)),
            mappings["full:resolver.example"],
        )
    }

    @Test
    fun equivalentExactDnsHostMappingsAreCoalesced() {
        val canonical = canonicalizeExactDnsHostMappings(
            listOf(
                "full:Proxy.Example." to "198.51.100.7",
                "full:proxy.example" to "198.51.100.7",
            ),
        )

        assertTrue(canonical.modified)
        assertEquals(
            mapOf(
                "full:proxy.example" to AndroidDnsHostTarget.Addresses(
                    listOf("198.51.100.7"),
                ),
            ),
            canonical.mappings,
        )
    }

    @Test
    fun conflictingExactDnsHostMappingsAreRejected() {
        assertThrows(IllegalArgumentException::class.java) {
            canonicalizeExactDnsHostMappings(
                listOf(
                    "full:Proxy.Example." to "198.51.100.7",
                    "full:proxy.example" to "198.51.100.8",
                ),
            )
        }
    }

    @Test
    fun fakeIpWithoutDnsServersRejectsDefaultFreedom() {
        assertThrows(IllegalArgumentException::class.java) {
            validateAndroidDnsPreflightTopology(
                AndroidDnsPreflightTopology(
                    fakeIpEnabled = true,
                    hasDnsServers = false,
                    defaultOutboundIsFreedom = true,
                    routingRules = emptyList(),
                ),
            )
        }
    }

    @Test
    fun fakeIpWithoutDnsServersRejectsTunDomainRuleToFreedom() {
        assertThrows(IllegalArgumentException::class.java) {
            validateAndroidDnsPreflightTopology(
                AndroidDnsPreflightTopology(
                    fakeIpEnabled = true,
                    hasDnsServers = false,
                    defaultOutboundIsFreedom = false,
                    routingRules = listOf(
                        AndroidDnsPreflightRoutingRule(
                            selectsFreedom = true,
                            appliesToTun = true,
                            hasDomainMatchers = true,
                            hasIpMatchers = false,
                        ),
                    ),
                ),
            )
        }
    }

    @Test
    fun fakeIpWithoutDnsServersAcceptsDefaultVlessAndIpOnlyFreedomRule() {
        validateAndroidDnsPreflightTopology(
            AndroidDnsPreflightTopology(
                fakeIpEnabled = true,
                hasDnsServers = false,
                defaultOutboundIsFreedom = false,
                routingRules = listOf(
                    AndroidDnsPreflightRoutingRule(
                        selectsFreedom = true,
                        appliesToTun = true,
                        hasDomainMatchers = false,
                        hasIpMatchers = true,
                    ),
                ),
            ),
        )
    }

    @Test
    fun fakeIpWithDnsServersAcceptsFreedomTopology() {
        validateAndroidDnsPreflightTopology(
            AndroidDnsPreflightTopology(
                fakeIpEnabled = true,
                hasDnsServers = true,
                defaultOutboundIsFreedom = true,
                routingRules = listOf(
                    AndroidDnsPreflightRoutingRule(
                        selectsFreedom = true,
                        appliesToTun = true,
                        hasDomainMatchers = true,
                        hasIpMatchers = false,
                    ),
                ),
            ),
        )
    }

    @Test
    fun ipv4FakeIpRejectsIpv6OnlyQueryStrategyBeforeTunnelSetup() {
        for (strategy in listOf(
            "UseIP6",
            "UseIPv6",
            "use_ip6",
            "use_ipv6",
            "use_ip_v6",
            "use-ip6",
            "use-ipv6",
            "use-ip-v6",
        )) {
            assertFalse(
                isIpv4FakeIpDnsQueryStrategyCompatible(
                    fakeIpEnabled = true,
                    rawStrategy = strategy,
                ),
            )
        }
        assertTrue(isIpv4FakeIpDnsQueryStrategyCompatible(true, "UseIPv4"))
        assertTrue(isIpv4FakeIpDnsQueryStrategyCompatible(false, "UseIPv6"))
    }

    @Test
    fun fakeIpEnabledRequiresAnActualJsonBooleanBeforeTunnelSetup() {
        assertFalse(
            optionalStrictJsonBoolean(
                rawValue = null,
                isPresent = false,
                field = "dns.fakeIp.enabled",
            ),
        )
        assertTrue(
            optionalStrictJsonBoolean(
                rawValue = true,
                isPresent = true,
                field = "dns.fakeIp.enabled",
            ),
        )
        assertFalse(
            optionalStrictJsonBoolean(
                rawValue = false,
                isPresent = true,
                field = "dns.fakeIp.enabled",
            ),
        )
        for (rawValue in listOf<Any>("true", "false", 1, 0, 1.0)) {
            assertThrows(IllegalArgumentException::class.java) {
                optionalStrictJsonBoolean(
                    rawValue = rawValue,
                    isPresent = true,
                    field = "dns.fakeIp.enabled",
                )
            }
        }
        assertThrows(IllegalArgumentException::class.java) {
            optionalStrictJsonBoolean(
                rawValue = null,
                isPresent = true,
                field = "dns.fakeIp.enabled",
            )
        }
    }

    @Test
    fun dnsServerStrategyMustIntersectGlobalStrategyBeforeTunnelSetup() {
        validateDnsServerQueryStrategyCompatibility("UseIP", "UseIPv6")
        validateDnsServerQueryStrategyCompatibility("UseIPv4", "UseIP")
        validateDnsServerQueryStrategyCompatibility(null, "UseIPv6")

        assertThrows(IllegalArgumentException::class.java) {
            validateDnsServerQueryStrategyCompatibility("UseIPv4", "UseIPv6")
        }
        assertThrows(IllegalArgumentException::class.java) {
            validateDnsServerQueryStrategyCompatibility("UseIPv6", "UseIPv4")
        }
    }

    @Test
    fun dnsServerCountIsBoundedBeforeTunnelSetup() {
        validateAndroidDnsServerCount(32)
        assertThrows(IllegalArgumentException::class.java) {
            validateAndroidDnsServerCount(33)
        }
    }

    @Test
    fun dnsBootstrapDeadlineIsSharedAcrossSequentialLookups() {
        val now = AtomicLong(1_000)
        val deadline = AndroidDnsBootstrapDeadline(
            timeoutNanos = 100,
            nanoTime = now::get,
        )

        assertEquals(100L, deadline.remainingNanos())
        now.set(1_060)
        assertEquals(40L, deadline.remainingNanos())
        now.set(1_100)
        assertThrows(AndroidDnsBootstrapTimeoutException::class.java) {
            deadline.remainingNanos()
        }
    }

    @Test
    fun blockedSystemLookupTimesOutAndWorkerCapacityStaysBounded() {
        val lookupStarted = CountDownLatch(1)
        val releaseLookup = CountDownLatch(1)
        val resolver = BoundedAndroidDnsBootstrapResolver(maxConcurrentLookups = 1) {
            lookupStarted.countDown()
            var released = false
            while (!released) {
                try {
                    if (releaseLookup.await(10, TimeUnit.MILLISECONDS)) {
                        released = true
                    }
                } catch (_: InterruptedException) {
                    // Model InetAddress implementations that ignore interruption.
                }
            }
            listOf("192.0.2.1")
        }
        try {
            assertThrows(AndroidDnsBootstrapTimeoutException::class.java) {
                resolver.resolve("blocked.example", TimeUnit.MILLISECONDS.toNanos(50))
            }
            assertTrue(lookupStarted.await(1, TimeUnit.SECONDS))
            assertThrows(IllegalStateException::class.java) {
                resolver.resolve("queued.example", TimeUnit.MILLISECONDS.toNanos(50))
            }
        } finally {
            releaseLookup.countDown()
            resolver.close()
        }
    }

    @Test
    fun lookupResultThatArrivesAfterCommonDeadlineIsNotPublished() {
        val now = AtomicLong(1_000)
        val resolver = BoundedAndroidDnsBootstrapResolver(maxConcurrentLookups = 1) {
            now.set(1_000 + TimeUnit.SECONDS.toNanos(1))
            listOf("192.0.2.1")
        }
        try {
            val deadline = AndroidDnsBootstrapDeadline(
                timeoutNanos = TimeUnit.SECONDS.toNanos(1),
                nanoTime = now::get,
            )

            assertThrows(AndroidDnsBootstrapTimeoutException::class.java) {
                resolveAndroidDnsBootstrapAddressesWithinDeadline(
                    domain = "proxy.example",
                    resolver = resolver,
                    deadline = deadline,
                )
            }
        } finally {
            resolver.close()
        }
    }

    @Test
    fun configPinningPreservesTcpDnsServerUrlsAndObjectPolicyFields() {
        val stringUrl = "TCP://String-DNS.Example.:5353"
        val objectUrl = "tcp+local://Object-DNS.Example.:5443"
        val config = """
            {"dns":{"servers":[
              "$stringUrl",
              {"address":"$objectUrl","port":53,"domains":["domain:internal.example"],"expectedIPs":["geoip:private"],"unexpectedIPs":["192.0.2.0/24"],"tag":"dns-local","timeoutMs":1750,"skipFallback":true,"queryStrategy":"UseIPv4","finalQuery":true},
              "tcp://192.0.2.53"
            ]},"outbounds":[{"protocol":"freedom"}]}
        """.trimIndent()
        val resolvedDomains = mutableListOf<String>()
        val resolver = BoundedAndroidDnsBootstrapResolver(maxConcurrentLookups = 2) { domain ->
            resolvedDomains.add(domain)
            if (domain == "string-dns.example") {
                listOf("198.51.100.53")
            } else {
                listOf("198.51.100.54")
            }
        }
        try {
            val prepared = prepareAndroidVpnConfigWithinDeadline(
                configJson = config,
                resolver = resolver,
                deadline = AndroidDnsBootstrapDeadline(TimeUnit.SECONDS.toNanos(1)),
            )
            val root = JSONObject(prepared.json)
            val dns = root.getJSONObject("dns")
            val servers = dns.getJSONArray("servers")
            val objectServer = servers.getJSONObject(1)
            val hosts = dns.getJSONObject("hosts")

            assertEquals(
                listOf("string-dns.example", "object-dns.example"),
                resolvedDomains,
            )
            assertEquals("198.51.100.53", hosts.getJSONArray("full:string-dns.example").getString(0))
            assertEquals("198.51.100.54", hosts.getJSONArray("full:object-dns.example").getString(0))
            assertEquals(stringUrl, servers.getString(0))
            assertEquals("tcp://192.0.2.53", servers.getString(2))
            assertEquals(objectUrl, objectServer.getString("address"))
            assertEquals(53, objectServer.getInt("port"))
            assertEquals("domain:internal.example", objectServer.getJSONArray("domains").getString(0))
            assertEquals("geoip:private", objectServer.getJSONArray("expectedIPs").getString(0))
            assertEquals("192.0.2.0/24", objectServer.getJSONArray("unexpectedIPs").getString(0))
            assertEquals("dns-local", objectServer.getString("tag"))
            assertEquals(1_750, objectServer.getInt("timeoutMs"))
            assertTrue(objectServer.getBoolean("skipFallback"))
            assertEquals("UseIPv4", objectServer.getString("queryStrategy"))
            assertTrue(objectServer.getBoolean("finalQuery"))
        } finally {
            resolver.close()
        }
    }

    @Test
    fun dnsCachePolicyRequiresAnExplicitBoundedStaleWindow() {
        val resolver = BoundedAndroidDnsBootstrapResolver(maxConcurrentLookups = 1) {
            error("cache-only preflight must not resolve a domain")
        }
        try {
            val valid = prepareAndroidVpnConfigWithinDeadline(
                configJson =
                    """{"dns":{"disableCache":false,"serveStale":true,"serveExpiredTTL":3600}}""",
                resolver = resolver,
                deadline = AndroidDnsBootstrapDeadline(TimeUnit.SECONDS.toNanos(1)),
            )
            val dns = JSONObject(valid.json).getJSONObject("dns")
            assertTrue(dns.getBoolean("serveStale"))
            assertEquals(3600, dns.getInt("serveExpiredTTL"))

            for (invalid in listOf(
                """{"dns":{"serveStale":true}}""",
                """{"dns":{"serveStale":true,"serveExpiredTTL":0}}""",
                """{"dns":{"serveStale":true,"serveExpiredTTL":86401}}""",
                """{"dns":{"disableCache":true,"serveStale":true,"serveExpiredTTL":60}}""",
            )) {
                assertThrows(IllegalArgumentException::class.java) {
                    prepareAndroidVpnConfigWithinDeadline(
                        configJson = invalid,
                        resolver = resolver,
                        deadline = AndroidDnsBootstrapDeadline(TimeUnit.SECONDS.toNanos(1)),
                    )
                }
            }
        } finally {
            resolver.close()
        }
    }

    @Test
    fun tcpDnsServerUrlRejectsTunnelOwnedResolutionAtNonstandardPort() {
        for (address in listOf(XrayTunInterface.DNS_ANCHOR, "10.7.0.1", "fd00:7872::1")) {
            val resolver = BoundedAndroidDnsBootstrapResolver(maxConcurrentLookups = 1) {
                listOf(address)
            }
            try {
                assertThrows(IllegalArgumentException::class.java) {
                    prepareAndroidVpnConfigWithinDeadline(
                        configJson =
                            "{\"dns\":{\"servers\":[\"tcp://resolver.example:5353\"]}}",
                        resolver = resolver,
                        deadline = AndroidDnsBootstrapDeadline(TimeUnit.SECONDS.toNanos(1)),
                    )
                }
            } finally {
                resolver.close()
            }
        }
    }

    @Test
    fun bootstrapRetainsEveryResolvedAddressInStableOrder() {
        assertEquals(
            listOf("2001:db8:0:0:0:0:0:7", "192.0.2.7"),
            canonicalBootstrapAddresses(
                listOf("2001:db8::7", "192.0.2.7", "2001:db8::7"),
            ),
        )
    }

    @Test
    fun lifecyclePublishesAndStopsOneSessionAtomically() {
        val lifecycle = XrayTunnelStateMachine<String>()
        val token = lifecycle.beginStart()
        assertNotNull(token)
        assertNull(lifecycle.beginStart())
        assertTrue(lifecycle.isStartActive(token!!))
        assertTrue(lifecycle.publish(token, "session"))

        val action = lifecycle.requestStop()
        assertTrue(action is XrayTunnelStopAction.StopSession)
        assertEquals("session", (action as XrayTunnelStopAction.StopSession).session)
        lifecycle.completeStop()
        assertNotNull(lifecycle.beginStart())
    }

    @Test
    fun stopDuringStartCancelsPublicationWithoutWaiting() {
        val lifecycle = XrayTunnelStateMachine<String>()
        val token = lifecycle.beginStart()!!
        assertEquals(XrayTunnelStopAction.CancelStart(), lifecycle.requestStop())
        assertFalse(lifecycle.isStartActive(token))
        assertFalse(lifecycle.publish(token, "must-not-publish"))

        lifecycle.failStart(token)
        assertNotNull(lifecycle.beginStart())
    }

    @Test
    fun cancellingQueuedStartBeforeFirstRunDoesNotStrandLifecycle() {
        val lifecycle = XrayTunnelStateMachine<String>()
        val token = lifecycle.beginStart()!!
        val queuedTask = AtomicReference<Runnable?>()
        val blockRan = AtomicBoolean(false)
        val coordinator = XrayAsyncStartCoordinator(
            lifecycle = lifecycle,
            executor = Executor { queuedTask.set(it) },
        )
        coordinator.execute(token) { blockRan.set(true) }

        assertEquals(XrayTunnelStopAction.CancelStart(), lifecycle.requestStop())
        coordinator.cancelActiveStart()

        assertFalse(coordinator.hasActiveStart())
        assertNotNull(lifecycle.beginStart())
        queuedTask.get()?.run()
        assertFalse(blockRan.get())
    }

    @Test
    fun completionCallbackCanReentrantlyScheduleANewStart() {
        val lifecycle = XrayTunnelStateMachine<String>()
        val coordinator = XrayAsyncStartCoordinator(
            lifecycle = lifecycle,
            executor = Executor(Runnable::run),
        )
        val firstToken = lifecycle.beginStart()!!
        val retryRan = AtomicBoolean(false)

        coordinator.execute(
            token = firstToken,
            block = { "failed" },
            afterRelease = {
                assertFalse(coordinator.hasActiveStart())
                val retryToken = lifecycle.beginStart()!!
                coordinator.execute(retryToken) { retryRan.set(true) }
            },
        )

        assertTrue(retryRan.get())
    }

    @Test
    fun stopAfterPublicationCancelsStartTailAndReturnsRunningSession() {
        val lifecycle = XrayTunnelStateMachine<String>()
        val token = lifecycle.beginStart()!!
        val published = CountDownLatch(1)
        val releaseWorker = CountDownLatch(1)
        val workerFinished = CountDownLatch(1)
        val coordinator = XrayAsyncStartCoordinator(
            lifecycle = lifecycle,
            executor = Executor { runnable -> Thread(runnable).start() },
        )
        coordinator.execute(token) {
            try {
                assertTrue(lifecycle.publish(token, "session"))
                published.countDown()
                var released = false
                while (!released) {
                    try {
                        releaseWorker.await()
                        released = true
                    } catch (_: InterruptedException) {
                        // A host callback may not return immediately on cancellation.
                    }
                }
            } finally {
                workerFinished.countDown()
            }
        }
        assertTrue(published.await(1, TimeUnit.SECONDS))

        val action = lifecycle.requestStop()
        assertTrue(action is XrayTunnelStopAction.StopSession)
        assertEquals("session", (action as XrayTunnelStopAction.StopSession).session)
        coordinator.cancelActiveStart()
        lifecycle.completeStop()

        assertFalse(coordinator.hasActiveStart())
        val restarted = lifecycle.beginStart()!!
        val restartedWorker = CountDownLatch(1)
        coordinator.execute(restarted) { restartedWorker.countDown() }
        assertTrue(restartedWorker.await(1, TimeUnit.SECONDS))

        releaseWorker.countDown()
        assertTrue(workerFinished.await(1, TimeUnit.SECONDS))
    }

    @Test
    fun oldStartTailCannotCompleteAnInProgressSessionStop() {
        val lifecycle = XrayTunnelStateMachine<String>()
        val token = lifecycle.beginStart()!!
        assertTrue(lifecycle.publish(token, "session"))
        assertTrue(lifecycle.requestStop() is XrayTunnelStopAction.StopSession)

        lifecycle.failStart(token)

        assertNull(lifecycle.beginStart())
        lifecycle.completeStop()
        assertNotNull(lifecycle.beginStart())
    }

    @Test
    fun publicationFailureCanOnlyBeCompletedByItsOwnStartToken() {
        val lifecycle = XrayTunnelStateMachine<String>()
        val token = lifecycle.beginStart()!!
        val unrelatedToken = XrayTunnelStateMachine.StartToken()
        assertThrows(IllegalStateException::class.java) {
            lifecycle.publish(token, "session") { error("pump start failed") }
        }
        assertTrue(lifecycle.isStartFailureReportable(token))

        lifecycle.failStart(unrelatedToken)
        assertNull(lifecycle.beginStart())

        lifecycle.failStart(token)
        assertNotNull(lifecycle.beginStart())
    }

    @Test
    fun rapidRestartIsRejectedUntilCancelledWorkerFinishesCleanup() {
        val lifecycle = XrayTunnelStateMachine<String>()
        val token = lifecycle.beginStart()!!
        val workerStarted = CountDownLatch(1)
        val releaseCleanup = CountDownLatch(1)
        val workerFinished = CountDownLatch(1)
        val coordinator = XrayAsyncStartCoordinator(
            lifecycle = lifecycle,
            executor = Executor { runnable -> Thread(runnable).start() },
        )
        coordinator.execute(token) {
            try {
                workerStarted.countDown()
                while (true) {
                    try {
                        releaseCleanup.await()
                        break
                    } catch (_: InterruptedException) {
                        // Model bounded cleanup that observes cancellation later.
                    }
                }
            } finally {
                workerFinished.countDown()
            }
        }
        assertTrue(workerStarted.await(1, TimeUnit.SECONDS))

        assertEquals(XrayTunnelStopAction.CancelStart(), lifecycle.requestStop())
        coordinator.cancelActiveStart()
        assertNull(lifecycle.beginStart())

        releaseCleanup.countDown()
        assertTrue(workerFinished.await(1, TimeUnit.SECONDS))
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(1)
        var restarted: XrayTunnelStateMachine.StartToken? = null
        while (restarted == null && System.nanoTime() < deadline) {
            restarted = lifecycle.beginStart()
            if (restarted == null) {
                Thread.yield()
            }
        }
        assertNotNull(restarted)
    }

    @Test
    fun onePumpFailureTearsDownTheWholeSessionExactlyOnce() {
        data class FakeSession(
            val active: AtomicBoolean = AtomicBoolean(true),
            val peerStopped: AtomicBoolean = AtomicBoolean(false),
            val coreClosed: AtomicBoolean = AtomicBoolean(false),
            val tunnelClosed: AtomicBoolean = AtomicBoolean(false),
            val shutdownCalls: AtomicInteger = AtomicInteger(),
        ) {
            fun shutdown() {
                shutdownCalls.incrementAndGet()
                active.set(false)
                peerStopped.set(true)
                coreClosed.set(true)
                tunnelClosed.set(true)
            }
        }

        val lifecycle = XrayTunnelStateMachine<FakeSession>()
        val token = lifecycle.beginStart()
        assertNotNull(token)
        val session = FakeSession()
        assertTrue(lifecycle.publish(token!!, session))

        assertTrue(teardownFailedXraySession(lifecycle, session) { it.shutdown() })
        assertFalse(teardownFailedXraySession(lifecycle, session) { it.shutdown() })
        assertFalse(session.active.get())
        assertTrue(session.peerStopped.get())
        assertTrue(session.coreClosed.get())
        assertTrue(session.tunnelClosed.get())
        assertEquals(1, session.shutdownCalls.get())
        assertNotNull(lifecycle.beginStart())
    }

    @Test
    fun repeatedPushBackpressureNeverTearsDownThePacketPump() {
        val lifecycle = XrayTunnelStateMachine<Any>()
        val token = lifecycle.beginStart()
        assertNotNull(token)
        val session = Any()
        assertTrue(lifecycle.publish(token!!, session))
        val backpressure = XrayCoreException(code = 8, message = "TUN queue is full")

        repeat(10_000) {
            assertTrue(isRecoverablePacketPushFailure(backpressure))
        }

        assertTrue(lifecycle.isRunningSession(session))
        assertFalse(isRecoverablePacketPushFailure(IllegalStateException("I/O failed")))
    }

    @Test
    fun packetPumpShutdownDoesNotWaitForItsOwnThread() {
        val returned = CountDownLatch(1)
        val worker = Thread {
            joinXrayPumpThreadUninterruptibly(Thread.currentThread())
            returned.countDown()
        }
        worker.isDaemon = true
        worker.start()

        assertTrue(returned.await(1, TimeUnit.SECONDS))
    }
}
