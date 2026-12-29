import Foundation

public enum XrayVlessURLImportError: Error, Equatable, LocalizedError {
    case invalidURL
    case unsupportedScheme(String?)
    case missingUserID
    case invalidUserID(String)
    case missingHost
    case missingPort
    case missingQueryValue(String)
    case duplicateQueryValue(String)
    case unsupportedQueryParameter(String)
    case unsupportedQueryValue(name: String, value: String, expected: String)
    case invalidXHTTPExtra
    case xhttpExtraTooLarge
    case configEncodingFailed

    public var errorDescription: String? {
        switch self {
        case .invalidURL:
            return "Invalid VLESS URL."
        case let .unsupportedScheme(scheme):
            return "Unsupported URL scheme `\(scheme ?? "none")`. Expected `vless`."
        case .missingUserID:
            return "VLESS URL is missing a user id."
        case let .invalidUserID(userID):
            return "Invalid VLESS user id `\(userID)`."
        case .missingHost:
            return "VLESS URL is missing a host."
        case .missingPort:
            return "VLESS URL is missing a port."
        case let .missingQueryValue(name):
            return "VLESS URL is missing `\(name)`."
        case let .duplicateQueryValue(name):
            return "VLESS URL contains duplicate `\(name)` values."
        case let .unsupportedQueryParameter(name):
            return "VLESS URL contains unsupported `\(name)`."
        case let .unsupportedQueryValue(name, value, expected):
            return "Unsupported VLESS \(name) `\(value)`. Expected `\(expected)`."
        case .invalidXHTTPExtra:
            return "Invalid VLESS XHTTP `extra`. Expected a JSON object."
        case .xhttpExtraTooLarge:
            return "VLESS XHTTP `extra` is too large."
        case .configEncodingFailed:
            return "Failed to encode imported VLESS config."
        }
    }
}

public enum XrayVlessURLImporter {
    public static func profile(
        from rawURL: String,
        providerBundleIdentifier: String? = nil,
        hostBundleIdentifier: String? = Bundle.main.bundleIdentifier
    ) throws -> XrayClientProfile {
        let endpoint = try VlessEndpoint(rawURL: rawURL)
        return XrayClientProfile(
            name: endpoint.profileName,
            providerBundleIdentifier: providerBundleIdentifier
                ?? XrayClientProfile.defaultProviderBundleIdentifier(
                    hostBundleIdentifier: hostBundleIdentifier
                ),
            serverAddress: endpoint.host,
            configJSON: try endpoint.mobileConfigJSON()
        )
    }

    /// Adds `"routeOnly": true` to the sniffing of a profile this importer
    /// built before 0.11.0, or returns `nil` for any other configuration.
    ///
    /// Up to 0.10.1 the importer sniffed on its `tun-in` TUN inbound without
    /// `routeOnly`. TUN did not sniff TCP flows to real addresses then, so such
    /// a flow kept the address its app chose. Since 0.11.0 TUN sniffs them, and
    /// without `routeOnly` the profile would dial each one by the name it
    /// sends: a flow to the local network would miss the private-address rule,
    /// and a name an app sends only as a decoy would be dialed. With it the
    /// name routes the flow and the address is dialed, as before.
    ///
    /// `XrayPacketTunnelProvider` applies this at every start. A host that
    /// creates `XrayCore` itself, or that keeps saved profiles of its own, can
    /// apply it the same way.
    ///
    /// Only the importer's exact sniffing is recognized: `enabled` true,
    /// `destOverride` `["http", "tls", "quic"]`, `metadataOnly` false and no
    /// other field, on a `tun` inbound tagged `tun-in`. A configuration that
    /// sets `routeOnly` itself, to either value, is left alone, so
    /// `"routeOnly": false` keeps dialing the sniffed name.
    public static func configJSONAddingRouteOnlyToImportedSniffing(
        _ configJSON: String
    ) -> String? {
        guard let data = configJSON.data(using: .utf8),
              var root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              var inbounds = root["inbounds"] as? [Any]
        else {
            return nil
        }

        var didChange = false
        for index in inbounds.indices {
            guard var inbound = inbounds[index] as? [String: Any],
                  inbound["tag"] as? String == "tun-in",
                  inbound["protocol"] as? String == "tun",
                  var sniffing = inbound["sniffing"] as? [String: Any],
                  isImportedSniffing(sniffing)
            else {
                continue
            }
            sniffing["routeOnly"] = true
            inbound["sniffing"] = sniffing
            inbounds[index] = inbound
            didChange = true
        }

        guard didChange else {
            return nil
        }
        root["inbounds"] = inbounds
        guard let migratedData = try? JSONSerialization.data(
            withJSONObject: root,
            options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        ) else {
            return nil
        }
        return String(data: migratedData, encoding: .utf8)
    }

    /// The sniffing every release of the importer up to 0.10.1 wrote.
    private static func isImportedSniffing(_ sniffing: [String: Any]) -> Bool {
        Set(sniffing.keys) == ["enabled", "destOverride", "metadataOnly"]
            && sniffing["enabled"] as? Bool == true
            && sniffing["metadataOnly"] as? Bool == false
            && sniffing["destOverride"] as? [String] == ["http", "tls", "quic"]
    }
}

private struct VlessEndpoint {
    private static let visionFlow = XrayClientProfile.defaultRealityVisionFlow
    private static let visionUdp443Flow = XrayClientProfile.realityVisionUDP443Flow
    private static let maximumXHTTPExtraBytes = 64 * 1024
    /// Xray renamed the `tcp` transport to `raw`; share links carry either name.
    private static let canonicalNetwork = "tcp"
    private static let networkAliases = [canonicalNetwork, "raw"]
    private static let xhttpNetworkAliases = ["xhttp", "splithttp"]

    private struct RealityParameters {
        var publicKey: String
        var fingerprint: String
        var serverName: String
        var shortID: String
        var spiderX: String
        var mldsa65Verify: String?
        var flow: String?
    }

    private struct TLSParameters {
        var serverName: String
        var fingerprint: String
        var alpn: [String]?
        var allowInsecure: Bool?
    }

    private enum StreamSecurity {
        case none
        case tls(TLSParameters)
        case reality(RealityParameters)
    }

    private struct XHTTPParameters {
        var host: String
        var path: String
        var mode: String
        var extra: [String: Any]?
        var security: StreamSecurity
    }

    private enum FramedCarrier: CaseIterable {
        case webSocket
        case httpUpgrade
        case grpc

        static var aliases: [String] { allCases.flatMap(\.networkAliases) }

        init?(network: String) {
            guard let carrier = Self.allCases.first(where: { $0.networkAliases.contains(network) }) else {
                return nil
            }
            self = carrier
        }

        var network: String {
            switch self {
            case .webSocket: return "ws"
            case .httpUpgrade: return "httpupgrade"
            case .grpc: return "grpc"
            }
        }

        var networkAliases: [String] {
            self == .webSocket ? [network, "websocket"] : [network]
        }

        var settingsKey: String { "\(network)Settings" }

        var supportsReality: Bool { self == .grpc }
    }

    private struct FramedParameters {
        var carrier: FramedCarrier
        var settings: [String: Any]
        var security: StreamSecurity
    }

    private enum Transport {
        case raw(StreamSecurity, flow: String?)
        case xhttp(XHTTPParameters, flow: String?)
        case framed(FramedParameters, flow: String?)
    }

    var userID: String
    var host: String
    var port: Int
    var encryption: String
    private var transport: Transport
    private var finalMask: [String: Any]?
    var profileName: String

    init(rawURL: String) throws {
        let normalizedURL = Self.normalizedVlessURL(from: rawURL)
        guard let components = URLComponents(string: normalizedURL) else {
            throw XrayVlessURLImportError.invalidURL
        }

        let scheme = components.scheme?.lowercased()
        guard scheme == "vless" else {
            throw XrayVlessURLImportError.unsupportedScheme(components.scheme)
        }

        guard let userID = components.user, !userID.isEmpty else {
            throw XrayVlessURLImportError.missingUserID
        }
        guard UUID(uuidString: userID) != nil else {
            throw XrayVlessURLImportError.invalidUserID(userID)
        }

        // `URLComponents` keeps the brackets of an IPv6 literal, which belong to
        // the URL and not to the address.
        guard let urlHost = components.host, !urlHost.isEmpty else {
            throw XrayVlessURLImportError.missingHost
        }
        let host = urlHost.hasPrefix("[") && urlHost.hasSuffix("]")
            ? String(urlHost.dropFirst().dropLast())
            : urlHost
        guard let port = components.port else {
            throw XrayVlessURLImportError.missingPort
        }

        let query = QueryValues(items: components.queryItems ?? [])
        try query.rejectDuplicates([
            "type", "encryption", "security", "flow", "host", "path", "mode",
            "serviceName", "authority", "sni", "fp", "alpn", "allowInsecure", "pbk", "sid", "spx", "pqv",
            "extra", "pcs", "vcn", "ech", "echQuery", "fm",
        ])
        let network = query.optional("type", default: Self.canonicalNetwork)

        let encryption = query.optional("encryption", default: "none")
        guard XrayVlessEncryption.isSupported(encryption) else {
            throw XrayVlessURLImportError.unsupportedQueryValue(
                name: "encryption", value: "<redacted>", expected: XrayVlessEncryption.expected
            )
        }

        let security = query.optional("security", default: "none")
        let flow = query.optional("flow", default: "")

        let transport: Transport
        if encryption != "none" && Self.networkAliases.contains(network) {
            try Self.require(network, named: "type", toEqualOneOf: Self.networkAliases)
            try Self.require(flow, named: "flow", toEqualOneOf: ["", Self.visionFlow, Self.visionUdp443Flow])
            try Self.rejectUnsupportedSecurityQueryValues(in: query)
            for name in ["host", "path", "mode", "extra"] where query.value(name) != nil {
                throw XrayVlessURLImportError.unsupportedQueryParameter(name)
            }
            let rawSecurity: StreamSecurity
            switch security {
            case "none":
                try Self.rejectRealityOnlyQueryValues(in: query)
                for name in ["sni", "fp", "alpn", "allowInsecure"] where query.value(name) != nil {
                    throw XrayVlessURLImportError.unsupportedQueryParameter(name)
                }
                rawSecurity = .none
            case "tls":
                rawSecurity = try Self.verifiedTLS(from: query, defaultServerName: host)
            case "reality":
                try Self.validateRealityCompatibilityQueryValues(in: query)
                rawSecurity = .reality(try Self.xhttpRealityParameters(from: query, defaultServerName: host))
            default:
                throw XrayVlessURLImportError.unsupportedQueryValue(name: "security", value: security, expected: "none or tls or reality")
            }
            transport = .raw(rawSecurity, flow: flow.isEmpty ? nil : flow)
        } else if Self.networkAliases.contains(network) {
            if !flow.isEmpty {
                try Self.require(
                    flow,
                    named: "flow",
                    toEqualOneOf: [Self.visionFlow, Self.visionUdp443Flow]
                )
            }
            let rawSecurity: StreamSecurity
            switch security {
            case "tls":
                try Self.rejectUnsupportedSecurityQueryValues(in: query)
                for name in ["host", "path", "mode", "extra"] where query.value(name) != nil {
                    throw XrayVlessURLImportError.unsupportedQueryParameter(name)
                }
                rawSecurity = try Self.verifiedTLS(from: query, defaultServerName: host)
            case "reality":
                rawSecurity = .reality(
                    try Self.rawRealityParameters(
                        from: query,
                        defaultServerName: host,
                        flow: flow.isEmpty ? nil : flow
                    )
                )
            default:
                throw XrayVlessURLImportError.unsupportedQueryValue(name: "security", value: security, expected: "tls or reality")
            }
            transport = .raw(rawSecurity, flow: flow.isEmpty ? nil : flow)
        } else if Self.xhttpNetworkAliases.contains(network) {
            if encryption == "none" && !flow.isEmpty {
                throw XrayVlessURLImportError.unsupportedQueryValue(name: "flow", value: flow, expected: "empty")
            }
            try Self.require(flow, named: "flow", toEqualOneOf: ["", Self.visionFlow, Self.visionUdp443Flow])
            let rawMode = query.optional("mode", default: "auto")
            let mode = rawMode.isEmpty ? "auto" : rawMode
            try Self.require(
                mode,
                named: "mode",
                toEqualOneOf: ["auto", "packet-up", "stream-up", "stream-one"]
            )
            let extra = try query.value("extra").map(Self.decodeXHTTPExtra)
            try Self.rejectUnsupportedSecurityQueryValues(in: query)
            let xhttpSecurity: StreamSecurity
            switch security {
            case "none":
                xhttpSecurity = .none
            case "tls":
                try Self.rejectRealityOnlyQueryValues(in: query)
                let tls = try Self.tlsParameters(from: query, defaultServerName: host)
                if encryption != "none" && tls.allowInsecure == true {
                    throw XrayVlessURLImportError.unsupportedQueryValue(name: "allowInsecure", value: "true", expected: "false")
                }
                xhttpSecurity = .tls(tls)
            case "reality":
                try Self.validateRealityCompatibilityQueryValues(in: query)
                xhttpSecurity = .reality(
                    try Self.xhttpRealityParameters(
                        from: query,
                        defaultServerName: host
                    )
                )
            default:
                throw XrayVlessURLImportError.unsupportedQueryValue(
                    name: "security",
                    value: security,
                    expected: "none or tls or reality"
                )
            }
            transport = .xhttp(
                XHTTPParameters(
                    host: query.optional("host", default: ""),
                    path: query.optional("path", default: ""),
                    mode: mode,
                    extra: extra,
                    security: xhttpSecurity
                ),
                flow: flow.isEmpty ? nil : flow
            )
        } else if let carrier = FramedCarrier(network: network) {
            transport = .framed(
                try Self.framedParameters(
                    carrier: carrier,
                    query: query,
                    host: host,
                    encrypted: encryption != "none",
                    security: security,
                    flow: flow
                ),
                flow: flow.isEmpty ? nil : flow
            )
        } else {
            throw XrayVlessURLImportError.unsupportedQueryValue(
                name: "type",
                value: network,
                expected: (Self.networkAliases + Self.xhttpNetworkAliases + FramedCarrier.aliases)
                    .joined(separator: " or ")
            )
        }

        self.userID = userID
        self.host = host
        self.port = port
        self.encryption = encryption
        self.transport = transport
        let rawFinalMask = query.optional("fm", default: "")
        self.finalMask = try rawFinalMask.isEmpty ? nil : Self.decodeFinalMask(rawFinalMask)
        self.profileName = components.fragment?.isEmpty == false
            ? components.fragment!
            : "\(urlHost):\(port)"
    }

    func mobileConfigJSON() throws -> String {
        var user: [String: Any] = [
            "id": userID,
            "encryption": encryption,
        ]
        var streamSettings: [String: Any]
        switch transport {
        case let .raw(security, flow):
            if let flow { user["flow"] = flow }
            var raw = Self.securitySettings(security)
            raw["network"] = Self.canonicalNetwork
            streamSettings = raw
        case let .xhttp(xhttp, flow):
            if let flow { user["flow"] = flow }
            var xhttpSettings: [String: Any] = [
                "host": xhttp.host,
                "path": xhttp.path,
                "mode": xhttp.mode,
            ]
            if let extra = xhttp.extra {
                xhttpSettings["extra"] = extra
            }
            var xhttpStreamSettings: [String: Any] = [
                "network": "xhttp",
                "xhttpSettings": xhttpSettings,
            ]
            xhttpStreamSettings.merge(Self.securitySettings(xhttp.security)) { _, new in new }
            streamSettings = xhttpStreamSettings
        case let .framed(framed, flow):
            if let flow { user["flow"] = flow }
            var framedStreamSettings = Self.securitySettings(framed.security)
            framedStreamSettings["network"] = framed.carrier.network
            if !framed.settings.isEmpty {
                framedStreamSettings[framed.carrier.settingsKey] = framed.settings
            }
            streamSettings = framedStreamSettings
        }
        if let finalMask {
            streamSettings["finalmask"] = finalMask
        }

        let root: [String: Any] = [
            "inbounds": [
                [
                    "tag": "tun-in",
                    "protocol": "tun",
                    "listen": "127.0.0.1",
                    "port": 0,
                    "settings": [:],
                    // Sniffing is the only way a flow recovers its domain when
                    // the fake-IP mapping is missing — after a tunnel restart the
                    // table is empty while clients still hold cached fake IPs.
                    // Such a flow dials its sniffed name even under `routeOnly`.
                    // Every other flow keeps the address its app chose: routing
                    // sees the sniffed name beside that address, so the
                    // private-address rule below still sends LAN flows direct,
                    // and the flow is dialed by the address, not by a name the
                    // app may have sent only as a decoy.
                    "sniffing": [
                        "enabled": true,
                        "destOverride": ["http", "tls", "quic"],
                        "metadataOnly": false,
                        "routeOnly": true,
                    ],
                ],
            ],
            "outbounds": [
                [
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": [
                        "vnext": [
                            [
                                "address": host,
                                "port": port,
                                "users": [user],
                            ],
                        ],
                    ],
                    "streamSettings": streamSettings,
                ],
                [
                    "tag": "direct",
                    "protocol": "freedom",
                    "settings": [:],
                ],
            ],
            "routing": [
                "domainStrategy": "AsIs",
                "rules": [
                    [
                        "type": "field",
                        "ip": ["geoip:private", "127.0.0.0/8", "fd00::/8"],
                        "outboundTag": "direct",
                    ],
                ],
            ],
            "dns": [
                "queryStrategy": "UseIPv4",
                "fakeIp": [
                    "enabled": true,
                    "ipv4Pool": "198.19.0.0/16",
                    "poolSize": 32768,
                    "ttl": 60,
                ],
            ],
        ]

        let data = try JSONSerialization.data(
            withJSONObject: root,
            options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        )
        guard let json = String(data: data, encoding: .utf8) else {
            throw XrayVlessURLImportError.configEncodingFailed
        }
        return json
    }

    private static func require(
        _ value: String,
        named name: String,
        toEqual expected: String
    ) throws {
        guard value == expected else {
            throw XrayVlessURLImportError.unsupportedQueryValue(
                name: name,
                value: name == "encryption" ? "<redacted>" : value,
                expected: expected
            )
        }
    }

    private static func framedParameters(
        carrier: FramedCarrier,
        query: QueryValues,
        host: String,
        encrypted: Bool,
        security: String,
        flow: String
    ) throws -> FramedParameters {
        if !encrypted && !flow.isEmpty {
            throw XrayVlessURLImportError.unsupportedQueryValue(name: "flow", value: flow, expected: "empty")
        }
        try require(flow, named: "flow", toEqualOneOf: ["", visionFlow, visionUdp443Flow])
        try rejectUnsupportedSecurityQueryValues(in: query)
        if query.value("extra") != nil {
            throw XrayVlessURLImportError.unsupportedQueryParameter("extra")
        }
        let settings = try carrierSettings(carrier, query: query)
        let securities = (encrypted ? ["none"] : []) + ["tls"] + (carrier.supportsReality ? ["reality"] : [])
        try require(security, named: "security", toEqualOneOf: securities)
        let streamSecurity: StreamSecurity
        switch security {
        case "tls":
            streamSecurity = try verifiedTLS(from: query, defaultServerName: host)
        case "reality":
            try validateRealityCompatibilityQueryValues(in: query)
            streamSecurity = .reality(try xhttpRealityParameters(from: query, defaultServerName: host))
        default:
            try rejectRealityOnlyQueryValues(in: query)
            for name in ["sni", "fp", "alpn", "allowInsecure"] where query.value(name) != nil {
                throw XrayVlessURLImportError.unsupportedQueryParameter(name)
            }
            streamSecurity = .none
        }
        return FramedParameters(carrier: carrier, settings: settings, security: streamSecurity)
    }

    private static func carrierSettings(
        _ carrier: FramedCarrier,
        query: QueryValues
    ) throws -> [String: Any] {
        let crossCarrierNames: [String]
        let settingNames: [String]
        switch carrier {
        case .webSocket, .httpUpgrade:
            crossCarrierNames = ["mode", "serviceName", "authority"]
            settingNames = ["host", "path"]
        case .grpc:
            crossCarrierNames = ["host", "path"]
            settingNames = ["serviceName", "authority"]
        }
        for name in crossCarrierNames where query.value(name)?.isEmpty == false {
            throw XrayVlessURLImportError.unsupportedQueryParameter(name)
        }
        var settings: [String: Any] = [:]
        for name in settingNames {
            if let value = query.value(name) {
                settings[name] = value
            }
        }
        if carrier == .grpc {
            switch query.optional("mode", default: "") {
            case "", "gun":
                break
            case "multi":
                settings["multiMode"] = true
            case let mode:
                throw XrayVlessURLImportError.unsupportedQueryValue(name: "mode", value: mode, expected: "gun or multi")
            }
        }
        return settings
    }

    private static func verifiedTLS(
        from query: QueryValues,
        defaultServerName: String
    ) throws -> StreamSecurity {
        try rejectRealityOnlyQueryValues(in: query)
        let tls = try tlsParameters(from: query, defaultServerName: defaultServerName)
        if tls.allowInsecure == true {
            throw XrayVlessURLImportError.unsupportedQueryValue(name: "allowInsecure", value: "true", expected: "false")
        }
        return .tls(tls)
    }

    private static func tlsParameters(
        from query: QueryValues,
        defaultServerName: String
    ) throws -> TLSParameters {
        let fingerprint: String
        if let rawFingerprint = query.value("fp") {
            try requireNonEmpty(rawFingerprint, named: "fp")
            fingerprint = rawFingerprint
        } else {
            fingerprint = "chrome"
        }
        let alpn: [String]?
        if let rawALPN = query.value("alpn") {
            let values = rawALPN.split(separator: ",", omittingEmptySubsequences: false)
                .map(String.init)
            guard !rawALPN.isEmpty,
                  !rawALPN.contains(where: \.isWhitespace),
                  values.allSatisfy({ !$0.isEmpty })
            else {
                throw XrayVlessURLImportError.unsupportedQueryValue(
                    name: "alpn",
                    value: rawALPN,
                    expected: "comma-separated values without spaces or empty entries"
                )
            }
            alpn = values
        } else {
            alpn = nil
        }

        let allowInsecure: Bool?
        if let rawAllowInsecure = query.value("allowInsecure") {
            switch rawAllowInsecure.lowercased() {
            case "1", "true":
                allowInsecure = true
            case "0", "false":
                allowInsecure = false
            default:
                throw XrayVlessURLImportError.unsupportedQueryValue(
                    name: "allowInsecure",
                    value: rawAllowInsecure,
                    expected: "0 or 1 or false or true"
                )
            }
        } else {
            allowInsecure = nil
        }

        return TLSParameters(
            serverName: serverName(from: query, defaultServerName: defaultServerName),
            fingerprint: fingerprint,
            alpn: alpn,
            allowInsecure: allowInsecure
        )
    }

    private static func securitySettings(_ security: StreamSecurity) -> [String: Any] {
        var settings: [String: Any] = [:]
        switch security {
        case .none:
            settings["security"] = "none"
        case let .tls(tls):
            var tlsSettings: [String: Any] = [
                "serverName": tls.serverName,
                "fingerprint": tls.fingerprint,
            ]
            if let alpn = tls.alpn {
                tlsSettings["alpn"] = alpn
            }
            if let allowInsecure = tls.allowInsecure {
                tlsSettings["allowInsecure"] = allowInsecure
            }
            settings["security"] = "tls"
            settings["tlsSettings"] = tlsSettings
        case let .reality(reality):
            settings["security"] = "reality"
            settings["realitySettings"] = Self.realitySettings(from: reality)
        }
        return settings
    }

    // Without a name the client presents the server's address, as Xray-core does
    // with an empty `serverName`.
    private static func serverName(from query: QueryValues, defaultServerName: String) -> String {
        let serverName = query.optional("sni", default: "")
        return serverName.isEmpty ? defaultServerName : serverName
    }

    private static func rawRealityParameters(
        from query: QueryValues,
        defaultServerName: String,
        flow: String?
    ) throws -> RealityParameters {
        let mldsa65Verify = query.optional("pqv", default: "")
        return RealityParameters(
            publicKey: try query.required("pbk"),
            fingerprint: try query.required("fp"),
            serverName: serverName(from: query, defaultServerName: defaultServerName),
            shortID: try query.required("sid"),
            spiderX: try spiderX(from: query),
            mldsa65Verify: mldsa65Verify.isEmpty ? nil : mldsa65Verify,
            flow: flow
        )
    }

    private static func xhttpRealityParameters(
        from query: QueryValues,
        defaultServerName: String
    ) throws -> RealityParameters {
        guard let fingerprint = query.value("fp") else {
            throw XrayVlessURLImportError.missingQueryValue("fp")
        }
        try requireNonEmpty(fingerprint, named: "fp")
        let mldsa65Verify = query.optional("pqv", default: "")
        return RealityParameters(
            publicKey: try query.required("pbk"),
            fingerprint: fingerprint,
            serverName: serverName(from: query, defaultServerName: defaultServerName),
            shortID: try query.requiredPresent("sid"),
            spiderX: try spiderX(from: query),
            mldsa65Verify: mldsa65Verify.isEmpty ? nil : mldsa65Verify,
            flow: nil
        )
    }

    // Xray-core refuses a non-empty spiderX that is not an absolute path.
    private static func spiderX(from query: QueryValues) throws -> String {
        let spiderX = query.optional("spx", default: "")
        guard spiderX.isEmpty || spiderX.hasPrefix("/") else {
            throw XrayVlessURLImportError.unsupportedQueryValue(
                name: "spx",
                value: spiderX,
                expected: "empty or a path starting with /"
            )
        }
        return spiderX
    }

    private static func requireNonEmpty(_ value: String, named name: String) throws {
        guard !value.isEmpty else {
            throw XrayVlessURLImportError.unsupportedQueryValue(
                name: name,
                value: value,
                expected: "non-empty"
            )
        }
    }

    private static func realitySettings(from reality: RealityParameters) -> [String: Any] {
        var settings: [String: Any] = [
            "serverName": reality.serverName,
            "fingerprint": reality.fingerprint,
            "publicKey": reality.publicKey,
            "shortId": reality.shortID,
            "spiderX": reality.spiderX,
        ]
        if let mldsa65Verify = reality.mldsa65Verify {
            settings["mldsa65Verify"] = mldsa65Verify
        }
        return settings
    }

    private static func rejectUnsupportedSecurityQueryValues(
        in query: QueryValues
    ) throws {
        for name in ["pcs", "vcn", "ech", "echQuery"] {
            guard query.value(name)?.isEmpty == false else {
                continue
            }
            throw XrayVlessURLImportError.unsupportedQueryParameter(name)
        }
    }

    private static func rejectRealityOnlyQueryValues(in query: QueryValues) throws {
        for name in ["pbk", "sid", "spx", "pqv"] {
            guard query.value(name) != nil else {
                continue
            }
            throw XrayVlessURLImportError.unsupportedQueryParameter(name)
        }
    }

    private static func validateRealityCompatibilityQueryValues(
        in query: QueryValues
    ) throws {
        if let alpn = query.value("alpn"), alpn != "h2" {
            throw XrayVlessURLImportError.unsupportedQueryValue(
                name: "alpn",
                value: alpn,
                expected: "h2 or absent for Reality"
            )
        }
        if query.value("allowInsecure") != nil {
            throw XrayVlessURLImportError.unsupportedQueryParameter("allowInsecure")
        }
    }

    private static func decodeXHTTPExtra(_ rawValue: String) throws -> [String: Any] {
        guard !rawValue.isEmpty else {
            throw XrayVlessURLImportError.invalidXHTTPExtra
        }
        guard rawValue.utf8.count <= maximumXHTTPExtraBytes else {
            throw XrayVlessURLImportError.xhttpExtraTooLarge
        }

        if let object = jsonObject(rawValue) {
            return object
        }
        guard let decoded = rawValue.removingPercentEncoding else {
            throw XrayVlessURLImportError.invalidXHTTPExtra
        }
        guard decoded.utf8.count <= maximumXHTTPExtraBytes else {
            throw XrayVlessURLImportError.xhttpExtraTooLarge
        }
        guard decoded != rawValue, let object = jsonObject(decoded) else {
            throw XrayVlessURLImportError.invalidXHTTPExtra
        }
        return object
    }

    /// Remnawave writes the host's Xray `streamSettings.finalmask` object as a
    /// percent-encoded JSON `fm` value. It is copied verbatim; the core parser
    /// validates the masks when the profile loads.
    private static func decodeFinalMask(_ value: String) throws -> [String: Any] {
        guard let object = jsonObject(value) else {
            throw XrayVlessURLImportError.unsupportedQueryValue(
                name: "fm", value: "<redacted>", expected: "JSON object"
            )
        }
        return object
    }

    private static func jsonObject(_ rawValue: String) -> [String: Any]? {
        guard let data = rawValue.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data),
              let dictionary = object as? [String: Any]
        else {
            return nil
        }
        return dictionary
    }

    private static func require(
        _ value: String,
        named name: String,
        toEqualOneOf expectedValues: [String]
    ) throws {
        guard expectedValues.contains(value) else {
            throw XrayVlessURLImportError.unsupportedQueryValue(
                name: name,
                value: value,
                expected: expectedValues.joined(separator: " or ")
            )
        }
    }

    private static func normalizedVlessURL(from rawURL: String) -> String {
        let trimmedURL = rawURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedURL.isEmpty else {
            return trimmedURL
        }

        if let schemeRange = trimmedURL.range(of: "vless://", options: .caseInsensitive) {
            return Self.firstToken(in: String(trimmedURL[schemeRange.lowerBound...]))
        }

        if let authorityRange = trimmedURL.range(
            of: #"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}@"#,
            options: .regularExpression
        ) {
            return "vless://\(Self.firstToken(in: String(trimmedURL[authorityRange.lowerBound...])))"
        }

        return trimmedURL
    }

    private static func firstToken(in text: String) -> String {
        let token = text.split(whereSeparator: { $0.isWhitespace }).first.map(String.init) ?? text
        return token.trimmingCharacters(in: CharacterSet(charactersIn: "\"',;"))
    }
}

private struct QueryValues {
    private var values: [String: String]
    private var duplicateNames: Set<String>

    init(items: [URLQueryItem]) {
        var collectedValues: [String: String] = [:]
        var collectedDuplicates = Set<String>()
        for item in items {
            let name = item.name.lowercased()
            if collectedValues[name] != nil {
                collectedDuplicates.insert(name)
            }
            collectedValues[name] = item.value ?? ""
        }
        values = collectedValues
        duplicateNames = collectedDuplicates
    }

    func required(_ name: String) throws -> String {
        let key = name.lowercased()
        guard let value = values[key], !value.isEmpty else {
            throw XrayVlessURLImportError.missingQueryValue(name)
        }
        return value
    }

    func requiredPresent(_ name: String) throws -> String {
        let key = name.lowercased()
        guard let value = values[key] else {
            throw XrayVlessURLImportError.missingQueryValue(name)
        }
        return value
    }

    func optional(_ name: String, default defaultValue: String) -> String {
        values[name.lowercased()] ?? defaultValue
    }

    func value(_ name: String) -> String? {
        values[name.lowercased()]
    }

    func rejectDuplicates(_ names: [String]) throws {
        if let name = names.first(where: { duplicateNames.contains($0.lowercased()) }) {
            throw XrayVlessURLImportError.duplicateQueryValue(name)
        }
    }
}
