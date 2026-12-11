import Foundation
import CommonCrypto
import Security

/// Server business status from the Jetour NTSP state service.
public struct JetourNTSPError: Error, Sendable, CustomStringConvertible {
  public let code: String
  public let serverMessage: String
  public var description: String { "Jetour NTSP business error" }
}

/// Jetour STSP profile supplied by the user. Uses the bundled public profile
/// with explicit Jetour channel headers; does not claim recovery of a different official iOS key.
/// Account login is provided by JetourAccountClient.
public actor JetourSTSPClient {
  private let configuration: JSON
  private let transport: any HTTPTransport
  private let timeout: TimeInterval
  private var token: String
  private var device: String
  private var authenticated: JSON = .null
  private var discovered: [JSON] = []
  private var active = false
  private var pcodeToken: String
  private var statePaths: [String: String] = [:]

  public init(sdkToken: String, deviceId: String,
              transport: any HTTPTransport = URLSessionTransport(), timeout: TimeInterval = 20,
              configuration: JSON? = nil, pcodeToken: String = "") throws {
    guard (pcodeToken.isEmpty || Self.validCredential(pcodeToken, 4096)), Self.validCredential(sdkToken), Self.validCredential(deviceId), timeout.isFinite, timeout > 0, timeout <= 120 else { throw CheryError.invalidInput }
    let config = try configuration ?? STSP.settings()
    guard config["base_url"] == .string("https://jetour.mychery.com:86"),
          Self.validCredential(config["app_id"].text), Self.validCredential(config["app_secret"].text) else { throw CheryError.invalidInput }
    _ = try STSP.publicKey(config)
    self.configuration = config; self.transport = transport; self.timeout = timeout
    self.token = sdkToken; self.device = deviceId; self.pcodeToken = pcodeToken
  }
  /// Sets the login response pwdToken (BFG JWT) sent as the pcode_token header on controls.
  public func setControlCredential(_ value: String) throws {
    try begin(); defer { active = false }
    guard value.isEmpty || Self.validCredential(value, 4096) else { throw CheryError.invalidInput }
    pcodeToken = value
  }

  /// Replacing either credential retires both authentication and discovery caches.
  public func updateCredentials(sdkToken: String, deviceId: String) throws {
    try begin(); defer { active = false }
    guard Self.validCredential(sdkToken), Self.validCredential(deviceId) else { throw CheryError.invalidInput }
    if token != sdkToken || device != deviceId { pcodeToken = "" }
    token = sdkToken; device = deviceId; authenticated = .null; discovered = []; statePaths = [:]
  }

  /// Does not expose session AES material. Construction itself never sends this request.
  public func sdkAuth() async throws -> JSON {
    try begin(); defer { active = false }
    try await ensureAuthentication()
    return .object(["userId": authenticated["userId"]])
  }

  /// Native discovery merges both bound and granted lists; source labels are not permissions.
  public func vehicles() async throws -> [JSON] {
    try begin(); defer { active = false }
    return try await fetchVehicles()
  }

  /// ev=nil: auto-select (fuel first, EV fallback, cached per VIN); true=EV; false=fuel.
  public func state(vin: String, ev: Bool? = nil) async throws -> JSON {
    try begin(); defer { active = false }
    let vehicle = try await requireVehicle(vin)
    if try Self.isNTSP(vehicle) { return try await ntspState(vin: vin) }
    let paths: [String]
    if let forced = ev { paths = [forced ? Self.stateEVPath : Self.statePath] }
    else if let cached = statePaths[vin] { paths = [cached, cached == Self.statePath ? Self.stateEVPath : Self.statePath] }
    else { paths = [Self.statePath, Self.stateEVPath] }
    var empty: JSON? = nil
    var raw: JSON = .null
    for path in paths {
      let value = try await request(path, body: .object(["userId": authenticated["userId"], "vin": .string(vin)]), key: sessionKey())
      if let supplied = value.object?["vin"], supplied != .string(vin) { throw CheryError.protocolError }
      if ev == nil && !Self.stateHasData(value) { statePaths.removeValue(forKey: vin); empty = value; continue }
      raw = value
      if ev == nil { statePaths[vin] = path }
      break
    }
    if raw == .null { raw = empty ?? .null }
    return try Self.normalizeState(raw, vin: vin)
  }

  public func permissions(vin: String) async throws -> JSON {
    try begin(); defer { active = false }
    try await requireSTSPVehicle(vin)
    let result = try await request(Self.permissionsPath,
      body: .object(["userId": authenticated["userId"], "vin": .string(vin)]), key: sessionKey())
    guard result.object != nil, result["vin"] == .null || result["vin"] == .string(vin) else { throw CheryError.protocolError }
    return result
  }

  public static func fromSession(_ session: JSON, transport: any HTTPTransport = URLSessionTransport(),
                                 configuration: JSON? = nil) throws -> JetourSTSPClient {
    guard session["version"] == .number(1), session["provider"] == .string("jetour") else { throw CheryError.invalidInput }
    let pwd = session["pwd_token"].text.isEmpty ? session["pcode_token"].text : session["pwd_token"].text
    return try JetourSTSPClient(sdkToken: session["sdk_token"].text, deviceId: session["device_id"].text,
                               transport: transport, configuration: configuration, pcodeToken: pwd)
  }

  public func scenes(vin: String) async throws -> JSON {
    try begin(); defer { active = false }
    try await requireSTSPVehicle(vin)
    let result = try await request(Self.scenesPath, body: .object(["userId": authenticated["userId"],
      "vin": .string(vin)]), key: sessionKey())
    guard result["vin"] == .null || result["vin"] == .string(vin) else { throw CheryError.protocolError }; return result
  }

  public func submitControl(vin: String, action: String, parameters: [String: JSON],
                            modelCode: String, pcode: String = "",
                            beforeSubmit: (@Sendable (CommandTicket) async throws -> Void)? = nil) async throws -> CommandTicket {
    let body = try STSP.control(action, params: parameters)
    guard let command = body["command"] else { throw CheryError.invalidInput }
    return try await submitCommand(vin: vin, command: command, modelCode: modelCode, pcode: pcode,
                                   action: action, beforeSubmit: beforeSubmit)
  }

  public func submitFeature(vin: String, feature: String, parameters: [String: JSON] = [:],
                            modelCode: String, pcode: String = "",
                            beforeSubmit: (@Sendable (CommandTicket) async throws -> Void)? = nil) async throws -> CommandTicket {
    return try await submitCommand(vin: vin, command: STSPFeatures.command(feature, parameters: parameters),
                                   modelCode: modelCode, pcode: pcode, action: feature, beforeSubmit: beforeSubmit)
  }

  public func submitCommand(vin: String, command: JSON, modelCode: String, pcode: String = "", action: String = "command",
                            beforeSubmit: (@Sendable (CommandTicket) async throws -> Void)? = nil) async throws -> CommandTicket {
    try Self.checkVIN(vin)
    guard Self.validCredential(action) else { throw CheryError.invalidInput }
    let outer = try STSP.rawBody(command, modelCode: modelCode, pcode: pcode)
    try begin(); defer { active = false }
    try await requireSTSPVehicle(vin)
    let pending = CommandTicket(vin: vin, seq: "", action: "jetour:" + action, accepted: false, platform: 2)
    var body = outer
    body["vin"] = .string(vin); body["userId"] = authenticated["userId"]
    let wire = try Self.wire(path: Self.controlPath, body: .object(body), configuration: configuration, key: sessionKey())
    if let beforeSubmit { try await beforeSubmit(pending) }
    do {
      let result = try await request(Self.controlPath, body: .object(body), key: sessionKey(), preparedWire: wire)
      let sendId = try STSP.sendId(result, ticket: pending)
      return CommandTicket(vin: vin, seq: sendId, action: pending.action, platform: 2)
    } catch let error as STSPError { throw error }
      catch { throw CheryError.uncertain(pending) }
  }

  public func commandResult(_ ticket: CommandTicket) async throws -> CommandResult {
    try begin(); defer { active = false }
    return try await receipt(ticket)
  }
  private func receipt(_ ticket: CommandTicket) async throws -> CommandResult {
    guard ticket.platform == 2, ticket.action.hasPrefix("jetour:"), Self.validCredential(ticket.seq), ticket.seq != "0" else { throw CheryError.invalidInput }
    try await requireSTSPVehicle(ticket.vin)
    let value = try await request(Self.resultPath, body: .object(["userId": authenticated["userId"],
      "vin": .string(ticket.vin), "sendId": .string(ticket.seq)]), key: sessionKey())
    guard case .string(let status) = value["status"], !status.isEmpty else { throw CheryError.protocolError }
    return try STSP.result(value, ticket: ticket)
  }
  public func waitForCommand(_ ticket: CommandTicket, timeout: TimeInterval = 50, interval: TimeInterval = 3) async throws -> CommandResult {
    guard timeout.isFinite, interval.isFinite, timeout > 0, timeout <= 600, interval > 0, interval <= 60 else { throw CheryError.invalidInput }
    try begin(); defer { active = false }
    let deadline = ProcessInfo.processInfo.systemUptime + timeout
    while ProcessInfo.processInfo.systemUptime < deadline {
      try Task.checkCancellation()
      let result = try await receipt(ticket)
      let remaining = deadline - ProcessInfo.processInfo.systemUptime
      guard remaining > 0 else { throw CheryError.timeout(ticket) }
      if result.status == "success" || result.status == "failed" { return result }
      try await Task.sleep(nanoseconds: UInt64(min(interval, remaining) * 1_000_000_000))
    }
    throw CheryError.timeout(ticket)
  }

  private static let scenesPath = "/app-vehicle/v1/appVehicle/getSceneControlTask"
  private static let controlPath = "/app-vehicle/v1/appVehicle/remoteControl"
  private static let resultPath = "/app-vehicle/v1/appVehicle/remote/result"
  private static let authPath = "/app-vehicle/v1/appKey/sdkAuth"
  private static let listPath = "/app-btkey/v1/btKey/queryBindList"
  private static let statePath = "/app-vehicle/v2/appVehicle/queryVehStatus"
  private static let stateEVPath = "/app-vehicle/v2/appVehicle/queryVehStatusEV"
  private static let permissionsPath = "/app-vehicle/v1/appVehicle/getVehFuns"
  private static let stateSignals: Set<String> = ["vehStatus","mileage","drivMileage","fuelLevel","soc",
    "batteryCapacity","electricEnduranceMileage","electricitySurplus","lfbfDoor","rhbfDoor","lrbfDoor","rrbfDoor",
    "doorLock","lockParameter","fortification","airCondSwitch","batteryVoltage"]
  private static func stateHasData(_ raw: JSON) -> Bool {
    guard raw.object != nil else { return false }
    return stateSignals.contains { key in
      switch raw[key] {
      case .string(let value): return !value.isEmpty && value != "0xFFFF"
      case .bool: return true
      case .number(let value): return value.isFinite
      default: return false
      }
    }
  }
  private func begin() throws { guard !active else { throw CheryError.busy }; active = true }
  private static func validCredential(_ value: String, _ max: Int = 8192) -> Bool {
    !value.isEmpty && value.utf8.count <= max && !value.unicodeScalars.contains(where: { $0.value < 33 || $0.value == 127 })
  }
  private static func checkVIN(_ value: String) throws {
    guard value.utf8.count == 17, value.range(of: "^[A-HJ-NPR-Z0-9]{17}$", options: .regularExpression) != nil else { throw CheryError.invalidInput }
  }
  private static func md5(_ text: String) -> String {
    let bytes = Data(text.utf8); var digest = [UInt8](repeating: 0,count:16)
    _ = bytes.withUnsafeBytes { CC_MD5($0.baseAddress,CC_LONG(bytes.count),&digest) }
    return digest.map { String(format: "%02x",$0) }.joined()
  }
  private func sessionKey() throws -> Data {
    guard case .string(let value) = authenticated["aesKey"], !value.isEmpty else { throw CheryError.authentication }
    return STSP.aesKey(value)
  }
  private func ensureAuthentication() async throws {
    if authenticated.object != nil { return }
    let result = try await request(Self.authPath, body: .object([
      "userId": .string(""), "phoneSn": .string(Self.md5(device)), "osType": .string("ANDROID"),
      "osVersion": .string("33"), "deviceToken": .string("")]), key: nil)
    guard var fields = result.object,
          case .string(let aes) = result["aesKey"], Self.validCredential(aes) else { throw CheryError.protocolError }
    fields["userId"] = .string(try Self.normalizeUserID(result["userId"]))
    authenticated = .object(fields)
  }
  private func fetchVehicles() async throws -> [JSON] {
    discovered = []
    try await ensureAuthentication()
    let raw = try await request(Self.listPath,
      body: .object(["brandCode": .string("JETOUR"), "userId": authenticated["userId"]]), key: sessionKey())
    let merged = try Self.mergeVehicles(raw)
    discovered = merged
    return merged
  }

  private func requireVehicle(_ vin: String) async throws -> JSON {
    try Self.checkVIN(vin)
    guard let row = try await fetchVehicles().first(where: { $0["vin"] == .string(vin) }) else { throw CheryError.authentication }
    return row
  }
  private func requireSTSPVehicle(_ vin: String) async throws {
    let vehicle = try await requireVehicle(vin)
    guard try !Self.isNTSP(vehicle) else { throw CheryError.unsupported }
  }
  private static func isNTSP(_ vehicle: JSON) throws -> Bool {
    switch vehicle["platform"] {
    case .string("0"), .number(0): return true
    case .null, .string("2"), .number(2): return false
    default: throw CheryError.unsupported
    }
  }
  private func ntspState(vin: String) async throws -> JSON {
    let profile = configuration["jetour_ntsp"]
    guard profile.object != nil, case .string(let base) = profile["base_url"],
          let url = URLComponents(string: base), url.scheme == "https", !(url.host ?? "").isEmpty,
          url.user == nil, url.password == nil, url.query == nil, url.fragment == nil,
          url.path.isEmpty || url.path == "/", profile["brand"] == .string("jetour"),
          case .string(let secret) = profile["app_secret"], Self.validCredential(secret),
          let endpoint = URL(string: base.trimmingCharacters(in: CharacterSet(charactersIn: "/")) + "/asd/v1/rt/data")
    else { throw CheryError.invalidInput }
    let body: [String: JSON] = ["vin": .string(vin)]
    let stamp = String(Int64(Date().timeIntervalSince1970 * 1000))
    let nonce = UUID().uuidString.replacingOccurrences(of: "-", with: "")
    let headers = ["Content-Type":"application/json", "userId":authenticated["userId"].text,
      "Authorization":token, "x-App-Id":"jetour", "x-App-Sys":"Android", "x-App-Sys-Version":"33",
      "x-Mobile-Model":"CheryVehicleSDK", "timestamp":stamp, "nonce":nonce,
      "sign":try ProtocolCrypto.sign(body, secret:secret, nonce:nonce, timestamp:stamp, brand:"jetour")]
    let response = try await transport.request(method:"POST", url:endpoint, headers:headers,
      body:JSON.object(body).compact(), timeout:timeout)
    if response.status == 401 { authenticated = .null; discovered = []; throw CheryError.authentication }
    guard (200...299).contains(response.status) else { throw CheryError.http(response.status) }
    guard response.body.utf8.count <= 1_048_576, let envelope = try? JSON.parse(response.body), envelope.object != nil else { throw CheryError.protocolError }
    guard envelope["code"].text == "000000" else {
      let message = ["message","msg","description"].compactMap { field -> String? in
        guard case .string(let text) = envelope[field], !text.isEmpty else { return nil }; return text
      }.first ?? ""
      throw JetourNTSPError(code:envelope["code"].text, serverMessage:message)
    }
    let result: JSON
    if case .string(let text) = envelope["body"] {
      guard let parsed = try? JSON.parse(text) else { throw CheryError.protocolError }; result = parsed
    } else { result = envelope["body"] }
    guard result.object != nil, result["vin"] == .string(vin) else { throw CheryError.protocolError }
    return result
  }

  static func mergeVehicles(_ raw: JSON) throws -> [JSON] {
    guard let object = raw.object, object["bindDtos"] != nil || object["grantDtos"] != nil else { throw CheryError.protocolError }
    var rows: [String: [String: JSON]] = [:], order: [String] = []
    for (field, source) in [("bindDtos","bound"),("grantDtos","granted")] {
      var groupVINs = Set<String>()
      let entries: [JSON]
      if raw[field] == .null { entries = [] }
      else { guard let array = raw[field].array, array.count <= 4096 else { throw CheryError.protocolError }; entries = array }
      for item in entries {
        guard var row = item.object, case .string(let vin) = row["vin"] else { throw CheryError.protocolError }
        do { try checkVIN(vin) } catch { throw CheryError.protocolError }
        guard groupVINs.insert(vin).inserted else { throw CheryError.protocolError }
        if var saved = rows[vin] {
          var sources = saved["jetourListSources"]?.array ?? []
          if !sources.contains(.string(source)) { sources.append(.string(source)) }
          saved["jetourListSources"] = .array(sources); rows[vin] = saved
        } else {
          row["jetourListSources"] = .array([.string(source)]); rows[vin] = row; order.append(vin)
        }
      }
    }
    return order.compactMap { rows[$0].map(JSON.object) }
  }

  /// Jetour-specific boolean lockParameter contract; never applies Chery doorLock enums.
  static func normalizeState(_ raw: JSON, vin: String) throws -> JSON {
    // 非 EV 车况响应不带 vin；只在服务端明确返回 vin 时核对。
    guard var value = raw.object, (value["vin"] == nil || value["vin"] == .string(vin)) else { throw CheryError.protocolError }
    if let original = value["doorLock"] { value["stspRawDoorLock"] = original }
    switch raw["lockParameter"] {
    case .bool(true): value["doorLock"] = .string("0")
    case .bool(false): value["doorLock"] = .string("1")
    default:
      let fort = raw["fortification"].text
      if fort == "0" || fort == "1" {
        value["stspRawFortification"] = raw["fortification"]
        value["doorLock"] = .string(fort)
      } else { value["doorLock"] = .string("0xFFFF") }
    }
    for (source,target) in [("lfbfDoor","frontLeftDoor"),("rhbfDoor","frontRightDoor"),
      ("lrbfDoor","backLeftDoor"),("rrbfDoor","backRightDoor")] {
      switch raw[source] {
      case .number(let n) where n == 0 || n == 1: value[target] = .number(n)
      case .string(let s) where s == "0" || s == "1": value[target] = .string(s)
      default: value[target] = .string("0xFFFF")
      }
    }
    for (source,target) in [("soc","electricitySurplus"),("electricEnduranceMileage","electricitymileage"),
      ("latitude","lat"),("longitude","lon")] {
      if let item = value[source] { value[target] = item }
    }
    if let trunk = value["trunkDoor"] {
      value["stspRawTrunkDoor"] = trunk
      switch trunk {
      case .string("0"), .number(0), .string("2"), .number(2): value["trunkDoor"] = .string("0")
      case .string("1"), .number(1): value["trunkDoor"] = .string("1")
      default: value["trunkDoor"] = .string("0xFFFF")
      }
    }
    value.removeValue(forKey: "latitude"); value.removeValue(forKey: "longitude")
    return .object(value)
  }

  private func request(_ path: String, body: JSON, key: Data?, preparedWire: JSON? = nil) async throws -> JSON {
    guard [Self.authPath,Self.listPath,Self.statePath,Self.stateEVPath,Self.permissionsPath,Self.scenesPath,Self.controlPath,Self.resultPath].contains(path), path != Self.controlPath || key != nil else { throw CheryError.unsupported }
    let wire = try preparedWire ?? Self.wire(path: path,body: body,configuration: configuration,key: key)
    var headers = ["Content-Type":"application/json; charset=utf-8", "User-Agent":"okhttp/4.12.0",
        "Access_token":token,"tenantId":"jetour","channelCode":"jetour","channel_code":"jetour","X-BIZ-BRAND":"jetour"]
    if path == Self.controlPath && !pcodeToken.isEmpty { headers["pcode_token"] = pcodeToken }
    let response = try await transport.request(method: "POST",url: URL(string: configuration["base_url"].text + path)!,
      headers: headers, body: try wire.compact(),timeout:timeout)
    if response.status == 401 { authenticated = .null; discovered = []; throw CheryError.authentication }
    guard (200...299).contains(response.status) else { throw CheryError.http(response.status) }
    guard response.body.utf8.count <= 2_000_000 else { throw CheryError.protocolError }
    let envelope = try JSON.parse(response.body)
    guard envelope.object != nil, envelope["status"] == .string("SUCCEED"), envelope["errorCode"].text == "200" else {
      throw STSPError(code:envelope["errorCode"].text,serverMessage:envelope["errorMessage"].text,extMessage:envelope["extMessage"].text)
    }
    if envelope["apiCode"] != .null {
      guard case .string(let code) = envelope["apiCode"], [path,"/jetour.mychery.com:86"+path].contains(code) else { throw CheryError.protocolError }
    }
    guard case .string(let encoded) = envelope["body"], let raw = STSP.base64(encoded), !raw.isEmpty,
          raw.count <= 1_048_576 else { throw CheryError.protocolError }
    let result: JSON
    if let key {
      let clear = try STSP.aes(raw,key:key,encrypt:false)
      guard let text = String(data:clear,encoding:.utf8) else { throw CheryError.protocolError }
      result = try JSON.parse(text)
    } else { result = try Self.recoverAuthentication(raw,configuration:configuration) }
    guard let fields = result.object else { throw CheryError.protocolError }
    if key != nil, fields["userId"] != nil {
      guard try Self.normalizeUserID(result["userId"]) == authenticated["userId"].text else { throw CheryError.protocolError }
    }
    return result
  }

  static func normalizeUserID(_ value: JSON) throws -> String {
    switch value {
    case .string(let text):
      guard !text.isEmpty, text.utf8.count <= 128, text.unicodeScalars.allSatisfy({ (33...126).contains($0.value) }) else { throw CheryError.protocolError }
      return text
    case .number(let n):
      guard n.isFinite, n >= 0, n <= 9_007_199_254_740_991, n.rounded() == n else { throw CheryError.protocolError }
      return String(format:"%.0f",locale:Locale(identifier:"en_US_POSIX"),n)
    default: throw CheryError.protocolError
    }
  }

  static func signature(_ fields: [String: String], secret: String) -> String {
    let canonical = fields.keys.sorted().map { $0 + "=" + fields[$0]!.trimmingCharacters(in:.whitespacesAndNewlines) + "&" }.joined() + "secretKey=" + secret
    let data = Data(canonical.utf8); var digest = [UInt8](repeating:0,count:32)
    _ = data.withUnsafeBytes { CC_SHA256($0.baseAddress,CC_LONG(data.count),&digest) }
    return Data(digest).base64EncodedString().uppercased()
  }
  private static func wire(path: String, body: JSON, configuration: JSON, key: Data?) throws -> JSON {
    let plain = try body.compact(), app = configuration["app_id"].text
    var nonce = [UInt8](repeating:0,count:16)
    guard SecRandomCopyBytes(kSecRandomDefault,nonce.count,&nonce) == errSecSuccess else { throw CheryError.protocolError }
    let clock = DateFormatter(); clock.locale = Locale(identifier:"en_US_POSIX"); clock.dateFormat = "yyyyMMddHHmmss"
    let fields: [String:String] = ["apiCode":path,"appId":app,"body":plain,
      "randomstr":nonce.map { String(format:"%02x",$0) }.joined(),
      "transationid":app + clock.string(from:Date()) + String(format:"%08d",locale:Locale(identifier:"en_US_POSIX"),Int.random(in:0..<100_000_000)),
      "timestamp":String(Int64(Date().timeIntervalSince1970 * 1000))]
    var output = fields.mapValues(JSON.string)
    output["sign"] = .string(signature(fields,secret:configuration["app_secret"].text))
    output["body"] = .string(try key.map { try STSP.aes(Data(plain.utf8),key:$0,encrypt:true).base64EncodedString() } ?? STSP.rsa(plain,config:configuration))
    return .object(output)
  }

  /// Strict type-1 recovery: bounded complete blocks, canonical representative, >=8 FF bytes.
  static func recoverAuthentication(_ raw: Data, configuration: JSON) throws -> JSON {
    guard !raw.isEmpty, raw.count <= 1_048_576, raw.count % 256 == 0 else { throw CheryError.protocolError }
    let publicKey = try STSP.publicKey(configuration)
    guard let external = SecKeyCopyExternalRepresentation(publicKey,nil) as Data? else { throw CheryError.protocolError }
    let modulus = try rsaModulus(external)
    var output = Data()
    for offset in stride(from:0,to:raw.count,by:256) {
      let chunk = raw.subdata(in:offset..<offset+256)
      guard chunk.lexicographicallyPrecedes(modulus),
            let transformed = SecKeyCreateEncryptedData(publicKey,.rsaEncryptionRaw,chunk as CFData,nil) as Data? else { throw CheryError.protocolError }
      let block = [UInt8](transformed)
      guard block.count == 256, block[0] == 0, block[1] == 1,
            let end = block[2...].firstIndex(of:0), end >= 10,
            block[2..<end].allSatisfy({ $0 == 255 }) else { throw CheryError.protocolError }
      output.append(contentsOf:block[(end+1)...])
    }
    guard let text = String(data:output,encoding:.utf8) else { throw CheryError.protocolError }
    return try JSON.parse(text)
  }
  private static func rsaModulus(_ der: Data) throws -> Data {
    let bytes = [UInt8](der); var i = 0
    func field(_ expected: UInt8, limit: Int) throws -> [UInt8] {
      guard i + 2 <= limit, bytes[i] == expected else { throw CheryError.protocolError }; i += 1
      var size = Int(bytes[i]); i += 1
      if size >= 128 {
        let width = size & 127; guard (1...2).contains(width), i + width <= limit else { throw CheryError.protocolError }
        size = 0; for _ in 0..<width { size = size << 8 | Int(bytes[i]); i += 1 }
      }
      guard size <= limit - i else { throw CheryError.protocolError }
      return Array(bytes[i..<i+size])
    }
    let sequence = try field(0x30,limit:bytes.count)
    guard i + sequence.count == bytes.count else { throw CheryError.protocolError }
    let number = try field(0x02,limit:bytes.count)
    let modulus = number.count == 257 && number[0] == 0 ? Array(number.dropFirst()) : number
    guard modulus.count == 256 else { throw CheryError.protocolError }
    return Data(modulus)
  }
}
