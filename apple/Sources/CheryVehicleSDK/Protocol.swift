import CommonCrypto
import Foundation
import Security

/// JSON values preserve protocol types (notably numeric durations versus string enums).
public enum JSON: Codable, Equatable, Sendable {
  case object([String: JSON])
  case array([JSON])
  case string(String)
  case number(Double)
  case bool(Bool)
  case null
  public init(from decoder: Decoder) throws {
    let c = try decoder.singleValueContainer()
    if c.decodeNil() {
      self = .null
    } else if let v = try? c.decode(Bool.self) {
      self = .bool(v)
    } else if let v = try? c.decode(String.self) {
      self = .string(v)
    } else if let v = try? c.decode(Double.self) {
      self = .number(v)
    } else if let v = try? c.decode([String: JSON].self) {
      self = .object(v)
    } else {
      self = .array(try c.decode([JSON].self))
    }
  }
  public func encode(to encoder: Encoder) throws {
    var c = encoder.singleValueContainer()
    switch self {
    case .object(let v): try c.encode(v)
    case .array(let v): try c.encode(v)
    case .string(let v): try c.encode(v)
    case .number(let v): try c.encode(v)
    case .bool(let v): try c.encode(v)
    case .null: try c.encodeNil()
    }
  }
  public subscript(_ key: String) -> JSON {
    if case .object(let v) = self { return v[key] ?? .null }
    return .null
  }
  public var text: String {
    switch self {
    case .string(let v): return v
    case .null: return ""
    default: return (try? compact()) ?? ""
    }
  }
  public var object: [String: JSON]? {
    if case .object(let v) = self { return v }
    return nil
  }
  public var array: [JSON]? {
    if case .array(let v) = self { return v }
    return nil
  }
  public func compact() throws -> String {
    let e = JSONEncoder()
    e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    return String(decoding: try e.encode(self), as: UTF8.self)
  }
  public static func parse(_ text: String) throws -> JSON {
    try JSONDecoder().decode(JSON.self, from: Data(text.utf8))
  }
}
public enum CheryError: Error, CustomStringConvertible {
  case invalidInput, authentication, protocolError, transport
  case http(Int)
  case business(String)
  case unsupported, busy
  case uncertain(CommandTicket)
  case timeout(CommandTicket)
  public var description: String {
    switch self {
    case .invalidInput: return "Invalid input"
    case .authentication: return "Authentication required"
    case .protocolError: return "Unexpected protocol response"
    case .transport: return "Network request failed"
    case .http(let code): return "HTTP status \(code)"
    case .business(let code): return "Business status \(code)"
    case .unsupported: return "Unsupported feature or platform"
    case .busy: return "Client operation already in progress"
    case .uncertain(let ticket):
      return ticket.seq.isEmpty
        ? "Command outcome uncertain; server sequence unavailable, verify vehicle state before retrying"
        : "Command outcome uncertain; query the ticket, do not resubmit"
    case .timeout: return "Receipt deadline reached; query the same ticket later"
    }
  }
}
public struct Config: Codable, Sendable {
  public var app_version, app_version_code, auth_base, bff_base, ntsp_base, brand,
    app_body_key_base64, ntsp_app_secret: String
  public static func bundled() throws -> Config {
    try JSONDecoder().decode(
      Config.self,
      from: Data(
        contentsOf: Bundle.module.url(forResource: "protocol_defaults", withExtension: "json")!))
  }
}
public struct Session: Codable, Sendable, CustomStringConvertible {
  public var phone = "", device_id = UUID().uuidString
  public var app: [String: JSON] = [:], sdk: [String: JSON] = [:]
  public init() {}
  public func sanitized() -> Session {
    var s = self
    s.app = app.filter {
      ["accessToken", "refreshToken", "expireAt", "refreshExpireAt"].contains($0.key)
    }
    s.sdk = sdk.filter {
      [
        "sdk_token", "sdk_token_expire", "sdk_refresh_token", "sdk_refresh_token_expire", "userId",
        "dtspUserId", "stspUserId", "appSecret",
      ].contains($0.key)
    }
    return s
  }
  public var description: String { "Session(<redacted>)" }
}
public struct CommandTicket: Codable, Sendable, Equatable {
  public let vin: String, seq: String, action: String
  public let accepted: Bool
  public let platform: Int
  public init(vin: String, seq: String, action: String, accepted: Bool = true, platform: Int = 0) {
    self.vin = vin
    self.seq = seq
    self.action = action
    self.accepted = accepted
    self.platform = platform
  }
  private enum CodingKeys: String, CodingKey { case vin, seq, action, accepted, platform }
  public init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    vin = try c.decode(String.self, forKey: .vin)
    seq = try c.decode(String.self, forKey: .seq)
    action = try c.decode(String.self, forKey: .action)
    accepted = try c.decodeIfPresent(Bool.self, forKey: .accepted) ?? true
    platform = try c.decodeIfPresent(Int.self, forKey: .platform) ?? 0
  }
}
public struct CommandResult: Sendable, Equatable {
  public let status: String, result: String
  public let resultTime: String
  public var resultCode: String { result }
  public let reasons: [JSON]
  public let message: String
  public init(_ status: String, _ result: String = "", reasons: [JSON] = [], message: String = "", resultTime: String = "") {
    self.resultTime = resultTime
    self.message = message
    self.status = status
    self.result = result
    self.reasons = reasons
  }
  public static func parse(_ body: JSON, ticket: CommandTicket) -> CommandResult {
    let content = body["content"]
    let data = content["data"]
    guard content.object != nil, content["serviceType"].text != "5A02", data.object != nil,
      data["seq"].text == ticket.seq,
      content["vin"].text.isEmpty || content["vin"].text == ticket.vin
    else { return CommandResult("pending") }
    let r = data["result"].text
    if ["1", "3", "4", "6"].contains(r) {
      return CommandResult("failed", r, reasons: data["reason"].array ?? [])
    }
    if r == "5" || (r == "2" && data["hasAsy"].text != "1") { return CommandResult("success", r) }
    return CommandResult(r == "2" ? "intermediate" : "pending", r)
  }
}
public enum ProtocolCrypto {
  static func bytes(_ n: Int) throws -> Data {
    var b = Data(count: n)
    let status = b.withUnsafeMutableBytes {
      SecRandomCopyBytes(kSecRandomDefault, n, $0.baseAddress!)
    }
    guard status == errSecSuccess else { throw CheryError.protocolError }
    return b
  }
  public static func aes(_ text: String, key: Data, iv: Data) throws -> Data {
    guard [16, 24, 32].contains(key.count), iv.count == 16 else { throw CheryError.invalidInput }
    let input = Data(text.utf8)
    var out = Data(count: input.count + 16)
    var count = 0
    let capacity = out.count
    let status = out.withUnsafeMutableBytes { o in
      input.withUnsafeBytes { i in
        key.withUnsafeBytes { k in
          iv.withUnsafeBytes { v in
            CCCrypt(
              CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES),
              CCOptions(kCCOptionPKCS7Padding), k.baseAddress, key.count, v.baseAddress,
              i.baseAddress, input.count, o.baseAddress, capacity, &count)
          }
        }
      }
    }
    guard status == kCCSuccess else { throw CheryError.protocolError }
    out.count = count
    return out
  }
  public static func appEncrypt(_ text: String, key: Data, iv: Data? = nil) throws -> String {
    let v = try iv ?? bytes(16)
    return (v + (try aes(text, key: key, iv: v))).base64EncodedString().replacingOccurrences(
      of: "+", with: "-")
  }
  public static func password(_ text: String, random: String, iv: String) throws -> String {
    try aes(text + "|" + random, key: Data(random.utf8), iv: Data(iv.utf8)).base64EncodedString()
  }
  public static func canonical(_ body: [String: JSON]) throws -> String {
    try body.keys.sorted().map { key in
      let value = body[key]!
      switch value {
      case .object(let v): return key + "=" + (try canonical(v)) + "&"
      case .array(let v):
        var out = key + "="
        for item in v {
          if case .object(let d) = item {
            out += try canonical(d)
            if out.hasSuffix("&") { out.removeLast() }
          } else {
            if case .array = item { throw CheryError.invalidInput }
            out += item == .null ? "null" : item.text
          }
        }
        return out + "&"
      default: return key + "=" + (value == .null ? "null" : value.text) + "&"
      }
    }.joined()
  }
  public static func sign(
    _ body: [String: JSON], secret: String, nonce: String, timestamp: String,
    brand: String = "chery"
  ) throws -> String {
    let message =
      try canonical(body) + "secretKey=" + secret + "&nonce=" + nonce + "&timestamp=" + timestamp
      + "&x-App-Id=" + brand
    let key = Data(secret.utf8)
    let input = Data(message.utf8)
    var out = Data(count: 32)
    out.withUnsafeMutableBytes { o in
      key.withUnsafeBytes { k in
        input.withUnsafeBytes { i in
          CCHmac(
            CCHmacAlgorithm(kCCHmacAlgSHA256), k.baseAddress, key.count, i.baseAddress, input.count,
            o.baseAddress)
        }
      }
    }
    return out.base64EncodedString().uppercased()
  }
}
