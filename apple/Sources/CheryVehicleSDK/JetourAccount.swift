import Foundation

/// Account credentials are returned explicitly for encrypted host storage.
public actor JetourAccountClient {
  private let deviceId: String
  private let transport: any HTTPTransport
  private let timeout: TimeInterval
  private var active = false

  public init(deviceId: String, transport: any HTTPTransport = URLSessionTransport(), timeout: TimeInterval = 20) throws {
    guard !deviceId.isEmpty, deviceId.utf8.count <= 256,
      !deviceId.unicodeScalars.contains(where: { $0.value < 33 || $0.value == 127 }),
      timeout.isFinite, timeout > 0, timeout <= 120 else { throw CheryError.invalidInput }
    self.deviceId = deviceId
    self.transport = transport
    self.timeout = timeout
  }
  private func begin() throws {
    guard !active else { throw CheryError.busy }
    active = true
  }
  private static func phone(_ value: String) throws {
    guard value.range(of: "^1[3-9][0-9]{9}$", options: .regularExpression) != nil else { throw CheryError.invalidInput }
  }
  private func post(_ path: String, body: JSON) async throws -> JSON {
    var headers = ["Content-Type": "application/json; charset=UTF-8", "User-Agent": "okhttp/4.12.0",
      "agent": "android", "request-channel": "app", "appVersion": "3.2.92", "appVersionCode": "30292"]
    if path != "/api/v1/common/mobile/sms" {
      headers.merge(["tenantId": "jetour", "channelCode": "jetour", "X-BIZ-BRAND": "jetour"]) { _, new in new }
    }
    let response = try await transport.request(method: "POST",
      url: URL(string: "https://uaa-consumer.jetour.com.cn" + path)!, headers: headers,
      body: try body.compact(), timeout: timeout)
    guard response.status == 200 else { throw CheryError.http(response.status) }
    guard response.body.utf8.count <= 1_048_576 else { throw CheryError.protocolError }
    let value = try JSON.parse(response.body)
    guard value.object != nil else { throw CheryError.protocolError }
    guard ["200", "SUCCEED"].contains(value["status"].text) else {
      throw STSPError(code: value["error"].text.isEmpty ? value["status"].text : value["error"].text,
        serverMessage: value["message"].text, extMessage: value["msg"].text)
    }
    return value
  }
  public func sendSMS(phone: String, slideVerifyParam: JSON = .null) async throws {
    try Self.phone(phone)
    guard slideVerifyParam == .null || slideVerifyParam.object != nil
      || { if case .string = slideVerifyParam { return true }; return false }() else { throw CheryError.invalidInput }
    try begin(); defer { active = false }
    _ = try await post("/api/v1/common/mobile/sms", body: .object([
      "mobile": .string(phone), "template": .string("register_verification_code"),
      "slideVerifyParam": slideVerifyParam, "version": .string("3.2.92")]))
  }
  private func session(_ response: JSON) throws -> JSON {
    let sdk = response["data"]["externalToken"]["sdkToken"].text
    let access = response["data"]["accessToken"].text
    guard !sdk.isEmpty, !access.isEmpty, sdk.utf8.count <= 8192, access.utf8.count <= 8192,
      !(sdk + access).unicodeScalars.contains(where: { $0.value < 33 || $0.value == 127 }) else { throw CheryError.protocolError }
    var pwd = response["data"]["pwdToken"].text
    if pwd.isEmpty { pwd = response["data"]["pcodeToken"].text }
    if pwd.isEmpty { pwd = response["data"]["externalToken"]["pwdToken"].text }
    if pwd.isEmpty || pwd.utf8.count > 4096 || pwd.unicodeScalars.contains(where: { $0.value < 33 || $0.value == 127 }) { pwd = "" }
    return .object(["version": .number(1), "provider": .string("jetour"), "device_id": .string(deviceId),
      "sdk_token": .string(sdk), "access_token": .string(access), "pwd_token": .string(pwd)])
  }
  public func login(phone: String, password: String) async throws -> JSON {
    try Self.phone(phone)
    guard !password.isEmpty, password.utf8.count <= 4096 else { throw CheryError.invalidInput }
    try begin(); defer { active = false }
    return try session(await post("/api/v1/uaa/mobile/token", body: .object([
      "username": .string(phone), "password": .string(password)])))
  }
  public func loginSMS(phone: String, code: String) async throws -> JSON {
    try Self.phone(phone)
    guard code.range(of: "^[0-9]{4,8}$", options: .regularExpression) != nil else { throw CheryError.invalidInput }
    try begin(); defer { active = false }
    return try session(await post("/api/v1/uaa/mobile/mobile-code-login", body: .object([
      "mobile": .string(phone), "verificationCode": .string(code), "source": .number(20),
      "deviceModel": .string("Google"), "deviceType": .string("android"), "deviceId": .string(deviceId)])))
  }
}
