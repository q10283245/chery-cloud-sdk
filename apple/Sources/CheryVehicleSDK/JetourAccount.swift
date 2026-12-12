import Foundation

/// Explicit account operations; returned session credentials belong in encrypted host storage.
public actor JetourAccountClient {
  private let deviceId: String
  private let transport: any HTTPTransport
  private let timeout: TimeInterval
  private let profile: String
  private var active = false
  private static let bodyKey = Data(base64Encoded: "vVfnp9ozfDQyonMKuqgZUWjtdV+7PtBqtMCwJqz2HKQ=")!

  public init(deviceId: String, transport: any HTTPTransport = URLSessionTransport(), timeout: TimeInterval = 20, profile: String = "app") throws {
    guard !deviceId.isEmpty, deviceId.utf8.count <= 256,
      deviceId.unicodeScalars.allSatisfy({ (33...126).contains($0.value) }),
      timeout.isFinite, timeout > 0, timeout <= 120, ["app","java"].contains(profile) else { throw CheryError.invalidInput }
    self.deviceId = deviceId; self.transport = transport; self.timeout = timeout; self.profile = profile
  }
  private func begin() throws { guard !active else { throw CheryError.busy }; active = true }
  private static func phone(_ value: String) throws {
    guard value.range(of: "^1[3-9][0-9]{9}$", options: .regularExpression) != nil else { throw CheryError.invalidInput }
  }
  private func verification(_ value: JSON, login: Bool = false) throws {
    var valid = value == .null || value.object != nil
    if profile == "java", !login, case .string = value { valid = true }
    guard valid, !(profile == "java" && login && value != .null) else { throw CheryError.invalidInput }
    _ = try value.compact()
  }
  private func post(_ path: String, body: JSON) async throws -> JSON {
    var headers = ["Content-Type":"application/json; charset=UTF-8", "Accept":"application/json, text/plain, */*", "agent":"android"]
    var components = URLComponents(string: "https://uaa-consumer.jetour.com.cn" + path)!
    let wire: String
    if profile == "java" {
      headers.merge(["User-Agent":"okhttp/4.12.0","request-channel":"app","appVersion":"3.2.92","appVersionCode":"30292"]) { _,new in new }
      if path != "/api/v1/common/mobile/sms" { headers.merge(["tenantId":"jetour","channelCode":"jetour","X-BIZ-BRAND":"jetour"]) { _,new in new } }
      wire = try body.compact()
    } else {
      headers.merge(["Accept-Language":"zh-CN,zh;q=0.9","encryptFlag":"true","App-Version":"3.2.93",
        "App-Bundle-Id":"com.jetour.traveller","App-Build-Number":"26113001","App-OS":"Android",
        "App-OS-Version":"33","App-Device-Model":"generic"]) { _,new in new }
      guard var fields = body.object else { throw CheryError.invalidInput }; fields["terminal"] = .number(3)
      wire = try ProtocolCrypto.appEncrypt(JSON.object(fields).compact(), key: Self.bodyKey)
      components.queryItems = [URLQueryItem(name:"encryptParam",value:try ProtocolCrypto.appEncrypt("access_token=&terminal=3",key:Self.bodyKey))]
    }
    let response = try await transport.request(method:"POST",url:components.url!,headers:headers,body:wire,timeout:timeout)
    guard response.status == 200 else { throw CheryError.http(response.status) }
    guard response.body.utf8.count <= 1_048_576 else { throw CheryError.protocolError }
    let value = try JSON.parse(response.body)
    guard value.object != nil else { throw CheryError.protocolError }
    let status = value["status"].text
    guard status == "200" || (profile == "java" && status == "SUCCEED") else {
      var messages: [String] = []
      for key in ["message","msg","error"] { if case .string(let text) = value[key], !text.isEmpty && !messages.contains(text) { messages.append(text) } }
      let code = status.isEmpty ? (value["code"].text.isEmpty ? "missing" : value["code"].text) : status
      throw STSPError(code:code,serverMessage:messages.joined(separator:"；"),extMessage:"")
    }
    return value
  }
  public func sendSMS(phone: String, slideVerifyParam: JSON = .null) async throws {
    try Self.phone(phone); try verification(slideVerifyParam)
    var body: [String:JSON] = ["mobile":.string(phone)]
    if profile == "java" { body.merge(["template":.string("register_verification_code"),"slideVerifyParam":slideVerifyParam,"version":.string("3.2.92")]) { _,new in new } }
    else if slideVerifyParam != .null { body["slideVerifyParam"] = slideVerifyParam }
    try begin(); defer { active = false }; _ = try await post("/api/v1/common/mobile/sms",body:.object(body))
  }
  private func session(_ response: JSON) throws -> JSON {
    let sdk = response["data"]["externalToken"]["sdkToken"].text, access = response["data"]["accessToken"].text
    guard !sdk.isEmpty, !access.isEmpty, sdk.utf8.count <= 8192, access.utf8.count <= 8192,
      (sdk + access).unicodeScalars.allSatisfy({ (33...126).contains($0.value) }) else { throw CheryError.protocolError }
    var pwd = ""
    for candidate in [response["data"]["pwdToken"],response["data"]["pcodeToken"],response["data"]["externalToken"]["pwdToken"]] {
      if case .string(let value) = candidate, !value.isEmpty { pwd = value; break }
    }
    if pwd.utf8.count > 4096 || !pwd.unicodeScalars.allSatisfy({ (33...126).contains($0.value) }) { pwd = "" }
    return .object(["version":.number(1),"provider":.string("jetour"),"device_id":.string(deviceId),"sdk_token":.string(sdk),"access_token":.string(access),"pwd_token":.string(pwd)])
  }
  private func appLogin(phone: String, secret: String, password: Bool, proof: JSON) async throws -> JSON {
    let material = try await post("/api/v1/common/secret",body:.object(["algorithm":.string("aes"),"username":.string(phone)]))["data"]
    guard case .string(let random) = material["random"], case .string(let iv) = material["iv"],
      [16,24,32].contains(random.utf8.count), iv.utf8.count == 16 else { throw CheryError.protocolError }
    let encoded = try ProtocolCrypto.password(secret,random:random,iv:iv)
    var fields: [String:JSON] = password ? ["username":.string(phone),"password":.string(encoded),"client_id":.string("bigapp")] : ["mobile":.string(phone),"verificationCode":.string(encoded),"isCreatePassword":.bool(false)]
    fields.merge(["slideVerifyParam":proof,"source":.number(2),"deviceModel":.string("generic"),"version":.string("3.2.93"),"devicePlatform":.string("android"),"deviceBrand":.string("generic"),"osVersion":.string("33"),"devToken":.string(""),"deviceId":.string(deviceId)]) { _,new in new }
    return try session(await post(password ? "/api/v1/uaa/mobile/token/secret" : "/api/v1/uaa/mobile/mobile-code-login",body:.object(fields)))
  }
  public func login(phone: String, password: String, slideVerifyParam: JSON = .null) async throws -> JSON {
    try Self.phone(phone); guard !password.isEmpty, password.utf8.count <= 4096 else { throw CheryError.invalidInput }; try verification(slideVerifyParam,login:true)
    try begin(); defer { active = false }
    if profile == "java" { return try session(await post("/api/v1/uaa/mobile/token",body:.object(["username":.string(phone),"password":.string(password)]))) }
    return try await appLogin(phone:phone,secret:password,password:true,proof:slideVerifyParam)
  }
  public func loginSMS(phone: String, code: String, slideVerifyParam: JSON = .null) async throws -> JSON {
    try Self.phone(phone); guard code.range(of:"^[0-9]{4,8}$",options:.regularExpression) != nil else { throw CheryError.invalidInput }; try verification(slideVerifyParam,login:true)
    try begin(); defer { active = false }
    if profile == "java" { return try session(await post("/api/v1/uaa/mobile/mobile-code-login",body:.object(["mobile":.string(phone),"verificationCode":.string(code),"source":.number(20),"deviceModel":.string("Google"),"deviceType":.string("android"),"deviceId":.string(deviceId)]))) }
    return try await appLogin(phone:phone,secret:code,password:false,proof:slideVerifyParam)
  }
}
