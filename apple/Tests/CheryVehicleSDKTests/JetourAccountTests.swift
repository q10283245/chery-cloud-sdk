import Foundation
import CommonCrypto
import XCTest
@testable import CheryVehicleSDK

private func accountDecrypt(_ bytes: Data, key: Data, iv: Data) throws -> String {
  guard bytes.count > 0, bytes.count % 16 == 0 else { throw CheryError.protocolError }
  var output = Data(count: bytes.count + 16), length = 0
  let count = output.count
  let result = output.withUnsafeMutableBytes { out in bytes.withUnsafeBytes { data in key.withUnsafeBytes { k in iv.withUnsafeBytes { v in
    CCCrypt(CCOperation(kCCDecrypt),CCAlgorithm(kCCAlgorithmAES),CCOptions(kCCOptionPKCS7Padding),k.baseAddress,key.count,v.baseAddress,data.baseAddress,bytes.count,out.baseAddress,count,&length)
  } } } }
  guard result == kCCSuccess else { throw CheryError.protocolError }; output.count = length
  guard let text = String(data:output,encoding:.utf8) else { throw CheryError.protocolError }; return text
}
private func accountOuter(_ value: String) throws -> (String,Data) {
  let bytes = Data(base64Encoded:value.replacingOccurrences(of:"-",with:"+"))!
  return (try accountDecrypt(bytes.dropFirst(16),key:Data(base64Encoded:"vVfnp9ozfDQyonMKuqgZUWjtdV+7PtBqtMCwJqz2HKQ=")!,iv:bytes.prefix(16)),bytes.prefix(16))
}
private actor AppAccountServer: HTTPTransport {
  let mode: String; var routes: [String] = []
  init(_ mode: String = "") { self.mode = mode }
  func count() -> Int { routes.count }
  func request(method: String,url: URL,headers: [String:String],body: String?,timeout: TimeInterval) async throws -> HTTPResponse {
    routes.append(url.path); XCTAssertEqual(method,"POST"); XCTAssertEqual(url.host,"uaa-consumer.jetour.com.cn"); XCTAssertEqual(headers["encryptFlag"],"true")
    for key in ["tenantId","channelCode","X-BIZ-BRAND"] { XCTAssertNil(headers[key]) }
    let encryptedQuery = URLComponents(url:url,resolvingAgainstBaseURL:false)!.queryItems!.first { $0.name == "encryptParam" }!.value!
    let (query,qiv) = try accountOuter(encryptedQuery), (plain,biv) = try accountOuter(body!)
    XCTAssertEqual(query,"access_token=&terminal=3"); XCTAssertNotEqual(qiv,biv)
    let fields = try JSON.parse(plain); XCTAssertEqual(fields["terminal"],.number(3))
    var status = 200; var data: JSON = .null
    switch url.path {
    case "/api/v1/common/mobile/sms":
      XCTAssertEqual(fields.object!.count,fields["slideVerifyParam"] == .null ? 2 : 3)
    case "/api/v1/common/secret":
      XCTAssertEqual(fields["algorithm"],.string("aes"))
      data = .object(["random":.string(mode == "bad-material" ? "bad":"0123456789abcdef"),"iv":.string("abcdef0123456789")])
      if mode == "rejected" { status = 400; data = .null }
      if mode == "lost" { throw CheryError.protocolError }
    case "/api/v1/uaa/mobile/mobile-code-login", "/api/v1/uaa/mobile/token/secret":
      XCTAssertEqual(fields["source"],.number(2)); XCTAssertEqual(fields["deviceId"],.string("stable-app-device")); XCTAssertEqual(fields["devicePlatform"],.string("android")); XCTAssertEqual(fields["deviceType"],.null)
      XCTAssertEqual(fields["slideVerifyParam"]["verified"],.string("manual"))
      let password = url.path.contains("/token/")
      let encoded = fields[password ? "password":"verificationCode"].text
      let inner = try accountDecrypt(Data(base64Encoded:encoded)!,key:Data("0123456789abcdef".utf8),iv:Data("abcdef0123456789".utf8))
      XCTAssertEqual(inner,(password ? "test-pass":"001234")+"|0123456789abcdef")
      if password { XCTAssertEqual(fields["client_id"],.string("bigapp")) } else { XCTAssertEqual(fields["isCreatePassword"],.bool(false)) }
      data = .object(["accessToken":.string("access"),"externalToken":.object(["sdkToken":.string("sdk")])])
    default: XCTFail("Unexpected route"); throw CheryError.unsupported
    }
    return HTTPResponse(status:200,body:try JSON.object(["status":.number(Double(status)),"error":.null,"message":.null,"data":data]).compact())
  }
}
final class JetourAccountTests: XCTestCase {
  func testAppDefaultEncryptsQueryBodyAndLoginSecret() async throws {
    let http = AppAccountServer(), client = try JetourAccountClient(deviceId:"stable-app-device",transport:http), phone = "1"+"3800000000"
    let proof: JSON = .object(["verified":.string("manual")])
    try await client.sendSMS(phone:phone); try await client.sendSMS(phone:phone,slideVerifyParam:proof)
    let session = try await client.loginSMS(phone:phone,code:"001234",slideVerifyParam:proof)
    XCTAssertEqual(session["sdk_token"],.string("sdk")); XCTAssertEqual(session["password"],.null)
    _ = try await client.login(phone:phone,password:"test-pass",slideVerifyParam:proof)
    let count = await http.count(); XCTAssertEqual(count,6)
  }
  func testFailedOrMalformedSecretNeverContinuesOrFallsBack() async throws {
    for mode in ["rejected","bad-material","lost"] {
      let http = AppAccountServer(mode), client = try JetourAccountClient(deviceId:"stable-app-device",transport:http)
      do { _ = try await client.loginSMS(phone:"1"+"3800000000",code:"001234"); XCTFail() }
      catch let error as STSPError { XCTAssertEqual(mode,"rejected"); XCTAssertEqual(error.code,"400") }
      catch CheryError.protocolError { XCTAssertNotEqual(mode,"rejected") }
      let count = await http.count(); XCTAssertEqual(count,1)
    }
  }
}
