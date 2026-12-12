import Foundation
import Security
import XCTest
@testable import CheryVehicleSDK

private struct NTSPCall: Sendable {
  let path: String
  let headers: [String:String]
  let body: JSON
}
private actor NTSPControlFake: HTTPTransport {
  let config: JSON
  let vector: JSON
  private let auth: String
  private let aes: Data
  private let pinKey: SecKey
  private let publicKey: String
  private var calls: [NTSPCall] = []
  private var platform: JSON = .number(0)
  private var mode = ""
  private var pinTTL: JSON = .string("60000")
  private var pinPublicKey: String?
  private var result = "2"
  private var asynchronous = "0"
  init() throws {
    func fixture(_ name: String) throws -> JSON { try JSON.parse(String(contentsOf:Bundle.module.url(forResource:name,withExtension:"json")!)) }
    let old = try fixture("stsp_vectors")
    vector = try fixture("jetour_ntsp_vectors")
    config = .object(["base_url":.string("https://jetour.mychery.com:86"),"app_id":.string("fixture-app"),"app_secret":.string("fixture-secret"),"public_key_base64":old["public_key_base64"],"jetour_ntsp":vector["profile"]])
    auth = old["auth"].text
    aes = STSP.aesKey(try STSP.recover(auth,config:config)["aesKey"].text)
    pinKey = try Self.key(2048)
    publicKey = try Self.x509(pinKey)
  }
  static func key(_ bits: Int) throws -> SecKey {
    guard let key = SecKeyCreateRandomKey([kSecAttrKeyType:kSecAttrKeyTypeRSA,kSecAttrKeySizeInBits:bits] as CFDictionary,nil) else { throw CheryError.protocolError }; return key
  }
  static func x509(_ key: SecKey) throws -> String {
    func tlv(_ tag: UInt8, _ data: Data) -> Data {
      let n = data.count
      let size: [UInt8] = n < 128 ? [UInt8(n)] : n < 256 ? [0x81,UInt8(n)] : [0x82,UInt8(n >> 8),UInt8(n & 255)]
      return Data([tag] + size) + data
    }
    guard let pub = SecKeyCopyPublicKey(key), let raw = SecKeyCopyExternalRepresentation(pub,nil) as Data? else { throw CheryError.protocolError }
    return tlv(0x30,Data([0x30,0x0d,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01,0x05,0x00]) + tlv(0x03,Data([0])+raw)).base64EncodedString()
  }
  func setMode(_ value: String) { mode = value }
  func setPlatform(_ value: JSON) { platform = value }
  func setTTL(_ value: JSON) { pinTTL = value }
  func setPublicKey(_ value: String?) { pinPublicKey = value }
  func setResult(_ value: String, hasAsy: String = "0") { result = value; asynchronous = hasAsy }
  func snapshot() -> [NTSPCall] { calls }
  func request(method: String, url: URL, headers: [String:String], body: String?, timeout: TimeInterval) async throws -> HTTPResponse {
    XCTAssertEqual(method,"POST")
    let path = url.path, payload = try JSON.parse(body!)
    calls.append(NTSPCall(path:path,headers:headers,body:payload))
    if path.hasSuffix("sdkAuth") { return HTTPResponse(status:200,body:try JSON.object(["status":.string("SUCCEED"),"errorCode":.string("200"),"body":.string(auth)]).compact()) }
    if path.hasSuffix("queryBindList") {
      XCTAssertNil(headers["x-Rc-Pwd"])
      if mode == "list401" { return HTTPResponse(status:401,body:"") }
      let list: JSON = .object(["bindDtos":.array([.object(["vin":vector["vin"],"platform":platform])]),"grantDtos":.array([])])
      let encrypted = try STSP.aes(Data(list.compact().utf8),key:aes,encrypt:true).base64EncodedString()
      return HTTPResponse(status:200,body:try JSON.object(["status":.string("SUCCEED"),"errorCode":.string("200"),"body":.string(encrypted)]).compact())
    }
    XCTAssertEqual(url.host,"ntsp.example.invalid")
    XCTAssertEqual(headers["userId"],"synthetic-auth-user")
    XCTAssertEqual(headers["Authorization"],"fixture-token")
    XCTAssertEqual(headers["x-App-Id"],"jetour"); XCTAssertEqual(headers["x-App-Sys"],"Android")
    XCTAssertEqual(headers["x-App-Sys-Version"],"33"); XCTAssertEqual(headers["x-Mobile-Model"],"CheryVehicleSDK")
    XCTAssertEqual(headers["Content-Type"],"application/json")
    XCTAssertEqual(headers["sign"],try ProtocolCrypto.sign(payload.object!,secret:vector["profile"]["app_secret"].text,nonce:headers["nonce"]!,timestamp:headers["timestamp"]!,brand:"jetour"))
    for header in ["Access_token","tenantId","channelCode","pcode_token","pwd_token"] { XCTAssertNil(headers[header]) }
    var responseBody: JSON = .null
    let isControl = ControlCatalog.definitions.values.contains { $0.path == path }
    if !isControl { XCTAssertNil(headers["x-Rc-Pwd"]) }
    if isControl {
      XCTAssertNotNil(headers["x-Rc-Pwd"])
      if mode == "ack-scalar" { return HTTPResponse(status:200,body:"{\"code\":\"A00079\",\"body\":42}") }
      if mode == "ack-string" { return HTTPResponse(status:200,body:"{\"code\":\"000000\",\"body\":\"not JSON\"}") }
      if mode == "lost" { throw CheryError.transport }
      if mode == "malformed" { return HTTPResponse(status:200,body:"not JSON") }
      if mode == "missing-code" { return HTTPResponse(status:200,body:"{\"body\":null}") }
      if mode == "empty-code" { return HTTPResponse(status:200,body:"{\"code\":\"\",\"body\":null}") }
      if mode == "object-code" { return HTTPResponse(status:200,body:"{\"code\":{},\"body\":null}") }
      if mode == "oversize" { return HTTPResponse(status:200,body:String(repeating:"x",count:1_048_577)) }
      if mode == "401" || mode == "500" || mode == "302" { return HTTPResponse(status:Int(mode)!,body:"") }
      if mode == "denied" { return HTTPResponse(status:200,body:"{\"code\":\"A08980\",\"message\":\"synthetic refusal\"}") }
    } else if path == "/asd/v1/password/getPublicKey" {
      XCTAssertEqual(payload,.object(["channelCode":.string("jetour")]))
      responseBody = .object(["publicKey":.string(pinPublicKey ?? publicKey),"expiresIn":.number(999)])
    } else if path == "/asd/v1/password/valid" {
      XCTAssertEqual(Set(payload.object!.keys),["tid","channelCode","password","type"])
      XCTAssertEqual(payload["tid"],.string("synthetic-auth-user")); XCTAssertEqual(payload["type"],.number(0))
      XCTAssertEqual(payload["channelCode"],.string("jetour"))
      let cipher = Data(base64Encoded:payload["password"].text)!
      let plain = SecKeyCreateDecryptedData(pinKey,.rsaEncryptionPKCS1,cipher as CFData,nil) as Data?
      XCTAssertEqual(plain,Data("123456".utf8)); XCTAssertNotEqual(payload["password"],.string("123456"))
      if mode == "pin-denied" { return HTTPResponse(status:200,body:"{\"code\":\"PIN_REFUSED\",\"msg\":\"synthetic PIN refusal\"}") }
      responseBody = .object(["jtwToken":.string("synthetic-ntsp-control"),"expiresIn":pinTTL])
    } else if path == "/asd/v1/vehicle/control/result" {
      XCTAssertEqual(Set(payload.object!.keys),["vin","seq"])
      if mode == "pending" { responseBody = .string("") }
      else {
        responseBody = .object(["content":.object(["vin":mode == "cross-vin" ? .string("LVVTEST0000000009") : payload["vin"],"serviceType":.string("5A01"),"data":.object(["seq":mode == "cross-seq" ? .string("other") : payload["seq"],"result":.string(result),"hasAsy":.string(asynchronous),"resultTime":.string("synthetic-time"),"reason":.array([.string("synthetic reason")])])])])
        if mode == "string-body" { responseBody = .string(try responseBody.compact()) }
      }
    } else if path == "/asd/v1/rt/data" { responseBody = vector["state"] }
    else { XCTFail("Unexpected NTSP route"); throw CheryError.unsupported }
    if mode == "pin-string", path.hasPrefix("/asd/v1/password/") { responseBody = .string(try responseBody.compact()) }
    return HTTPResponse(status:200,body:try JSON.object(["code":.string(isControl ? "A00079" : "000000"),"body":responseBody]).compact())
  }
}

final class JetourNTSPControlsTests: XCTestCase {
  private func client(_ http: NTSPControlFake) throws -> JetourSTSPClient { try JetourSTSPClient(sdkToken:"fixture-token",deviceId:"stable-device",transport:http,configuration:http.config,pcodeToken:"synthetic-stsp-only") }
  private let vin = "LAAAAAAAAAAAAAAAA"
  private func assertAuth(_ operation: () async throws -> Void, file: StaticString = #filePath, line: UInt = #line) async {
    do { try await operation(); XCTFail("Expected authentication failure",file:file,line:line) }
    catch CheryError.authentication {} catch { XCTFail("Unexpected error: \(error)",file:file,line:line) }
  }
  func testSharedControlsSignaturesBodiesAndReceiptEnums() async throws {
    let http = try NTSPControlFake(), client = try client(http), vector = http.vector
    try await client.setNTSPControlCredential("synthetic-ntsp-control",expiresInMs:60000)
    var previous = ""
    for row in vector["controls"].array! {
      XCTAssertEqual(row["sign"].text,try ProtocolCrypto.sign(row["body"].object!,secret:vector["profile"]["app_secret"].text,nonce:vector["request"]["nonce"].text,timestamp:vector["request"]["timestamp"].text,brand:"jetour"))
      let ticket = try await client.submitNTSPControl(vin:vin,action:row["action"].text) { pending in
        XCTAssertFalse(pending.accepted); XCTAssertEqual(pending.platform,0)
        XCTAssertEqual(pending.action,"jetour-ntsp:" + row["action"].text)
        XCTAssertTrue(pending.seq.hasPrefix(self.vin+"-"))
      }
      XCTAssertTrue(ticket.accepted); XCTAssertGreaterThan(ticket.seq,previous); previous = ticket.seq
      let call = await http.snapshot().last!
      XCTAssertEqual(call.path,row["path"].text)
      var expected = row["fields"].object!; expected["vin"] = .string(vin); expected["seq"] = .string(ticket.seq); expected["clientType"] = .number(1)
      XCTAssertEqual(call.body,.object(expected)); XCTAssertEqual(call.headers["x-Rc-Pwd"],"synthetic-ntsp-control")
      for receipt in vector["control_receipts"].array! {
        await http.setResult(receipt["result"].text,hasAsy:receipt["hasAsy"].text)
        let result = try await client.commandResult(ticket)
        XCTAssertEqual(result.status,receipt["status"].text); XCTAssertEqual(result.resultCode,receipt["result"].text)
        XCTAssertEqual(result.resultTime,"synthetic-time"); XCTAssertEqual(result.reasons,[.string("synthetic reason")])
      }
      await http.setResult("2"); await http.setMode("string-body")
      let result = try await client.waitForCommand(ticket,timeout:1,interval:0.01)
      XCTAssertEqual(result.status,"success"); await http.setMode("")
    }
  }
  func testNormalRSAExchangeAndCacheMetadata() async throws {
    let http = try NTSPControlFake(), client = try client(http)
    await http.setMode("pin-string")
    let metadata = try await client.verifyNTSPControlPassword(vin:vin,password:"123456")
    XCTAssertEqual(metadata,.object(["cache_expires_in_ms":.number(60000),"reusable":.bool(true)]))
    _ = try await client.submitNTSPControl(vin:vin,action:"find_car")
    _ = try await client.submitNTSPControl(vin:vin,action:"lock")
    _ = try await client.state(vin:vin)
    let calls = await http.snapshot()
    XCTAssertEqual(calls.filter{$0.path.hasPrefix("/asd/v1/password/")}.count,2)
    XCTAssertFalse(try metadata.compact().contains("synthetic-ntsp-control"))
    for call in calls where !call.path.hasPrefix("/asc/") { XCTAssertNil(call.headers["x-Rc-Pwd"]) }
    for invalid in [JSON.null,.bool(true),.number(0),.number(-1),.number(1.5),.number(604800001),.string("1e3"),.string("１２"),.string("9999999999999999999999999999")] { XCTAssertEqual(JetourSTSPClient.ntspCacheTTL(invalid),0) }
    XCTAssertEqual(JetourSTSPClient.ntspCacheTTL(.string("604800000")),604800000)
    await http.setTTL(.null)
    let oneUse = try await client.verifyNTSPControlPassword(vin:vin,password:"123456")
    XCTAssertEqual(oneUse["reusable"],.bool(false)); XCTAssertEqual(oneUse["cache_expires_in_ms"],.number(0))
    _ = try await client.submitNTSPControl(vin:vin,action:"unlock")
    await assertAuth { _ = try await client.submitNTSPControl(vin:self.vin,action:"unlock") }
  }
  func testCredentialLifecycleCallbackFailureExpiryAndClose() async throws {
    let http = try NTSPControlFake(), client = try client(http)
    try await client.setNTSPControlCredential("one-use")
    do { _ = try await client.submitNTSPControl(vin:vin,action:"lock") { _ in throw CheryError.busy }; XCTFail() } catch CheryError.busy {}
    let beforeControls = await http.snapshot(); XCTAssertEqual(beforeControls.filter{$0.path.hasPrefix("/asc/")}.count,0)
    _ = try await client.submitNTSPControl(vin:vin,action:"lock")
    await assertAuth { _ = try await client.submitNTSPControl(vin:self.vin,action:"lock") }
    try await client.setNTSPControlCredential("reusable",expiresInMs:60000)
    try await client.updateCredentials(sdkToken:"fixture-token",deviceId:"stable-device")
    _ = try await client.submitNTSPControl(vin:vin,action:"lock")
    try await client.updateCredentials(sdkToken:"fixture-token",deviceId:"next-device")
    await assertAuth { _ = try await client.submitNTSPControl(vin:self.vin,action:"lock") }
    try await client.setNTSPControlCredential("short",expiresInMs:50)
    await assertAuth { _ = try await client.submitNTSPControl(vin:self.vin,action:"lock") { _ in try await Task.sleep(nanoseconds:80_000_000) } }
    try await client.setNTSPControlCredential("close-during-callback")
    await assertAuth { _ = try await client.submitNTSPControl(vin:self.vin,action:"lock") { _ in await client.close() } }
    await assertAuth { _ = try await client.vehicles() }
  }
  func testBusinessUncertaintySingleConsumptionAnd401() async throws {
    for mode in ["denied","lost","malformed","oversize","500","302","401","missing-code","empty-code","object-code"] {
      let http = try NTSPControlFake(), client = try client(http)
      await http.setMode(mode); try await client.setNTSPControlCredential("one-use")
      do { _ = try await client.submitNTSPControl(vin:vin,action:"lock"); XCTFail() }
      catch let error as JetourNTSPError { XCTAssertEqual(mode,"denied"); XCTAssertEqual(error.code,"A08980"); XCTAssertEqual(error.serverMessage,"synthetic refusal") }
      catch CheryError.authentication { XCTAssertEqual(mode,"401") }
      catch CheryError.uncertain(let ticket) { XCTAssertFalse(ticket.accepted); XCTAssertTrue(ticket.seq.hasPrefix(vin+"-")); XCTAssertEqual(ticket.action,"jetour-ntsp:lock") }
      let calls = await http.snapshot(); XCTAssertEqual(calls.filter{$0.path.hasPrefix("/asc/")}.count,1)
      await http.setMode("")
      await assertAuth { _ = try await client.submitNTSPControl(vin:self.vin,action:"lock") }
    }
    let http = try NTSPControlFake(), client = try client(http)
    try await client.setNTSPControlCredential("reusable",expiresInMs:60000); await http.setMode("list401")
    await assertAuth { _ = try await client.vehicles() }; await http.setMode("")
    await assertAuth { _ = try await client.submitNTSPControl(vin:self.vin,action:"lock") }
  }
  func testTicketVehicleAndInputValidation() async throws {
    let http = try NTSPControlFake(), client = try client(http)
    for action in ["engine_on","engine_off","window","raw",""] {
      do { _ = try await client.submitNTSPControl(vin:vin,action:action); XCTFail() } catch CheryError.unsupported {}
    }
    let initialCalls = await http.snapshot(); XCTAssertEqual(initialCalls.count,0)
    for credential in ["bad\n", "nonasciié", "with space", String(repeating:"x",count:4097)] {
      do { try await client.setNTSPControlCredential(credential); XCTFail() } catch CheryError.invalidInput {}
    }
    for ttl in [-1,604800001] { do { try await client.setNTSPControlCredential("token",expiresInMs:ttl); XCTFail() } catch CheryError.invalidInput {} }
    for password in ["", "bad\n", "中文", String(repeating:"x",count:65)] {
      do { _ = try await client.verifyNTSPControlPassword(vin:vin,password:password); XCTFail() } catch CheryError.invalidInput {}
    }
    for ticket in [CommandTicket(vin:vin,seq:vin+"-1",action:"jetour-ntsp:unknown",platform:0),CommandTicket(vin:vin,seq:vin+"-1x",action:"jetour-ntsp:lock",platform:0),CommandTicket(vin:vin,seq:vin+"-1",action:"jetour-ntsp:lock",platform:2)] {
      do { _ = try await client.commandResult(ticket); XCTFail() } catch CheryError.invalidInput {}
    }
    try await client.setNTSPControlCredential("one-use")
    await http.setPlatform(.number(2))
    do { _ = try await client.submitNTSPControl(vin:vin,action:"lock"); XCTFail() } catch CheryError.unsupported {}
    await http.setPlatform(.number(0))
    let ticket = try await client.submitNTSPControl(vin:vin,action:"lock")
    for mode in ["cross-vin","cross-seq"] { await http.setMode(mode); do { _ = try await client.commandResult(ticket); XCTFail() } catch CheryError.protocolError {} }
    await http.setMode("pending"); let pending = try await client.commandResult(ticket); XCTAssertEqual(pending.status,"pending")
  }

  func testControlAckIgnoresAttachedBody() async throws {
    let http = try NTSPControlFake(), client = try client(http)
    try await client.setNTSPControlCredential("reusable",expiresInMs:60000)
    for mode in ["ack-scalar","ack-string"] {
      await http.setMode(mode)
      let ticket = try await client.submitNTSPControl(vin:vin,action:"lock")
      XCTAssertTrue(ticket.accepted)
    }
  }
  func testReceiptMissingAndExplicitNullIdentityAnd5A02() throws {
    let ticket = CommandTicket(vin:vin,seq:vin+"-1",action:"jetour-ntsp:lock",platform:0)
    for body in [JSON.null,.object([:]),.object(["content":.object([:])]),.object(["content":.object(["data":.object([:])])])] { XCTAssertEqual(try JetourSTSPClient.ntspResult(body,ticket:ticket).status,"pending") }
    for (field,value) in [("vin",JSON.null),("vin",.string("LVVTEST0000000009")),("seq",.null),("seq",.string("other"))] {
      var content: [String:JSON] = ["serviceType":.string("5A02"),"vin":.string(vin)]
      var data: [String:JSON] = ["seq":.string(ticket.seq),"result":.string("2")]
      if field == "vin" { content[field] = value } else { data[field] = value }
      content["data"] = .object(data)
      XCTAssertThrowsError(try JetourSTSPClient.ntspResult(.object(["content":.object(content)]),ticket:ticket))
    }
    let body: JSON = .object(["content":.object(["vin":.string(vin),"data":.object(["seq":.string(ticket.seq),"result":.number(2),"hasAsy":.bool(true)])])])
    XCTAssertEqual(try JetourSTSPClient.ntspResult(body,ticket:ticket).status,"success")
  }
  func testFailedVerificationClearsOldCredential() async throws {
    for mode in ["pin-denied","bad-key"] {
      let http = try NTSPControlFake(), client = try client(http)
      try await client.setNTSPControlCredential("old",expiresInMs:60000)
      if mode == "bad-key" { await http.setPublicKey("broken") } else { await http.setMode(mode) }
      do { _ = try await client.verifyNTSPControlPassword(vin:vin,password:"123456"); XCTFail() }
      catch let error as JetourNTSPError { XCTAssertEqual(error.code,"PIN_REFUSED") }
      catch CheryError.protocolError { XCTAssertEqual(mode,"bad-key") }
      await http.setMode("")
      await assertAuth { _ = try await client.submitNTSPControl(vin:self.vin,action:"lock") }
      let calls = await http.snapshot(); XCTAssertEqual(calls.filter{$0.path.hasPrefix("/asc/")}.count,0)
    }
  }
  func testEntireCatalogAndExtraCasesUseExistingFieldsSignaturesAndReceipts() async throws {
    let http = try NTSPControlFake(), client = try client(http), vector = http.vector
    let catalog = vector["catalog_controls"].array!, extra = vector["catalog_extra_cases"].array!
    XCTAssertEqual(catalog.count,53)
    XCTAssertEqual(Set(catalog.map { $0["action"].text }),Set(ControlCatalog.definitions.keys))
    XCTAssertEqual(Set(catalog.map { $0["path"].text }).count,47)
    try await client.setNTSPControlCredential("catalog-credential",expiresInMs:60000)
    var previous = ""
    for row in catalog + extra {
      let action = row["action"].text
      let ticket = try await client.submitNTSPCommand(vin:vin,action:action,params:row["params"].object!) { pending in
        XCTAssertFalse(pending.accepted); XCTAssertEqual(pending.platform,0)
        XCTAssertEqual(pending.action,"jetour-ntsp:"+action)
      }
      XCTAssertTrue(ticket.accepted); XCTAssertGreaterThan(ticket.seq,previous); previous = ticket.seq
      let request = await http.snapshot().last!
      XCTAssertEqual(request.path,row["path"].text)
      var fields = row["fields"].object!; fields["vin"] = .string(vin); fields["seq"] = .string(ticket.seq); fields["clientType"] = .number(1)
      XCTAssertEqual(request.body,.object(fields)); XCTAssertEqual(request.headers["x-Rc-Pwd"],"catalog-credential")
      let receipt = try await client.commandResult(ticket)
      XCTAssertEqual(receipt.status,"success")
      let last = await http.snapshot().last!
      XCTAssertEqual(last.path,"/asd/v1/vehicle/control/result"); XCTAssertNil(last.headers["x-Rc-Pwd"])
    }
    let paths = Set(ControlCatalog.definitions.values.map { $0.path })
    let calls = await http.snapshot()
    XCTAssertEqual(calls.filter { paths.contains($0.path) }.count,catalog.count+extra.count)
    XCTAssertEqual(calls.filter { $0.path == "/asd/v1/vehicle/control/result" }.count,catalog.count+extra.count)
    XCTAssertEqual(calls.filter { $0.path.hasSuffix("sdkAuth") }.count,1)
    XCTAssertEqual(calls.filter { $0.path.hasSuffix("queryBindList") }.count,2*(catalog.count+extra.count))
  }
  func testCatalogRejectsUnknownReservedTypedBranchAndSemanticInputsBeforeHTTP() async throws {
    let http = try NTSPControlFake(), client = try client(http)
    let invalid: [(String,[String:JSON])] = [
      ("engine",["controlType":.number(1),"times":.number(5)]),
      ("engine",["controlType":.string("1")]),("engine",["controlType":.string("1"),"times":.number(0)]),
      ("engine",["controlType":.string("1"),"times":.string("5")]),("engine",["controlType":.string("2")]),
      ("tailgate",["controlType":.string("2")]),("window",["controlType":.string("3")]),
      ("window",["lfType":.string("1")]),("sunroof",["skylightType":.number(1),"controlType":.string("0")]),
      ("air",["airControlType":.string("1")]),("air",["airControlType":.string("1"),"times":.string("0")]),
      ("front_windshield",["frontWindshieldHeat":.string("1")]),("seat",[:]),("seat",["times":.number(5)]),
      ("seat",["mSeatHeating":.string("4")]),("seat",["thrLeftSeatAiry":.string("5")]),
      ("battery_equal",["code":.string("other")]),("quick_go_home",["value":.string("1")]),
      ("cooling_control",["mainSwitch":.number(1),"temperature":.string("24")])]
    for (action,params) in invalid {
      do { _ = try await client.submitNTSPCommand(vin:vin,action:action,params:params); XCTFail("Expected invalid parameters: "+action) } catch CheryError.invalidInput {}
    }
    for field in ["vin","seq","clientType","url"] {
      do { _ = try await client.submitNTSPCommand(vin:vin,action:"air",params:[field:.string("override")]); XCTFail() } catch CheryError.invalidInput {}
    }
    for action in ["raw","/asc/v1/vc/engineControl","https://other.example.invalid/control",""] {
      do { _ = try await client.submitNTSPCommand(vin:vin,action:action); XCTFail() } catch CheryError.unsupported {}
    }
    do { _ = try await client.submitNTSPCommand(vin:"invalid",action:"air"); XCTFail() } catch CheryError.invalidInput {}
    let calls = await http.snapshot(); XCTAssertTrue(calls.isEmpty)
  }
  func testCatalogUsesSameOneUseCredentialCallbackAndSessionProtection() async throws {
    let http = try NTSPControlFake(), client = try client(http)
    await assertAuth { _ = try await client.submitNTSPCommand(vin:self.vin,action:"engine",params:["controlType":.string("0")]) }
    try await client.setNTSPControlCredential("one-use")
    do { _ = try await client.submitNTSPCommand(vin:vin,action:"engine",params:["controlType":.string("0")]) { _ in throw CheryError.busy }; XCTFail() } catch CheryError.busy {}
    var calls = await http.snapshot(); XCTAssertEqual(calls.filter{$0.path == "/asc/v1/vc/engineControl"}.count,0)
    _ = try await client.submitNTSPCommand(vin:vin,action:"engine",params:["controlType":.string("0")])
    await assertAuth { _ = try await client.submitNTSPControl(vin:self.vin,action:"lock") }
    try await client.setNTSPControlCredential("short",expiresInMs:50)
    await assertAuth { _ = try await client.submitNTSPCommand(vin:self.vin,action:"voltage",params:["controlType":.string("0")]) { _ in try await Task.sleep(nanoseconds:80_000_000) } }
    try await client.setNTSPControlCredential("reusable",expiresInMs:60000)
    try await client.updateCredentials(sdkToken:"fixture-token",deviceId:"next-device")
    await assertAuth { _ = try await client.submitNTSPCommand(vin:self.vin,action:"voltage",params:["controlType":.string("0")]) }
    try await client.setNTSPControlCredential("close-during-callback")
    await assertAuth { _ = try await client.submitNTSPCommand(vin:self.vin,action:"voltage",params:["controlType":.string("0")]) { _ in await client.close() } }
    calls = await http.snapshot(); XCTAssertEqual(calls.filter{$0.path == "/asc/v3/vc/voltage"}.count,0)
  }
  func testCatalogBusinessUncertaintyAndVehicleBindingNeverFallback() async throws {
    for mode in ["denied","lost","malformed","401","500"] {
      let http = try NTSPControlFake(), client = try client(http)
      try await client.setNTSPControlCredential("one-use"); await http.setMode(mode)
      do { _ = try await client.submitNTSPCommand(vin:vin,action:"engine",params:["controlType":.string("0")]); XCTFail() }
      catch let error as JetourNTSPError { XCTAssertEqual(mode,"denied"); XCTAssertEqual(error.code,"A08980") }
      catch CheryError.authentication { XCTAssertEqual(mode,"401") }
      catch CheryError.uncertain(let ticket) { XCTAssertFalse(ticket.accepted); XCTAssertEqual(ticket.action,"jetour-ntsp:engine"); XCTAssertTrue(ticket.seq.hasPrefix(vin+"-")) }
      let calls = await http.snapshot(); XCTAssertEqual(calls.filter{$0.path == "/asc/v1/vc/engineControl"}.count,1)
      XCTAssertFalse(calls.contains{$0.path == "/asc/v3/vc/voltage" || $0.path.hasSuffix("remoteControl")})
    }
    let http = try NTSPControlFake(), client = try client(http)
    try await client.setNTSPControlCredential("one-use"); await http.setPlatform(.number(2))
    do { _ = try await client.submitNTSPCommand(vin:vin,action:"air"); XCTFail() } catch CheryError.unsupported {}
    await http.setPlatform(.number(0))
    await assertAuth { _ = try await client.submitNTSPCommand(vin:"LVVTEST0000000009",action:"air") }
    let calls = await http.snapshot(); XCTAssertTrue(calls.allSatisfy{$0.path.hasSuffix("sdkAuth") || $0.path.hasSuffix("queryBindList")})
    // A required-parameter action can be polled using its ticket alone.
    let restored = CommandTicket(vin:vin,seq:vin+"-123",action:"jetour-ntsp:engine",accepted:false,platform:0)
    let result = try await client.commandResult(restored); XCTAssertEqual(result.status,"success")
  }
  func testRSAKeyBoundsAndMalformedKeys() throws {
    for bits in [2048,4096] { XCTAssertEqual(SecKeyGetBlockSize(try JetourSTSPClient.ntspPublicKey(NTSPControlFake.x509(NTSPControlFake.key(bits)))),bits/8) }
    for encoded in ["not base64",Data([0x30,0x81]).base64EncodedString(),try NTSPControlFake.x509(NTSPControlFake.key(1024))] {
      XCTAssertThrowsError(try JetourSTSPClient.ntspPublicKey(encoded))
    }
  }
}
