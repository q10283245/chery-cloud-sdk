import Foundation
import XCTest
@testable import CheryVehicleSDK

private actor JetourReadFake: HTTPTransport {
  let config: JSON
  let rsaAuth: String
  let key: Data
  var list: JSON
  var state: JSON
  var routes: [String] = []
  var tokens: [String] = []
  var routeOverride: String?
  var code = "200"
  var commandMode = ""
  var controls = 0
  var stateByPath: [String: JSON] = [:]
  var headersLog: [[String: String]] = []
  func setRouteStates(general: JSON, ev: JSON) {
    stateByPath = ["/app-vehicle/v2/appVehicle/queryVehStatus": general,
                   "/app-vehicle/v2/appVehicle/queryVehStatusEV": ev]
  }
  func headerSnapshot() -> [[String: String]] { headersLog }
  var ntspReply: JSON
  var ntspStatus = 200
  let ntsp: JSON
  func setNTSPReply(_ reply: JSON, status: Int = 200) { ntspReply = reply; ntspStatus = status }
  func setCommandMode(_ mode: String) { commandMode = mode }
  func controlCount() -> Int { controls }
  init(old: JSON, vectors: JSON, ntsp: JSON) throws {
    self.ntsp = ntsp
    ntspReply = .object(["code":.string("000000"),"body":ntsp["state"]])
    config = .object(["base_url":.string("https://jetour.mychery.com:86"),"app_id":.string("fixture-app"),
      "app_secret":.string("fixture-secret"),"public_key_base64":old["public_key_base64"],"jetour_ntsp":ntsp["profile"]])
    rsaAuth = old["auth"].text
    let auth = try STSP.recover(rsaAuth,config:config)
    key = STSP.aesKey(auth["aesKey"].text)
    list = vectors["vehicles"]["input"]; state = vectors["state"]["input"]
  }
  func setList(_ value: JSON) { list = value }
  func setState(_ value: JSON) { state = value }
  func setEnvelope(route: String?, code: String = "200") { routeOverride = route; self.code = code }
  func snapshot() -> ([String],[String]) { (routes,tokens) }
  func request(method: String,url: URL,headers: [String:String],body: String?,timeout: TimeInterval) async throws -> HTTPResponse {
    let path = url.path
    if path == "/asd/v1/rt/data" {
      routes.append(path); tokens.append(headers["Authorization"] ?? "")
      XCTAssertEqual(method,"POST"); XCTAssertEqual(url.host,"ntsp.example.invalid")
      let payload = try JSON.parse(body!)
      XCTAssertEqual(payload,ntsp["request"]["body"])
      XCTAssertEqual(headers["userId"],"synthetic-auth-user"); XCTAssertEqual(headers["Authorization"],"fixture-token")
      XCTAssertEqual(headers["Content-Type"],"application/json"); XCTAssertEqual(headers["x-App-Id"],"jetour")
      XCTAssertEqual(headers["x-App-Sys"],"Android"); XCTAssertEqual(headers["x-App-Sys-Version"],"33")
      XCTAssertEqual(headers["x-Mobile-Model"],"CheryVehicleSDK")
      for field in ["Access_token","tenantId","channelCode","channel_code","X-BIZ-BRAND"] { XCTAssertNil(headers[field]) }
      XCTAssertEqual(headers["sign"],try ProtocolCrypto.sign(payload.object!,secret:ntsp["profile"]["app_secret"].text,
        nonce:headers["nonce"]!,timestamp:headers["timestamp"]!,brand:"jetour"))
      return HTTPResponse(status:ntspStatus,body:try ntspReply.compact())
    }
    XCTAssertEqual(method,"POST"); XCTAssertEqual(url.host,"jetour.mychery.com"); XCTAssertEqual(url.port,86)
    XCTAssertEqual(headers["tenantId"],"jetour"); XCTAssertEqual(headers["channelCode"],"jetour")
    XCTAssertEqual(headers["X-BIZ-BRAND"],"jetour")
    routes.append(path); tokens.append(headers["Access_token"] ?? "")
    headersLog.append(headers)
    let envelope = try JSON.parse(body!)
    XCTAssertEqual(envelope["apiCode"],.string(path))
    XCTAssertEqual(envelope["randomstr"].text.count,32)
    XCTAssertNotNil(envelope["randomstr"].text.range(of:"^[a-f0-9]{32}$",options:.regularExpression))
    let payload: JSON
    let encoded: String
    if path.hasSuffix("sdkAuth") { encoded = rsaAuth }
    else {
      let raw = try STSP.aes(Data(base64Encoded:envelope["body"].text)!,key:key,encrypt:false)
      let request = try JSON.parse(String(decoding:raw,as:UTF8.self))
      XCTAssertEqual(request["userId"],.string("synthetic-auth-user"))
      if path.hasSuffix("queryBindList") { XCTAssertEqual(request["brandCode"],.string("JETOUR")); payload = list }
      else if path.hasSuffix("queryVehStatus") || path.hasSuffix("queryVehStatusEV") { payload = stateByPath[path] ?? state }
      else if path.hasSuffix("getVehFuns") { payload = .object(["vin":request["vin"],"funs":.array([])]) }
      else if path.hasSuffix("getSceneControlTask") { payload = .object(["vin":request["vin"],"tasks":.array([])]) }
      else if path.hasSuffix("remoteControl") {
        controls += 1; XCTAssertEqual(request["modelCode"],.string("fixture-model"))
        if commandMode == "password" { XCTAssertEqual(request["pcode"],.string("654321")); return HTTPResponse(status:200,body:"{\"status\":\"FAILED\",\"errorCode\":\"508\",\"errorMessage\":\"车控密码错误\"}") }
        if commandMode == "lost" { throw CheryError.protocolError }
        payload = .object(["sendId":.string(commandMode == "bad-ack" ? "" : "fixture-command")])
      }
      else if path.hasSuffix("/remote/result") { payload = .object(["vin":request["vin"],"sendId":commandMode == "mismatch" ? .string("other") : request["sendId"],"status":.string(commandMode == "failed" ? "CMD_FAILED" : "CMD_SUCCEED"),"failedReason":.string("synthetic refusal")]) }
      else { XCTFail("Unexpected route"); throw CheryError.unsupported }
      encoded = try STSP.aes(Data(payload.compact().utf8),key:key,encrypt:true).base64EncodedString()
    }
    return HTTPResponse(status:200,body:try JSON.object(["status":.string("SUCCEED"),"errorCode":.string(code),
      "apiCode":.string(routeOverride ?? "/jetour.mychery.com:86"+path),"body":.string(encoded)]).compact())
  }
}

final class JetourSTSPTests: XCTestCase {
  private func fixture(_ name: String) throws -> JSON {
    try JSON.parse(String(contentsOf:Bundle.module.url(forResource:name,withExtension:"json")!))
  }
  func testSharedRoutingRecoveryAndUnknownEnums() async throws {
    let vectors = try fixture("jetour_stsp_vectors"), vin = "LVVTEST0000000001"
    for row in vectors["normalizationCases"].array! {
      let value = try JetourSTSPClient.normalizeState(row["input"],vin:vin)
      for (key,expected) in row["expected"].object! { XCTAssertEqual(value[key],expected,row["name"].text + " " + key) }
    }
    for row in vectors["stateRoutingCases"].array! {
      let http = try transport()
      let client = try JetourSTSPClient(sdkToken:"fixture-token",deviceId:"stable-device",transport:http,configuration:http.config)
      for step in row["steps"].array! {
        await http.setRouteStates(general:step["general"],ev:step["ev"])
        let before = await http.snapshot().0.count
        let value = try await client.state(vin:vin)
        let snapshot = await http.snapshot()
        let actual = snapshot.0.dropFirst(before).compactMap { path -> String? in
          path.hasSuffix("queryVehStatus") ? "general" : path.hasSuffix("queryVehStatusEV") ? "ev" : nil
        }
        XCTAssertEqual(actual,step["expectedPaths"].array!.map(\.text),row["name"].text)
        for (key,expected) in step["expected"].object! { XCTAssertEqual(value[key],expected,row["name"].text + " " + key) }
      }
    }
  }
  func testControlCredentialRestoreRotationAndHeaderScope() async throws {
    let http = try transport(), vin = "LVVTEST0000000001"
    let client = try JetourSTSPClient.fromSession(.object(["version":.number(1),"provider":.string("jetour"),
      "sdk_token":.string("fixture-token"),"device_id":.string("stable-device"),"pwd_token":.string("synthetic-control-A")]), transport:http, configuration:http.config)
    _ = try await client.state(vin:vin)
    let initialHeaders = await http.headerSnapshot()
    XCTAssertTrue(initialHeaders.allSatisfy { $0["pcode_token"] == nil })
    func submit(_ expected: String?) async throws {
      _ = try await client.submitControl(vin:vin,action:"lock",parameters:["lockType":.string("0")],modelCode:"fixture-model")
      let headers = await http.headerSnapshot()
      XCTAssertEqual(headers.last?["pcode_token"],expected)
    }
    try await submit("synthetic-control-A")
    try await client.updateCredentials(sdkToken:"fixture-token",deviceId:"stable-device")
    try await submit("synthetic-control-A")
    try await client.updateCredentials(sdkToken:"synthetic-next-token",deviceId:"stable-device")
    try await submit(nil)
    try await client.setControlCredential("synthetic-control-B")
    try await client.setControlCredential("")
    try await submit(nil)
    try await client.setControlCredential("synthetic-control-B")
    try await client.updateCredentials(sdkToken:"synthetic-next-token",deviceId:"next-device")
    try await submit(nil)
  }
  private func transport() throws -> JetourReadFake { try JetourReadFake(old:fixture("stsp_vectors"),vectors:fixture("jetour_stsp_vectors"),ntsp:fixture("jetour_ntsp_vectors")) }
  private func ntspList(_ platform: JSON) throws -> JSON {
    .object(["bindDtos":.array([.object(["vin":try fixture("jetour_ntsp_vectors")["vin"],"platform":platform])]),"grantDtos":.array([])])
  }
  func testNTSPSharedSignatureRoutingAndRawState() async throws {
    let vector = try fixture("jetour_ntsp_vectors"), vin = vector["vin"].text
    XCTAssertEqual(try ProtocolCrypto.sign(vector["request"]["body"].object!,secret:vector["profile"]["app_secret"].text,
      nonce:vector["request"]["nonce"].text,timestamp:vector["request"]["timestamp"].text,brand:"jetour"),vector["request"]["sign"].text)
    for platform in [JSON.string("0"), .number(0)] {
      let http = try transport(); await http.setList(try ntspList(platform))
      let client = try JetourSTSPClient(sdkToken:"fixture-token",deviceId:"stable-device",transport:http,configuration:http.config)
      let raw = try await client.state(vin:vin); XCTAssertEqual(raw,vector["state"])
      XCTAssertEqual(raw["doorLock"],.string("0")); XCTAssertEqual(raw["frontLeftDoor"],.string("1"))
      XCTAssertEqual(raw["stspRawDoorLock"],.null)
      await http.setNTSPReply(.object(["code":.string("000000"),"body":.string(try vector["state"].compact())]))
      let stringBody = try await client.state(vin:vin); XCTAssertEqual(stringBody,vector["state"])
      let routes = await http.snapshot().0
      XCTAssertEqual(routes.filter { $0 == "/asd/v1/rt/data" }.count,2)
      XCTAssertFalse(routes.contains { $0.hasSuffix("queryVehStatusEV") })
      XCTAssertEqual(routes.filter { $0.hasSuffix("queryBindList") }.count,2)
    }
  }
  func testUnknownPlatformsAndNTSPControlsNeverReachSTSP() async throws {
    let vin = try fixture("jetour_ntsp_vectors")["vin"].text
    for platform in [JSON.bool(false),.bool(true),.number(1),.number(3),.string("garbage")] {
      let http = try transport(); await http.setList(try ntspList(platform))
      let client = try JetourSTSPClient(sdkToken:"fixture-token",deviceId:"stable-device",transport:http,configuration:http.config)
      do { _ = try await client.state(vin:vin); XCTFail() } catch CheryError.unsupported {}
      let routes = await http.snapshot().0; XCTAssertEqual(routes.count,2)
    }
    let http = try transport(); await http.setList(try ntspList(.string("0")))
    let client = try JetourSTSPClient(sdkToken:"fixture-token",deviceId:"stable-device",transport:http,configuration:http.config)
    do { _ = try await client.permissions(vin:vin); XCTFail() } catch CheryError.unsupported {}
    do { _ = try await client.scenes(vin:vin); XCTFail() } catch CheryError.unsupported {}
    do { _ = try await client.submitCommand(vin:vin,command:.object(["code":.string("FindCar")]),modelCode:"fixture-model"); XCTFail() } catch CheryError.unsupported {}
    do { _ = try await client.commandResult(CommandTicket(vin:vin,seq:"fixture-command",action:"jetour:lock",platform:2)); XCTFail() } catch CheryError.unsupported {}
    let routes = await http.snapshot().0
    XCTAssertTrue(routes.allSatisfy { $0.hasSuffix("sdkAuth") || $0.hasSuffix("queryBindList") })
  }
  func testExplicitSTSPAndNullPlatformKeepLegacyState() async throws {
    for platform in [JSON.string("2"),.number(2),.null] {
      let http = try transport()
      await http.setList(.object(["bindDtos":.array([.object(["vin":.string("LVVTEST0000000001"),"platform":platform])]),"grantDtos":.array([])]))
      let client = try JetourSTSPClient(sdkToken:"fixture-token",deviceId:"stable-device",transport:http,configuration:http.config)
      let result = try await client.state(vin:"LVVTEST0000000001"); XCTAssertEqual(result["doorLock"],.string("0"))
      let routes = await http.snapshot().0; XCTAssertEqual(routes.last,"/app-vehicle/v2/appVehicle/queryVehStatusEV")
    }
  }
  func testNTSPRejectionsDoNotFallbackAnd401RetiresAuthentication() async throws {
    let vector = try fixture("jetour_ntsp_vectors"), vin = vector["vin"].text
    let invalid: [JSON] = [.object(["vin":.string("LVVTEST0000000009")]),.array([]),.null,.string("not json")]
    for body in invalid {
      let http = try transport(); await http.setList(try ntspList(.number(0)))
      await http.setNTSPReply(.object(["code":.string("000000"),"body":body]))
      let client = try JetourSTSPClient(sdkToken:"fixture-token",deviceId:"stable-device",transport:http,configuration:http.config)
      do { _ = try await client.state(vin:vin); XCTFail() } catch CheryError.protocolError {}
      let routes = await http.snapshot().0; XCTAssertEqual(routes.count,3)
    }
    let http = try transport(); await http.setList(try ntspList(.number(0)))
    let client = try JetourSTSPClient(sdkToken:"fixture-token",deviceId:"stable-device",transport:http,configuration:http.config)
    await http.setNTSPReply(.object(["code":.string("DENIED"),"message":.string("synthetic refusal")]))
    do { _ = try await client.state(vin:vin); XCTFail() }
    catch let error as JetourNTSPError { XCTAssertEqual(error.code,"DENIED"); XCTAssertEqual(error.serverMessage,"synthetic refusal"); XCTAssertEqual(error.description,"Jetour NTSP business error") }
    await http.setNTSPReply(.object([:]),status:401)
    do { _ = try await client.state(vin:vin); XCTFail() } catch CheryError.authentication {}
    var routes = await http.snapshot().0; XCTAssertEqual(routes.filter { $0.hasSuffix("sdkAuth") }.count,1)
    await http.setNTSPReply(.object(["code":.string("000000"),"body":vector["state"]]))
    _ = try await client.state(vin:vin)
    routes = await http.snapshot().0; XCTAssertEqual(routes.filter { $0.hasSuffix("sdkAuth") }.count,2)
    XCTAssertFalse(routes.contains { $0.hasSuffix("queryVehStatusEV") })
  }
  func testNTSPMissingConfigurationAndUnboundVINFailBeforeRead() async throws {
    let vector = try fixture("jetour_ntsp_vectors"), vin = vector["vin"].text
    for profile in [JSON.null,.object(["base_url":.string("http://ntsp.example.invalid"),"brand":.string("jetour"),"app_secret":.string("fixture")])] {
      let http = try transport(); await http.setList(try ntspList(.number(0)))
      var config = http.config.object!; config["jetour_ntsp"] = profile
      let client = try JetourSTSPClient(sdkToken:"fixture-token",deviceId:"stable-device",transport:http,configuration:.object(config))
      do { _ = try await client.state(vin:vin); XCTFail() } catch CheryError.invalidInput {}
      let routes = await http.snapshot().0; XCTAssertEqual(routes.count,2)
    }
    let http = try transport(), client = try JetourSTSPClient(sdkToken:"fixture-token",deviceId:"stable-device",transport:http,configuration:http.config)
    do { _ = try await client.state(vin:vin); XCTFail() } catch CheryError.authentication {}
    let routes = await http.snapshot().0; XCTAssertEqual(routes.count,2)
  }
  func testNTSPBusinessMessageFallbackUsesOnlyNonemptyStrings() async throws {
    let cases: [(JSON,String)] = [
      (.object(["msg":.string("actual msg refusal")]),"actual msg refusal"),
      (.object(["message":.string(""),"msg":.number(42),"description":.string("description refusal")]),"description refusal"),
      (.object(["message":.string("preferred message"),"msg":.string("other msg")]),"preferred message"),
      (.object(["message":.bool(false),"msg":.string(""),"description":.null]),"")]
    for (fields,expected) in cases {
      let http = try transport(); await http.setList(try ntspList(.number(0)))
      var envelope = fields.object!; envelope["code"] = .string("DENIED")
      await http.setNTSPReply(.object(envelope))
      let client = try JetourSTSPClient(sdkToken:"fixture-token",deviceId:"stable-device",transport:http,configuration:http.config)
      do { _ = try await client.state(vin:try fixture("jetour_ntsp_vectors")["vin"].text); XCTFail() }
      catch let error as JetourNTSPError { XCTAssertEqual(error.code,"DENIED"); XCTAssertEqual(error.serverMessage,expected); XCTAssertEqual(error.description,"Jetour NTSP business error") }
      let routes = await http.snapshot().0; XCTAssertEqual(routes.count,3)
    }
  }
  func testSharedJavaCryptoAndStrictStateVectors() throws {
    let vectors = try fixture("jetour_stsp_vectors")
    for vector in vectors["crypto"].array! {
      let fields = vector["fields"].object!.mapValues(\.text)
      XCTAssertEqual(JetourSTSPClient.signature(fields,secret:vector["appSecret"].text),vector["signature"].text)
      let key = STSP.aesKey(vector["aesKeyInput"].text)
      XCTAssertEqual(key.map { String(format:"%02x",$0) }.joined(),vector["sessionKeyHex"].text)
      XCTAssertEqual(try STSP.aes(Data(vector["plainJson"].text.utf8),key:key,encrypt:true).base64EncodedString(),vector["encryptedBody"].text)
    }
    let merged = try JetourSTSPClient.mergeVehicles(vectors["vehicles"]["input"])
    XCTAssertEqual(merged.map { $0["vin"] },vectors["vehicles"]["expectedVINs"].array!)
    XCTAssertEqual(merged.map { $0["jetourListSources"] },vectors["vehicles"]["sources"].array!)
    let state = try JetourSTSPClient.normalizeState(vectors["state"]["input"],vin:"LVVTEST0000000001")
    for (key,expected) in vectors["state"]["expected"].object! { XCTAssertEqual(state[key],expected,key) }
    XCTAssertEqual(try JetourSTSPClient.normalizeState(.object(["vin":.string("LVVTEST0000000001"),"lockParameter":.bool(false)]),vin:"LVVTEST0000000001")["doorLock"],.string("1"))
  }
  func testAuthenticationDiscoveryStateAndPermissionsUseIndependentJetourProfile() async throws {
    let http = try transport(), config = http.config
    let client = try JetourSTSPClient(sdkToken:"fixture-token",deviceId:"stable-device",transport:http,configuration:config)
    let auth = try await client.sdkAuth()
    XCTAssertEqual(auth.object?.keys.sorted(),["userId"])
    let vehicles = try await client.vehicles(); XCTAssertEqual(vehicles.count,2)
    // Fake initially has the first VIN: mismatch must fail, not normalize another vehicle.
    do { _ = try await client.state(vin:"LVVTEST0000000002"); XCTFail() } catch CheryError.protocolError {}
  }
  func testStateSequenceAndCredentialReplacement() async throws {
    let http = try transport(), config = http.config
    let client = try JetourSTSPClient(sdkToken:"fixture-token",deviceId:"stable-device",transport:http,configuration:config)
    let state = try await client.state(vin:"LVVTEST0000000001")
    XCTAssertEqual(state["doorLock"],.string("0"))
    let permissions = try await client.permissions(vin:"LVVTEST0000000002")
    XCTAssertEqual(permissions["vin"],.string("LVVTEST0000000002"))
    var snapshot = await http.snapshot()
    XCTAssertEqual(snapshot.0.filter { $0.hasSuffix("sdkAuth") }.count,1)
    XCTAssertEqual(snapshot.0.filter { $0.hasSuffix("queryBindList") }.count,2)
    try await client.updateCredentials(sdkToken:"fixture-next",deviceId:"next-device")
    _ = try await client.vehicles()
    snapshot = await http.snapshot()
    XCTAssertEqual(snapshot.0.filter { $0.hasSuffix("sdkAuth") }.count,2)
    XCTAssertEqual(Array(snapshot.1.suffix(2)),["fixture-next","fixture-next"])
  }
  func testEmptyListNeverForcesVINAndWrongRouteAndErrorCodeFailClosed() async throws {
    let http = try transport(), config = http.config
    await http.setList(.object(["bindDtos":.array([]),"grantDtos":.array([])]))
    let client = try JetourSTSPClient(sdkToken:"fixture-token",deviceId:"stable-device",transport:http,configuration:config)
    do { _ = try await client.state(vin:"LVVTEST0000000001"); XCTFail() } catch CheryError.authentication {}
    let emptySnapshot = await http.snapshot(); XCTAssertEqual(emptySnapshot.0.count,2)
    await http.setEnvelope(route:"/different/route")
    do { _ = try await client.vehicles(); XCTFail() } catch CheryError.protocolError {}
    await http.setEnvelope(route:nil,code:"503")
    do { _ = try await client.vehicles(); XCTFail() } catch let error as STSPError { XCTAssertEqual(error.code,"503") }
    XCTAssertThrowsError(try JetourSTSPClient.mergeVehicles(.object(["bindDtos":.array([.object(["vin":.string("wrong")])])])) )
  }
  func testStrictRSARejectsMalformedRepresentatives() throws {
    let old = try fixture("stsp_vectors")
    let config: JSON = .object(["public_key_base64":old["public_key_base64"]])
    XCTAssertEqual(try JetourSTSPClient.recoverAuthentication(Data(base64Encoded:old["auth"].text)!,configuration:config)["userId"],.string("synthetic-auth-user"))
    for bad in [Data(),Data([0]),Data(repeating:255,count:256),Data(repeating:0,count:256)] {
      XCTAssertThrowsError(try JetourSTSPClient.recoverAuthentication(bad,configuration:config))
    }
  }
  func testAccountAndNativeListAmbiguitiesFailClosed() async throws {
    XCTAssertEqual(try JetourSTSPClient.normalizeUserID(.number(42)),"42")
    let invalidValues: [JSON] = [.bool(true),.null,.number(-1),.number(1.5),.number(9_007_199_254_740_992),.string("user\n")]
    for invalid in invalidValues { XCTAssertThrowsError(try JetourSTSPClient.normalizeUserID(invalid)) }
    let vectors = try fixture("jetour_stsp_vectors")
    let row = vectors["vehicles"]["input"]["bindDtos"].array![0]
    XCTAssertThrowsError(try JetourSTSPClient.mergeVehicles(.object(["bindDtos":.array([row,row]),"grantDtos":.array([])])))
    let http = try transport(), config = http.config
    var list = vectors["vehicles"]["input"].object!; list["userId"] = .string("wrong-account")
    await http.setList(.object(list))
    let client = try JetourSTSPClient(sdkToken:"fixture-token",deviceId:"stable-device",transport:http,configuration:config)
    do { _ = try await client.vehicles(); XCTFail() } catch CheryError.protocolError {}
    let snapshot = await http.snapshot(); XCTAssertFalse(snapshot.0.contains { $0.hasSuffix("queryVehStatusEV") })
  }
}


private actor JetourAccountFake: HTTPTransport {
  var calls: [(String,[String:String],JSON)] = []
  func snapshot() -> [(String,[String:String],JSON)] { calls }
  func request(method: String, url: URL, headers: [String:String], body: String?, timeout: TimeInterval) async throws -> HTTPResponse {
    calls.append((url.path,headers,try JSON.parse(body!)))
    return HTTPResponse(status:200,body:"{\"status\":200,\"data\":{\"accessToken\":\"access\",\"externalToken\":{\"sdkToken\":\"sdk\"}}}")
  }
}
extension JetourSTSPTests {
  func testExplicitControlReceiptAndUncertainty() async throws {
    let http = try transport(), client = try JetourSTSPClient(sdkToken:"fixture-token",deviceId:"stable-device",transport:http,configuration:http.config)
    let ticket = try await client.submitControl(vin:"LVVTEST0000000001",action:"lock",parameters:["lockType":.string("0")],modelCode:"fixture-model",beforeSubmit: { pending in
      XCTAssertFalse(pending.accepted); let count = await http.controlCount(); XCTAssertEqual(count,0)
    })
    XCTAssertEqual(ticket.seq,"fixture-command")
    let result = try await client.waitForCommand(ticket,timeout:1,interval:0.01); XCTAssertEqual(result.status,"success")
    let count = await http.controlCount(); XCTAssertEqual(count,1)
    await http.setCommandMode("failed"); let failure = try await client.commandResult(ticket); XCTAssertEqual(failure.message,"synthetic refusal")
    await http.setCommandMode("mismatch"); do { _ = try await client.commandResult(ticket); XCTFail() } catch CheryError.protocolError {}
    for mode in ["lost","bad-ack"] {
      await http.setCommandMode(mode); let before = await http.controlCount()
      do { _ = try await client.submitCommand(vin:ticket.vin,command:.object(["code":.string("FindCar"),"value":.number(0)]),modelCode:"fixture-model"); XCTFail() }
      catch CheryError.uncertain(let pending) { XCTAssertFalse(pending.accepted) }
      let after = await http.controlCount(); XCTAssertEqual(after,before+1)
    }
    let before = await http.controlCount()
    do { _ = try await client.submitCommand(vin:ticket.vin,command:.object(["code":.string("FindCar")]),modelCode:"fixture-model",beforeSubmit:{ _ in throw CheryError.busy }); XCTFail() } catch CheryError.busy {}
    let after = await http.controlCount(); XCTAssertEqual(after,before)
  }
  func testAccountHeadersAndPortableSession() async throws {
    let http = JetourAccountFake(), account = try JetourAccountClient(deviceId:"stable-device",transport:http,profile:"java"), phone = "1" + "3800000000"
    try await account.sendSMS(phone:phone,slideVerifyParam:.object(["verified":.string("manual")]))
    let session = try await account.loginSMS(phone:phone,code:"123456")
    _ = try await account.login(phone:phone,password:"synthetic-password")
    let calls = await http.snapshot()
    XCTAssertNil(calls[0].1["tenantId"]); XCTAssertEqual(calls[0].2["slideVerifyParam"]["verified"],.string("manual"))
    XCTAssertEqual(calls[1].1["channelCode"],"jetour"); XCTAssertEqual(calls[1].2["deviceId"],.string("stable-device"))
    XCTAssertEqual(session["provider"],.string("jetour")); XCTAssertEqual(session["password"],.null)
    _ = try JetourSTSPClient.fromSession(session)
  }
}

extension JetourSTSPTests {
  func testControlCredential508IsDefiniteBusinessRejection() async throws {
    let http = try transport(), client = try JetourSTSPClient(sdkToken:"fixture-token",deviceId:"stable-device",transport:http,configuration:http.config)
    await http.setCommandMode("password")
    do { _ = try await client.submitControl(vin:"LVVTEST0000000001",action:"lock",parameters:["lockType":.string("0")],modelCode:"fixture-model",pcode:"654321"); XCTFail() }
    catch let error as STSPError { XCTAssertEqual(error.code,"508"); XCTAssertEqual(error.serverMessage,"车控密码错误") }
    let count = await http.controlCount(); XCTAssertEqual(count,1)
  }
}
