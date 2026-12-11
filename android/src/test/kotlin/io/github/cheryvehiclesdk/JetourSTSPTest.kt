package io.github.cheryvehiclesdk

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.net.URL
import java.security.KeyFactory
import java.security.interfaces.RSAPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.Locale

class JetourSTSPTest {
    private fun fixture(name: String) = JSONObject(javaClass.getResourceAsStream("/$name.json")!!.bufferedReader().use { it.readText() })
    private inner class Fake : HTTPTransport {
        val old = fixture("stsp_vectors")
        val vectors = fixture("jetour_stsp_vectors")
        val ntsp = fixture("jetour_ntsp_vectors")
        val settings = JSONObject().put("base_url","https://jetour.mychery.com:86").put("app_id","fixture-app")
            .put("app_secret","fixture-secret").put("brand","chery").put("public_key_base64",old.getString("public_key_base64"))
            .put("jetour_ntsp",ntsp.getJSONObject("profile"))
        private val publicKey = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(old.getString("public_key_base64")))) as RSAPublicKey
        private val auth = JSONObject(String(JetourSTSPClient.recover(Base64.getDecoder().decode(old.getString("auth")),publicKey),Charsets.UTF_8))
        private val key = JetourSTSPClient.derivedKey(auth.getString("aesKey"))
        val config = Config(JSONObject().put("stsp",settings))
        var list = vectors.getJSONObject("vehicles").getJSONObject("input")
        var state = vectors.getJSONObject("state").getJSONObject("input")
        val routes = mutableListOf<String>()
        val tokens = mutableListOf<String>()
        val headersLog = mutableListOf<Map<String,String>>()
        val stateByPath = mutableMapOf<String,JSONObject>()
        var routeOverride: String? = null
        var code = "200"
        var commandMode = ""
        var controls = 0
        var ntspReply = JSONObject().put("code","000000").put("body",ntsp.getJSONObject("state"))
        var ntspStatus = 200
        fun ntspPlatform(value: Any) {
            list = JSONObject().put("bindDtos",JSONArray().put(JSONObject().put("vin",ntsp.getString("vin")).put("platform",value))).put("grantDtos",JSONArray())
        }
        override fun request(method: String,url: String,headers: Map<String,String>,body: String?,timeoutMillis: Int): HTTPResponse {
            val endpoint = URL(url); val path = endpoint.path
            if (path == "/asd/v1/rt/data") {
                routes.add(path); tokens.add(headers["Authorization"] ?: "")
                assertEquals("POST",method);assertEquals("ntsp.example.invalid",endpoint.host)
                val payload = JSONObject(body!!)
                assertEquals(setOf("vin"),payload.keys().asSequence().toSet());assertEquals(ntsp.getString("vin"),payload.getString("vin"))
                assertEquals("synthetic-auth-user",headers["userId"]);assertEquals("fixture-token",headers["Authorization"])
                assertEquals("application/json",headers["Content-Type"]);assertEquals("jetour",headers["x-App-Id"])
                assertEquals("Android",headers["x-App-Sys"]);assertEquals("33",headers["x-App-Sys-Version"]);assertEquals("CheryVehicleSDK",headers["x-Mobile-Model"])
                for(name in listOf("Access_token","tenantId","channelCode","channel_code","X-BIZ-BRAND"))assertFalse(headers.containsKey(name))
                assertEquals(ProtocolCrypto.sign(payload,ntsp.getJSONObject("profile").getString("app_secret"),headers.getValue("nonce"),headers.getValue("timestamp"),"jetour"),headers["sign"])
                return HTTPResponse(ntspStatus,ntspReply.toString())
            }
            assertEquals("POST",method); assertEquals("jetour.mychery.com",endpoint.host); assertEquals(86,endpoint.port)
            assertEquals("jetour",headers["tenantId"]); assertEquals("jetour",headers["channelCode"]); assertEquals("jetour",headers["X-BIZ-BRAND"])
            routes.add(path); tokens.add(headers["Access_token"] ?: "")
            headersLog.add(headers.toMap())
            val envelope = JSONObject(body!!)
            assertEquals(path,envelope.getString("apiCode"))
            assertTrue(envelope.getString("randomstr").matches(Regex("[a-f0-9]{32}")))
            val encoded = if (path.endsWith("sdkAuth")) old.getString("auth") else {
                val request = JSONObject(String(JetourSTSPClient.aes(Base64.getDecoder().decode(envelope.getString("body")),key,false),Charsets.UTF_8))
                assertEquals("synthetic-auth-user",request.getString("userId"))
                val response = when {
                    path.endsWith("queryBindList") -> { assertEquals("JETOUR",request.getString("brandCode")); list }
                    path.endsWith("queryVehStatus") || path.endsWith("queryVehStatusEV") -> stateByPath[path] ?: state
                    path.endsWith("getVehFuns") -> JSONObject().put("vin",request.getString("vin")).put("funs",JSONArray())
                    path.endsWith("getSceneControlTask") -> JSONObject().put("vin",request.getString("vin")).put("tasks",JSONArray())
                    path.endsWith("remoteControl") -> {
                        controls++; assertEquals("fixture-model",request.getString("modelCode"))
                        if(commandMode=="password"){assertEquals("654321",request.getString("pcode"));return HTTPResponse(200,"{\"status\":\"FAILED\",\"errorCode\":\"508\",\"errorMessage\":\"车控密码错误\"}")}
                        if(commandMode=="lost")throw CheryException("transport")
                        JSONObject().put("sendId",if(commandMode=="bad-ack")"" else "fixture-command")
                    }
                    path.endsWith("/remote/result") -> JSONObject().put("vin",request.getString("vin")).put("sendId",if(commandMode=="mismatch")"other" else request.getString("sendId")).put("status",if(commandMode=="failed")"CMD_FAILED" else "CMD_SUCCEED").put("failedReason","synthetic refusal")
                    else -> error("Unexpected route")
                }
                Base64.getEncoder().encodeToString(JetourSTSPClient.aes(response.toString().toByteArray(Charsets.UTF_8),key,true))
            }
            return HTTPResponse(200,JSONObject().put("status","SUCCEED").put("errorCode",code)
                .put("apiCode",routeOverride ?: "/jetour.mychery.com:86$path").put("body",encoded).toString())
        }
    }
    @Test fun sharedRoutingRecoveryAndUnknownEnums() {
        val vectors = fixture("jetour_stsp_vectors"); val vin = "LVVTEST0000000001"
        val normalization = vectors.getJSONArray("normalizationCases")
        for (i in 0 until normalization.length()) {
            val row = normalization.getJSONObject(i)
            val value = JetourSTSPClient.normalizeState(row.getJSONObject("input"),vin)
            val expected = row.getJSONObject("expected")
            expected.keys().forEach { key ->
                val want=expected.get(key); val got=value.get(key); val label=row.getString("name")+" "+key
                when(want){
                    is JSONObject -> assertEquals(label,want.toString(),got.toString())
                    is JSONArray -> assertEquals(label,want.toString(),got.toString())
                    else -> assertEquals(label,want,got)
                }
            }
        }
        val cases = vectors.getJSONArray("stateRoutingCases")
        for (i in 0 until cases.length()) {
            val row = cases.getJSONObject(i); val fake = Fake()
            val client = JetourSTSPClient(fake.config,"fixture-token","stable-device",fake)
            val steps = row.getJSONArray("steps")
            for (j in 0 until steps.length()) {
                val step = steps.getJSONObject(j)
                fake.stateByPath["/app-vehicle/v2/appVehicle/queryVehStatus"] = step.getJSONObject("general")
                fake.stateByPath["/app-vehicle/v2/appVehicle/queryVehStatusEV"] = step.getJSONObject("ev")
                val before = fake.routes.size; val value = client.state(vin)
                val actual = fake.routes.drop(before).mapNotNull { path -> if(path.endsWith("queryVehStatus"))"general" else if(path.endsWith("queryVehStatusEV"))"ev" else null }
                val paths = step.getJSONArray("expectedPaths")
                assertEquals(row.getString("name"),(0 until paths.length()).map { paths.getString(it) },actual)
                val expected = step.getJSONObject("expected")
                expected.keys().forEach { key -> assertEquals(row.getString("name")+" "+key,expected.get(key),value.get(key)) }
            }
        }
    }
    @Test fun controlCredentialRestoreRotationAndHeaderScope() {
        val fake=Fake();val vin="LVVTEST0000000001"
        val session=JSONObject().put("version",1).put("provider","jetour").put("sdk_token","fixture-token")
            .put("device_id","stable-device").put("pwd_token","synthetic-control-A")
        val client=JetourSTSPClient.fromSession(fake.config,session,fake)
        client.state(vin);assertTrue(fake.headersLog.all { !it.containsKey("pcode_token") })
        fun submit(expected:String?) {
            client.submitControl(vin,"lock",JSONObject().put("lockType","0"),"fixture-model")
            assertEquals(expected,fake.headersLog.last()["pcode_token"])
        }
        submit("synthetic-control-A")
        client.updateCredentials("fixture-token","stable-device");submit("synthetic-control-A")
        client.updateCredentials("synthetic-next-token","stable-device");submit(null)
        client.setControlCredential("synthetic-control-B");client.setControlCredential("");submit(null)
        client.setControlCredential("synthetic-control-B");client.updateCredentials("synthetic-next-token","next-device");submit(null)
    }
    @Test fun ntspSharedSignatureRoutingAndRawState() {
        val vector=fixture("jetour_ntsp_vectors");val request=vector.getJSONObject("request");val profile=vector.getJSONObject("profile")
        assertEquals(request.getString("sign"),ProtocolCrypto.sign(request.getJSONObject("body"),profile.getString("app_secret"),request.getString("nonce"),request.getString("timestamp"),"jetour"))
        for(platform in listOf<Any>("0",0,0.0)) {
            val http=Fake();http.ntspPlatform(platform);val client=JetourSTSPClient(http.config,"fixture-token","stable-device",http)
            val raw=client.state(vector.getString("vin"));assertEquals(vector.getJSONObject("state").toString(),raw.toString())
            assertEquals("0",raw.getString("doorLock"));assertEquals("1",raw.getString("frontLeftDoor"));assertFalse(raw.has("stspRawDoorLock"))
            http.ntspReply.put("body",vector.getJSONObject("state").toString());assertEquals(raw.toString(),client.state(vector.getString("vin")).toString())
            assertEquals(2,http.routes.count{it=="/asd/v1/rt/data"});assertEquals(2,http.routes.count{it.endsWith("queryBindList")});assertFalse(http.routes.any{it.endsWith("queryVehStatusEV")})
        }
    }
    @Test fun unsupportedPlatformsAndNtspControlsNeverReachStsp() {
        for(platform in listOf<Any>(false,true,1,3,"garbage")) {
            val http=Fake();http.ntspPlatform(platform);val client=JetourSTSPClient(http.config,"fixture-token","stable-device",http)
            assertEquals("unsupported",assertThrows(CheryException::class.java){client.state(http.ntsp.getString("vin"))}.kind);assertEquals(2,http.routes.size)
        }
        val http=Fake();http.ntspPlatform("0");val client=JetourSTSPClient(http.config,"fixture-token","stable-device",http);val vin=http.ntsp.getString("vin")
        assertEquals("unsupported",assertThrows(CheryException::class.java){client.permissions(vin)}.kind)
        assertEquals("unsupported",assertThrows(CheryException::class.java){client.scenes(vin)}.kind)
        assertEquals("unsupported",assertThrows(CheryException::class.java){client.submitCommand(vin,JSONObject().put("code","FindCar"),"fixture-model")}.kind)
        assertEquals("unsupported",assertThrows(CheryException::class.java){client.commandResult(CommandTicket(vin,"fixture-command","jetour:lock",platform=2))}.kind)
        assertTrue(http.routes.all{it.endsWith("sdkAuth") || it.endsWith("queryBindList")})
    }
    @Test fun explicitStspAndNullPlatformKeepLegacyState() {
        for(platform in listOf<Any>("2",2,2.0,JSONObject.NULL)) {
            val http=Fake();http.list=JSONObject().put("bindDtos",JSONArray().put(JSONObject().put("vin","LVVTEST0000000001").put("platform",platform))).put("grantDtos",JSONArray())
            val client=JetourSTSPClient(http.config,"fixture-token","stable-device",http)
            assertEquals("0",client.state("LVVTEST0000000001").getString("doorLock"));assertEquals("/app-vehicle/v2/appVehicle/queryVehStatusEV",http.routes.last())
        }
    }
    @Test fun ntspRejectionsNeverFallbackAnd401RetiresAuthentication() {
        for(body in listOf<Any>(JSONObject().put("vin","LVVTEST0000000009"),JSONArray(),JSONObject.NULL,"not json")) {
            val http=Fake();http.ntspPlatform(0);http.ntspReply.put("body",body);val client=JetourSTSPClient(http.config,"fixture-token","stable-device",http)
            assertEquals("protocol",assertThrows(CheryException::class.java){client.state(http.ntsp.getString("vin"))}.kind);assertEquals(3,http.routes.size)
        }
        val http=Fake();http.ntspPlatform(0);val client=JetourSTSPClient(http.config,"fixture-token","stable-device",http);val vin=http.ntsp.getString("vin")
        http.ntspReply=JSONObject().put("code","DENIED").put("message","synthetic refusal")
        val error=assertThrows(JetourNTSPException::class.java){client.state(vin)}
        assertEquals("DENIED",error.code);assertEquals("synthetic refusal",error.serverMessage);assertEquals("Jetour NTSP business error",error.message)
        http.ntspStatus=401
        assertEquals("authentication",assertThrows(CheryException::class.java){client.state(vin)}.kind)
        assertEquals(1,http.routes.count{it.endsWith("sdkAuth")})
        http.ntspStatus=200;http.ntspReply=JSONObject().put("code","000000").put("body",http.ntsp.getJSONObject("state"));client.state(vin)
        assertEquals(2,http.routes.count{it.endsWith("sdkAuth")});assertFalse(http.routes.any{it.endsWith("queryVehStatusEV")})
    }
    @Test fun ntspMissingConfigurationAndUnboundVinFailBeforeRead() {
        for(profile in listOf<Any>(JSONObject.NULL,JSONObject().put("base_url","http://ntsp.example.invalid").put("brand","jetour").put("app_secret","fixture"))) {
            val http=Fake();http.ntspPlatform(0);val config=Config(JSONObject().put("stsp",JSONObject(http.settings.toString()).put("jetour_ntsp",profile)))
            val client=JetourSTSPClient(config,"fixture-token","stable-device",http)
            assertEquals("invalid_input",assertThrows(CheryException::class.java){client.state(http.ntsp.getString("vin"))}.kind);assertEquals(2,http.routes.size)
        }
        val http=Fake();val client=JetourSTSPClient(http.config,"fixture-token","stable-device",http)
        assertEquals("authentication",assertThrows(CheryException::class.java){client.state(http.ntsp.getString("vin"))}.kind);assertEquals(2,http.routes.size)
    }
    @Test fun ntspBusinessMessageFallbackUsesOnlyNonemptyStrings() {
        val cases=listOf(
            JSONObject().put("msg","actual msg refusal") to "actual msg refusal",
            JSONObject().put("message","").put("msg",42).put("description","description refusal") to "description refusal",
            JSONObject().put("message","preferred message").put("msg","other msg") to "preferred message",
            JSONObject().put("message",false).put("msg","").put("description",JSONObject.NULL) to "")
        for((fields,expected) in cases) {
            val http=Fake();http.ntspPlatform(0);http.ntspReply=fields.put("code","DENIED")
            val client=JetourSTSPClient(http.config,"fixture-token","stable-device",http)
            val error=assertThrows(JetourNTSPException::class.java){client.state(http.ntsp.getString("vin"))}
            assertEquals("DENIED",error.code);assertEquals(expected,error.serverMessage);assertEquals("Jetour NTSP business error",error.message)
            assertEquals(3,http.routes.size)
        }
    }
    @Test fun sharedJavaCryptoAndTypedStateVectors() {
        val vectors = fixture("jetour_stsp_vectors")
        val crypto = vectors.getJSONArray("crypto")
        val oldLocale = Locale.getDefault()
        try {
            Locale.setDefault(Locale("tr","TR"))
            for (i in 0 until crypto.length()) {
                val row = crypto.getJSONObject(i); val fields = row.getJSONObject("fields")
                assertEquals(row.getString("signature"),JetourSTSPClient.signature(fields.keys().asSequence().associateWith { fields.getString(it) },row.getString("appSecret")))
                val key = JetourSTSPClient.derivedKey(row.getString("aesKeyInput"))
                assertEquals(row.getString("sessionKeyHex"),key.joinToString("") { "%02x".format(Locale.ROOT,it.toInt() and 255) })
                assertEquals(row.getString("encryptedBody"),Base64.getEncoder().encodeToString(JetourSTSPClient.aes(row.getString("plainJson").toByteArray(Charsets.UTF_8),key,true)))
            }
        } finally { Locale.setDefault(oldLocale) }
        val rows = JetourSTSPClient.mergeVehicles(vectors.getJSONObject("vehicles").getJSONObject("input"))
        assertEquals(listOf("LVVTEST0000000001","LVVTEST0000000002"),rows.map { it.getString("vin") })
        assertEquals("[\"bound\",\"granted\"]",rows[0].getJSONArray("jetourListSources").toString())
        val state = JetourSTSPClient.normalizeState(vectors.getJSONObject("state").getJSONObject("input"),"LVVTEST0000000001")
        val expected = vectors.getJSONObject("state").getJSONObject("expected")
        expected.keys().forEach { assertEquals(it,expected.get(it),state.get(it)) }
    }
    @Test fun authDiscoveryStatePermissionsAndCredentialReplacement() {
        val fake = Fake(); val client = JetourSTSPClient(fake.config,"fixture-token","stable-device",fake)
        assertEquals(setOf("userId"),client.sdkAuth().keys().asSequence().toSet())
        assertEquals(2,client.vehicles().size)
        assertEquals("0",client.state("LVVTEST0000000001").getString("doorLock"))
        assertEquals("LVVTEST0000000002",client.permissions("LVVTEST0000000002").getString("vin"))
        assertEquals(1,fake.routes.count { it.endsWith("sdkAuth") })
        assertEquals(3,fake.routes.count { it.endsWith("queryBindList") })
        assertEquals("chery",fake.config.values.getJSONObject("stsp").getString("brand"))
        client.updateCredentials("fixture-next","next-device"); client.vehicles()
        assertEquals(2,fake.routes.count { it.endsWith("sdkAuth") })
        assertEquals(listOf("fixture-next","fixture-next"),fake.tokens.takeLast(2))
    }
    @Test fun emptyListWrongVinErrorCodeAndRouteNeverProceed() {
        val fake = Fake(); fake.list = JSONObject().put("bindDtos",JSONArray()).put("grantDtos",JSONArray())
        val client = JetourSTSPClient(fake.config,"fixture-token","stable-device",fake)
        try { client.state("LVVTEST0000000001"); fail() } catch (error: CheryException) { assertEquals("authentication",error.kind) }
        assertEquals(2,fake.routes.size)
        fake.list = fake.vectors.getJSONObject("vehicles").getJSONObject("input")
        try { client.state("LVVTEST0000000002"); fail() } catch (error: CheryException) { assertEquals("protocol",error.kind) }
        fake.routeOverride = "/other/route"
        try { client.vehicles(); fail() } catch (error: CheryException) { assertEquals("protocol",error.kind) }
        fake.routeOverride = null; fake.code = "503"
        try { client.vehicles(); fail() } catch (error: STSPException) { assertEquals("503",error.code) }
    }
    @Test fun duplicateWithinOneGroupIsRejectedAndPayloadAccountMismatchFails() {
        val fake = Fake(); val row = fake.list.getJSONArray("bindDtos").getJSONObject(0)
        val duplicate = JSONObject().put("bindDtos",JSONArray().put(row).put(row)).put("grantDtos",JSONArray())
        try { JetourSTSPClient.mergeVehicles(duplicate); fail() } catch (error: CheryException) { assertEquals("protocol",error.kind) }
        fake.list.put("userId","another-user")
        val client = JetourSTSPClient(fake.config,"fixture-token","stable-device",fake)
        try { client.vehicles(); fail() } catch (error: CheryException) { assertEquals("protocol",error.kind) }
        assertFalse(fake.routes.any { it.endsWith("queryVehStatusEV") })
    }
    @Test fun strictRsaRejectsEmptyTruncatedAndNoncanonicalBlocks() {
        val row = fixture("stsp_vectors")
        val key = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(row.getString("public_key_base64")))) as RSAPublicKey
        assertEquals("synthetic-auth-user",JSONObject(String(JetourSTSPClient.recover(Base64.getDecoder().decode(row.getString("auth")),key),Charsets.UTF_8)).getString("userId"))
        for (bad in listOf(ByteArray(0),byteArrayOf(0),ByteArray(256) { 0xff.toByte() },ByteArray(256))) {
            try { JetourSTSPClient.recover(bad,key); fail() } catch (error: CheryException) { assertEquals("protocol",error.kind) }
        }
    }
    @Test fun normalizedUserIdRejectsBooleanFractionOverflowAndControls() {
        assertEquals("42",JetourSTSPClient.normalizeUserID(42))
        for (invalid in listOf(true,JSONObject.NULL,-1,1.5,9_007_199_254_740_992L,"user\n")) {
            try { JetourSTSPClient.normalizeUserID(invalid); fail() } catch (error: CheryException) { assertEquals("protocol",error.kind) }
        }
    }

    @Test fun explicitControlReceiptAndUncertainty() {
        val fake=Fake();val client=JetourSTSPClient(fake.config,"fixture-token","stable-device",fake);val vin="LVVTEST0000000001"
        val ticket=client.submitControl(vin,"lock",JSONObject().put("lockType","0"),"fixture-model",beforeSubmit={pending->assertFalse(pending.accepted);assertEquals(0,fake.controls)})
        assertEquals("fixture-command",ticket.seq);assertEquals("success",client.waitForCommand(ticket,1000,10).status);assertEquals(1,fake.controls)
        fake.commandMode="failed";assertEquals("synthetic refusal",client.commandResult(ticket).message)
        fake.commandMode="mismatch";try{client.commandResult(ticket);fail()}catch(e:CheryException){assertEquals("protocol",e.kind)}
        for(mode in listOf("lost","bad-ack")){fake.commandMode=mode;val before=fake.controls;try{client.submitCommand(vin,JSONObject().put("code","FindCar").put("value",0),"fixture-model");fail()}catch(e:CheryException){assertEquals("uncertain",e.kind);assertFalse(e.ticket!!.accepted)};assertEquals(before+1,fake.controls)}
        val before=fake.controls;try{client.submitCommand(vin,JSONObject().put("code","FindCar"),"fixture-model",beforeSubmit={throw CheryException("busy")});fail()}catch(e:CheryException){assertEquals("busy",e.kind)};assertEquals(before,fake.controls)
    }
    @Test fun accountHeadersAndPortableSession() {
        val calls=mutableListOf<Pair<Map<String,String>,JSONObject>>()
        val http=object:HTTPTransport {override fun request(method:String,url:String,headers:Map<String,String>,body:String?,timeoutMillis:Int):HTTPResponse {
            calls.add(headers to JSONObject(body!!));return HTTPResponse(200,"{\"status\":200,\"data\":{\"accessToken\":\"access\",\"externalToken\":{\"sdkToken\":\"sdk\"}}}")
        }}
        val account=JetourAccountClient("stable-device",http,20_000,"java");val phone="1"+"3800000000"
        account.sendSMS(phone,JSONObject().put("verified","manual"));val session=account.loginSMS(phone,"123456");account.login(phone,"synthetic-password")
        assertFalse(calls[0].first.containsKey("tenantId"));assertEquals("manual",calls[0].second.getJSONObject("slideVerifyParam").getString("verified"))
        assertEquals("jetour",calls[1].first["channelCode"]);assertEquals("stable-device",calls[1].second.getString("deviceId"));assertFalse(session.has("password"));assertEquals("sdk",session.getString("sdk_token"))
        JetourSTSPClient.fromSession(Fake().config,session,http)
    }

    @Test fun controlCredential508IsNotRetriedOrMadeUncertain() {
        val http=Fake();http.commandMode="password";val client=JetourSTSPClient(http.config,"fixture-token","stable-device",http)
        try{client.submitControl("LVVTEST0000000001","lock",JSONObject().put("lockType","0"),"fixture-model","654321");fail()}catch(e:STSPException){assertEquals("508",e.code);assertEquals("车控密码错误",e.serverMessage)}
        assertEquals(1,http.controls)
    }
}
