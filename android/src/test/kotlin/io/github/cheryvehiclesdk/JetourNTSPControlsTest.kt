package io.github.cheryvehiclesdk

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.net.URI
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.interfaces.RSAPublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import javax.crypto.Cipher

class JetourNTSPControlsTest {
    private fun fixture(name: String) = JSONObject(javaClass.getResourceAsStream("/$name.json")!!.bufferedReader().use { it.readText() })
    private val vin = "LAAAAAAAAAAAAAAAA"
    private data class Call(val path: String,val headers: Map<String,String>,val body: JSONObject)
    private inner class Fake: HTTPTransport {
        val vector = fixture("jetour_ntsp_vectors")
        private val old = fixture("stsp_vectors")
        val settings = JSONObject().put("base_url","https://jetour.mychery.com:86").put("app_id","fixture-app").put("app_secret","fixture-secret")
            .put("public_key_base64",old.getString("public_key_base64")).put("jetour_ntsp",vector.getJSONObject("profile"))
        val config = Config(JSONObject().put("stsp",settings))
        private val key = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        private val authKey = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(old.getString("public_key_base64")))) as RSAPublicKey
        private val auth = JSONObject(String(JetourSTSPClient.recover(Base64.getDecoder().decode(old.getString("auth")),authKey),Charsets.UTF_8))
        private val aes = JetourSTSPClient.derivedKey(auth.getString("aesKey"))
        var platform: Any = 0
        var mode = ""
        var ttl: Any = "60000"
        var publicKey = Base64.getEncoder().encodeToString(key.public.encoded)
        var result = "2"
        var hasAsy = "0"
        val calls = mutableListOf<Call>()
        override fun request(method: String,url: String,headers: Map<String,String>,body: String?,timeoutMillis: Int): HTTPResponse {
            assertEquals("POST",method)
            val path = URI(url).path; val payload = JSONObject(body!!)
            calls.add(Call(path,headers.toMap(),payload))
            if (path.endsWith("sdkAuth")) return stsp(old.getString("auth"))
            if (path.endsWith("queryBindList")) {
                assertFalse(headers.containsKey("x-Rc-Pwd"))
                if (mode == "list401") return HTTPResponse(401,"")
                val list = JSONObject().put("bindDtos",JSONArray().put(JSONObject().put("vin",vin).put("platform",platform))).put("grantDtos",JSONArray())
                return stsp(Base64.getEncoder().encodeToString(JetourSTSPClient.aes(list.toString().toByteArray(Charsets.UTF_8),aes,true)))
            }
            assertEquals("ntsp.example.invalid",URI(url).host)
            assertEquals("fixture-token",headers["Authorization"]);assertEquals("synthetic-auth-user",headers["userId"])
            assertEquals("application/json",headers["Content-Type"]);assertEquals("jetour",headers["x-App-Id"])
            assertEquals("Android",headers["x-App-Sys"]);assertEquals("33",headers["x-App-Sys-Version"]);assertEquals("CheryVehicleSDK",headers["x-Mobile-Model"])
            assertEquals(ProtocolCrypto.sign(payload,vector.getJSONObject("profile").getString("app_secret"),headers.getValue("nonce"),headers.getValue("timestamp"),"jetour"),headers["sign"])
            for (name in listOf("Access_token","tenantId","channelCode","pcode_token","pwd_token")) assertFalse(headers.containsKey(name))
            val control = path in ControlCatalog.paths.values
            if (!control) assertFalse(headers.containsKey("x-Rc-Pwd"))
            var response: Any = JSONObject.NULL
            if (control) {
                assertNotNull(headers["x-Rc-Pwd"])
                when(mode) {
                    "ack-scalar" -> return HTTPResponse(200,"{\"code\":\"A00079\",\"body\":42}")
                    "ack-string" -> return HTTPResponse(200,"{\"code\":\"000000\",\"body\":\"not JSON\"}")
                    "lost" -> throw CheryException("transport")
                    "malformed" -> return HTTPResponse(200,"not JSON")
                    "oversize" -> return HTTPResponse(200,"x".repeat(1_048_577))
                    "missing-code" -> return HTTPResponse(200,"{\"body\":null}")
                    "empty-code" -> return HTTPResponse(200,"{\"code\":\"\",\"body\":null}")
                    "object-code" -> return HTTPResponse(200,"{\"code\":{},\"body\":null}")
                    "401","500","302" -> return HTTPResponse(mode.toInt(),"")
                    "denied" -> return HTTPResponse(200,"{\"code\":\"A08980\",\"message\":\"synthetic refusal\"}")
                }
            } else when(path) {
                "/asd/v1/password/getPublicKey" -> {
                    assertEquals(setOf("channelCode"),payload.keys().asSequence().toSet());assertEquals("jetour",payload.getString("channelCode"))
                    response = JSONObject().put("publicKey",publicKey).put("expiresIn",999)
                }
                "/asd/v1/password/valid" -> {
                    assertEquals(setOf("tid","channelCode","password","type"),payload.keys().asSequence().toSet())
                    assertEquals("synthetic-auth-user",payload.getString("tid"));assertEquals("jetour",payload.getString("channelCode"));assertEquals(0,payload.getInt("type"))
                    val cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");cipher.init(Cipher.DECRYPT_MODE,key.private)
                    assertEquals("123456",String(cipher.doFinal(Base64.getDecoder().decode(payload.getString("password"))),Charsets.UTF_8))
                    assertNotEquals("123456",payload.getString("password"))
                    if (mode == "pin-denied") return HTTPResponse(200,"{\"code\":\"PIN_REFUSED\",\"msg\":\"synthetic PIN refusal\"}")
                    response = JSONObject().put("jtwToken","synthetic-ntsp-control").put("expiresIn",ttl)
                }
                "/asd/v1/vehicle/control/result" -> {
                    assertEquals(setOf("vin","seq"),payload.keys().asSequence().toSet())
                    response = if (mode == "pending") "" else JSONObject().put("content",JSONObject().put("vin",if(mode=="cross-vin")"LVVTEST0000000009" else vin)
                        .put("serviceType","5A01").put("data",JSONObject().put("seq",if(mode=="cross-seq")"other" else payload.getString("seq"))
                            .put("result",result).put("hasAsy",hasAsy).put("resultTime","synthetic-time").put("reason",JSONArray().put("synthetic reason"))))
                    if(mode=="string-body") response=response.toString()
                }
                "/asd/v1/rt/data" -> response = vector.getJSONObject("state")
                else -> error("Unexpected NTSP route")
            }
            if(mode=="pin-string" && path.startsWith("/asd/v1/password/")) response=response.toString()
            return HTTPResponse(200,JSONObject().put("code",if(control)"A00079" else "000000").put("body",response).toString())
        }
        private fun stsp(encoded: String) = HTTPResponse(200,JSONObject().put("status","SUCCEED").put("errorCode","200").put("body",encoded).toString())
    }
    private fun client(http: Fake) = JetourSTSPClient(http.config,"fixture-token","stable-device",http,pcodeToken="synthetic-stsp-only")
    private fun auth(block: () -> Unit) { assertEquals("authentication",assertThrows(CheryException::class.java,block).kind) }
    @Test fun sharedSignaturesFixedBodiesAndReceiptEnums() {
        val http=Fake();val client=client(http);client.setNTSPControlCredential("synthetic-ntsp-control",60000)
        var previous=""
        val vector=http.vector;val rows=vector.getJSONArray("controls")
        for(i in 0 until rows.length()) {
            val row=rows.getJSONObject(i)
            assertEquals(row.getString("sign"),ProtocolCrypto.sign(row.getJSONObject("body"),vector.getJSONObject("profile").getString("app_secret"),vector.getJSONObject("request").getString("nonce"),vector.getJSONObject("request").getString("timestamp"),"jetour"))
            var pending: CommandTicket?=null
            val ticket=client.submitNTSPControl(vin,row.getString("action")) { p ->
                pending=p;assertFalse(p.accepted);assertEquals(0,p.platform);assertEquals("jetour-ntsp:"+row.getString("action"),p.action)
            }
            assertEquals(pending!!.seq,ticket.seq);assertTrue(ticket.accepted);assertTrue(ticket.seq>previous);previous=ticket.seq
            val call=http.calls.last();assertEquals(row.getString("path"),call.path);assertEquals("synthetic-ntsp-control",call.headers["x-Rc-Pwd"])
            val expected=JSONObject(row.getJSONObject("fields").toString()).put("vin",vin).put("seq",ticket.seq).put("clientType",1)
            assertEquals(expected.keys().asSequence().toSet(),call.body.keys().asSequence().toSet())
            expected.keys().forEach { assertEquals(expected.get(it),call.body.get(it)) }
            val receipts=vector.getJSONArray("control_receipts")
            for(j in 0 until receipts.length()) {
                val receipt=receipts.getJSONObject(j);http.result=receipt.getString("result");http.hasAsy=receipt.getString("hasAsy")
                val result=client.commandResult(ticket)
                assertEquals(receipt.getString("status"),result.status);assertEquals(http.result,result.resultCode);assertEquals("synthetic-time",result.resultTime)
                assertEquals("synthetic reason",result.reasons.getString(0))
            }
            http.result="2";http.hasAsy="0";http.mode="string-body";assertEquals("success",client.waitForCommand(ticket,1000,10).status);http.mode=""
        }
    }
    @Test fun normalRSAExchangeCacheTTLAndHeaderScope() {
        val http=Fake();val client=client(http);http.mode="pin-string"
        val metadata=client.verifyNTSPControlPassword(vin,"123456")
        assertEquals(60000,metadata.getInt("cache_expires_in_ms"));assertTrue(metadata.getBoolean("reusable"));assertFalse(metadata.has("jtwToken"))
        client.submitNTSPControl(vin,"find_car");client.submitNTSPControl(vin,"lock");client.state(vin)
        assertEquals(2,http.calls.count{it.path.startsWith("/asd/v1/password/")})
        assertTrue(http.calls.filter{!it.path.startsWith("/asc/")}.all{!it.headers.containsKey("x-Rc-Pwd")})
        for(value in listOf<Any>(JSONObject.NULL,true,0,-1,1.5,604800001,"1e3","１２","9999999999999999999999999999")) assertEquals(0L,JetourSTSPClient.ntspCacheTTL(value))
        assertEquals(604800000L,JetourSTSPClient.ntspCacheTTL("604800000"))
        http.ttl=JSONObject.NULL
        val one=client.verifyNTSPControlPassword(vin,"123456");assertEquals(0,one.getInt("cache_expires_in_ms"));assertFalse(one.getBoolean("reusable"))
        client.submitNTSPControl(vin,"unlock");auth{client.submitNTSPControl(vin,"unlock")}
    }
    @Test fun lifecycleCallbackFailureExpiryRotationAndClose() {
        val http=Fake();val client=client(http);client.setNTSPControlCredential("one-use")
        assertEquals("busy",assertThrows(CheryException::class.java){client.submitNTSPControl(vin,"lock"){throw CheryException("busy")}}.kind)
        assertEquals(0,http.calls.count{it.path.startsWith("/asc/")});client.submitNTSPControl(vin,"lock");auth{client.submitNTSPControl(vin,"lock")}
        client.setNTSPControlCredential("reusable",60000);client.updateCredentials("fixture-token","stable-device");client.submitNTSPControl(vin,"lock")
        client.updateCredentials("fixture-token","next-device");auth{client.submitNTSPControl(vin,"lock")}
        client.setNTSPControlCredential("short",50);auth{client.submitNTSPControl(vin,"lock"){Thread.sleep(80)}}
        client.setNTSPControlCredential("close-during-callback");auth{client.submitNTSPControl(vin,"lock"){client.close()}}
        auth{client.vehicles()}
    }
    @Test fun definiteRejectionUncertainNoRetryAnd401() {
        for(mode in listOf("denied","lost","malformed","oversize","500","302","401","missing-code","empty-code","object-code")) {
            val http=Fake();val client=client(http);http.mode=mode;client.setNTSPControlCredential("one-use")
            if(mode=="denied") {
                val error=assertThrows(JetourNTSPException::class.java){client.submitNTSPControl(vin,"lock")};assertEquals("A08980",error.code);assertEquals("synthetic refusal",error.serverMessage)
            } else {
                val error=assertThrows(CheryException::class.java){client.submitNTSPControl(vin,"lock")}
                assertEquals(if(mode=="401")"authentication" else "uncertain",error.kind)
                if(mode!="401") { assertFalse(error.ticket!!.accepted);assertEquals("jetour-ntsp:lock",error.ticket.action);assertTrue(error.ticket.seq.startsWith(vin+"-")) }
            }
            assertEquals(1,http.calls.count{it.path.startsWith("/asc/")});http.mode="";auth{client.submitNTSPControl(vin,"lock")}
        }
        val http=Fake();val client=client(http);client.setNTSPControlCredential("reusable",60000);http.mode="list401"
        auth{client.vehicles()};http.mode="";auth{client.submitNTSPControl(vin,"lock")}
    }
    @Test fun ticketVehicleAndInputValidation() {
        val http=Fake();val client=client(http)
        for(action in listOf("engine_on","engine_off","window","raw","")) assertEquals("unsupported",assertThrows(CheryException::class.java){client.submitNTSPControl(vin,action)}.kind)
        assertTrue(http.calls.isEmpty())
        for(value in listOf("bad\n","nonasciié","with space","x".repeat(4097))) assertEquals("invalid_input",assertThrows(CheryException::class.java){client.setNTSPControlCredential(value)}.kind)
        for(ttl in listOf(-1L,604800001L)) assertEquals("invalid_input",assertThrows(CheryException::class.java){client.setNTSPControlCredential("token",ttl)}.kind)
        for(pin in listOf("","bad\n","中文","x".repeat(65))) assertEquals("invalid_input",assertThrows(CheryException::class.java){client.verifyNTSPControlPassword(vin,pin)}.kind)
        for(ticket in listOf(CommandTicket(vin,"$vin-1","jetour-ntsp:unknown",platform=0),CommandTicket(vin,"$vin-1x","jetour-ntsp:lock",platform=0),CommandTicket(vin,"$vin-1","jetour-ntsp:lock",platform=2))) {
            assertEquals("invalid_input",assertThrows(CheryException::class.java){client.commandResult(ticket)}.kind)
        }
        client.setNTSPControlCredential("one-use");http.platform=2
        assertEquals("unsupported",assertThrows(CheryException::class.java){client.submitNTSPControl(vin,"lock")}.kind)
        http.platform=0;val ticket=client.submitNTSPControl(vin,"lock")
        for(mode in listOf("cross-vin","cross-seq")) { http.mode=mode;assertEquals("protocol",assertThrows(CheryException::class.java){client.commandResult(ticket)}.kind) }
        http.mode="pending";assertEquals("pending",client.commandResult(ticket).status)
    }
    @Test fun RSAKeyBoundsMalformedKeyAndFailedVerificationNeverControls() {
        for(bits in listOf(2048,4096)) {
            val pair=KeyPairGenerator.getInstance("RSA").apply{initialize(bits)}.generateKeyPair()
            assertEquals(bits,JetourSTSPClient.ntspPublicKey(Base64.getEncoder().encodeToString(pair.public.encoded)).modulus.bitLength())
        }
        val weak=KeyPairGenerator.getInstance("RSA").apply{initialize(1024)}.generateKeyPair()
        for(encoded in listOf("not base64",Base64.getEncoder().encodeToString(byteArrayOf(0x30,0x81.toByte())),Base64.getEncoder().encodeToString(weak.public.encoded))) {
            assertEquals("protocol",assertThrows(CheryException::class.java){JetourSTSPClient.ntspPublicKey(encoded)}.kind)
        }
        val http=Fake();val client=client(http);http.publicKey="broken"
        assertEquals("protocol",assertThrows(CheryException::class.java){client.verifyNTSPControlPassword(vin,"123456")}.kind)
        assertEquals(0,http.calls.count{it.path.endsWith("/valid")});assertEquals(0,http.calls.count{it.path.startsWith("/asc/")})
    }
    @Test fun acceptedControlAckIgnoresAttachedBody() {
        val http=Fake();val client=client(http);client.setNTSPControlCredential("reusable",60000)
        for(mode in listOf("ack-scalar","ack-string")) { http.mode=mode;assertTrue(client.submitNTSPControl(vin,"lock").accepted) }
    }
    @Test fun explicitNullAnd5A02IdentityMismatchesAreRejected() {
        val ticket=CommandTicket(vin,"$vin-1","jetour-ntsp:lock",platform=0)
        for(body in listOf(null,JSONObject(),JSONObject().put("content",JSONObject()),JSONObject().put("content",JSONObject().put("data",JSONObject())))) {
            assertEquals("pending",JetourSTSPClient.ntspResult(body,ticket).status)
        }
        for((field,value) in listOf("vin" to JSONObject.NULL,"vin" to "LVVTEST0000000009","seq" to JSONObject.NULL,"seq" to "other")) {
            val content=JSONObject().put("serviceType","5A02").put("vin",vin)
            val data=JSONObject().put("seq",ticket.seq).put("result","2")
            if(field=="vin")content.put(field,value) else data.put(field,value)
            content.put("data",data)
            assertEquals("protocol",assertThrows(CheryException::class.java){JetourSTSPClient.ntspResult(JSONObject().put("content",content),ticket)}.kind)
        }
        val body=JSONObject().put("content",JSONObject().put("vin",vin).put("data",JSONObject().put("seq",ticket.seq).put("result",2).put("hasAsy",true)))
        assertEquals("success",JetourSTSPClient.ntspResult(body,ticket).status)
    }
    @Test fun failedVerificationRetiresOldToken() {
        for(mode in listOf("pin-denied","bad-key")) {
            val http=Fake();val client=client(http);client.setNTSPControlCredential("old",60000)
            if(mode=="bad-key")http.publicKey="broken" else http.mode=mode
            if(mode=="pin-denied")assertEquals("PIN_REFUSED",assertThrows(JetourNTSPException::class.java){client.verifyNTSPControlPassword(vin,"123456")}.code)
            else assertEquals("protocol",assertThrows(CheryException::class.java){client.verifyNTSPControlPassword(vin,"123456")}.kind)
            http.mode="";auth{client.submitNTSPControl(vin,"lock")}
            assertEquals(0,http.calls.count{it.path.startsWith("/asc/")})
        }
    }
    @Test fun allCatalogAndExtraCasesUseSharedPathsFieldsSigningAndReceipts() {
        val http=Fake();val client=client(http);val catalog=http.vector.getJSONArray("catalog_controls");val extra=http.vector.getJSONArray("catalog_extra_cases")
        assertEquals(53,catalog.length())
        assertEquals(ControlCatalog.paths.keys,(0 until catalog.length()).map{catalog.getJSONObject(it).getString("action")}.toSet())
        assertEquals(47,(0 until catalog.length()).map{catalog.getJSONObject(it).getString("path")}.toSet().size)
        client.setNTSPControlCredential("catalog-credential",60000)
        var previous=""
        val rows=(0 until catalog.length()).map{catalog.getJSONObject(it)}+(0 until extra.length()).map{extra.getJSONObject(it)}
        for(row in rows) {
            val action=row.getString("action")
            var pending: CommandTicket?=null
            val ticket=client.submitNTSPCommand(vin,action,row.getJSONObject("params")){p->pending=p;assertFalse(p.accepted);assertEquals(0,p.platform);assertEquals("jetour-ntsp:"+action,p.action)}
            assertTrue(ticket.accepted);assertEquals(pending!!.seq,ticket.seq);assertTrue(ticket.seq>previous);previous=ticket.seq
            val call=http.calls.last();assertEquals(row.getString("path"),call.path);assertEquals("catalog-credential",call.headers["x-Rc-Pwd"])
            val fields=JSONObject(row.getJSONObject("fields").toString()).put("vin",vin).put("seq",ticket.seq).put("clientType",1)
            assertEquals(fields.keys().asSequence().toSet(),call.body.keys().asSequence().toSet())
            fields.keys().forEach { k -> assertEquals(fields.get(k).toString(),call.body.get(k).toString());assertEquals(fields.get(k).javaClass,call.body.get(k).javaClass) }
            assertEquals("success",client.commandResult(ticket).status)
            assertEquals("/asd/v1/vehicle/control/result",http.calls.last().path);assertFalse(http.calls.last().headers.containsKey("x-Rc-Pwd"))
        }
        assertEquals(rows.size,http.calls.count{it.path in ControlCatalog.paths.values})
        assertEquals(rows.size,http.calls.count{it.path=="/asd/v1/vehicle/control/result"})
        assertEquals(1,http.calls.count{it.path.endsWith("sdkAuth")});assertEquals(rows.size*2,http.calls.count{it.path.endsWith("queryBindList")})
    }
    @Test fun catalogRejectsUnknownReservedTypesBranchesAndSemanticInputsBeforeHTTP() {
        val http=Fake();val client=client(http)
        val invalid=listOf(
            "engine" to JSONObject().put("controlType",1).put("times",5),
            "engine" to JSONObject().put("controlType","1"),"engine" to JSONObject().put("controlType","1").put("times",0),
            "engine" to JSONObject().put("controlType","1").put("times","5"),"engine" to JSONObject().put("controlType","2"),
            "tailgate" to JSONObject().put("controlType","2"),"window" to JSONObject().put("controlType","3"),
            "window" to JSONObject().put("lfType","1"),"sunroof" to JSONObject().put("skylightType",1).put("controlType","0"),
            "air" to JSONObject().put("airControlType","1"),"air" to JSONObject().put("airControlType","1").put("times","0"),
            "front_windshield" to JSONObject().put("frontWindshieldHeat","1"),"seat" to JSONObject(),"seat" to JSONObject().put("times",5),
            "seat" to JSONObject().put("mSeatHeating","4"),"seat" to JSONObject().put("thrLeftSeatAiry","5"),
            "battery_equal" to JSONObject().put("code","other"),"quick_go_home" to JSONObject().put("value","1"),
            "cooling_control" to JSONObject().put("mainSwitch",1).put("temperature","24"))
        for((action,params) in invalid)assertThrows(IllegalArgumentException::class.java){client.submitNTSPCommand(vin,action,params)}
        for(field in listOf("vin","seq","clientType","url"))assertThrows(IllegalArgumentException::class.java){client.submitNTSPCommand(vin,"air",JSONObject().put(field,"override"))}
        for(action in listOf("raw","/asc/v1/vc/engineControl","https://other.example.invalid/control",""))assertEquals("unsupported",assertThrows(CheryException::class.java){client.submitNTSPCommand(vin,action)}.kind)
        assertEquals("invalidInput",assertThrows(CheryException::class.java){client.submitNTSPCommand("invalid","air")}.kind)
        assertTrue(http.calls.isEmpty())
    }
    @Test fun catalogSharesSingleUseCredentialCallbackExpiryAndSessionProtection() {
        val http=Fake();val client=client(http)
        auth{client.submitNTSPCommand(vin,"engine",JSONObject().put("controlType","0"))}
        client.setNTSPControlCredential("one-use")
        assertEquals("busy",assertThrows(CheryException::class.java){client.submitNTSPCommand(vin,"engine",JSONObject().put("controlType","0")){throw CheryException("busy")}}.kind)
        assertEquals(0,http.calls.count{it.path=="/asc/v1/vc/engineControl"})
        val params=JSONObject().put("controlType","0")
        client.submitNTSPCommand(vin,"engine",params){params.put("controlType","1").put("vin","LVVTEST0000000009")}
        assertEquals("0",http.calls.last().body.getString("controlType"));assertEquals(vin,http.calls.last().body.getString("vin"))
        auth{client.submitNTSPControl(vin,"lock")}
        client.setNTSPControlCredential("short",50);auth{client.submitNTSPCommand(vin,"voltage",JSONObject().put("controlType","0")){Thread.sleep(80)}}
        client.setNTSPControlCredential("reusable",60000);client.updateCredentials("fixture-token","next-device")
        auth{client.submitNTSPCommand(vin,"voltage",JSONObject().put("controlType","0"))}
        client.setNTSPControlCredential("close-during-callback");auth{client.submitNTSPCommand(vin,"voltage",JSONObject().put("controlType","0")){client.close()}}
        assertEquals(0,http.calls.count{it.path=="/asc/v3/vc/voltage"})
    }
    @Test fun catalogBusinessUncertainAndVehicleBindingNeverFallback() {
        for(mode in listOf("denied","lost","malformed","401","500")) {
            val http=Fake();val client=client(http);client.setNTSPControlCredential("one-use");http.mode=mode
            if(mode=="denied")assertEquals("A08980",assertThrows(JetourNTSPException::class.java){client.submitNTSPCommand(vin,"engine",JSONObject().put("controlType","0"))}.code)
            else {
                val error=assertThrows(CheryException::class.java){client.submitNTSPCommand(vin,"engine",JSONObject().put("controlType","0"))}
                assertEquals(if(mode=="401")"authentication" else "uncertain",error.kind)
                if(mode!="401") {assertFalse(error.ticket!!.accepted);assertEquals("jetour-ntsp:engine",error.ticket.action);assertTrue(error.ticket.seq.startsWith(vin+"-"))}
            }
            assertEquals(1,http.calls.count{it.path=="/asc/v1/vc/engineControl"})
            assertFalse(http.calls.any{it.path=="/asc/v3/vc/voltage" || it.path.endsWith("remoteControl")})
        }
        val http=Fake();val client=client(http);client.setNTSPControlCredential("one-use");http.platform=2
        assertEquals("unsupported",assertThrows(CheryException::class.java){client.submitNTSPCommand(vin,"air")}.kind)
        http.platform=0;auth{client.submitNTSPCommand("LVVTEST0000000009","air")}
        assertTrue(http.calls.all{it.path.endsWith("sdkAuth") || it.path.endsWith("queryBindList")})
        val restored=CommandTicket(vin,"$vin-123","jetour-ntsp:engine",accepted=false,platform=0)
        assertEquals("success",client.commandResult(restored).status)
    }

}
