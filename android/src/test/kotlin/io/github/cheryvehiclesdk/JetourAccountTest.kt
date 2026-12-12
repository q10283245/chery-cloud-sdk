package io.github.cheryvehiclesdk

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.net.URL
import java.net.URLDecoder
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

class JetourAccountTest {
    private class Server(val mode: String = "") : HTTPTransport {
        val routes=mutableListOf<String>()
        private fun decrypt(raw:ByteArray,key:ByteArray,iv:ByteArray):String {
            val cipher=Cipher.getInstance("AES/CBC/PKCS5Padding");cipher.init(Cipher.DECRYPT_MODE,SecretKeySpec(key,"AES"),IvParameterSpec(iv));return String(cipher.doFinal(raw),Charsets.UTF_8)
        }
        private fun outer(value:String):Pair<String,ByteArray> {
            val raw=Base64.getDecoder().decode(value.replace('-','+'));val iv=raw.copyOfRange(0,16)
            return decrypt(raw.copyOfRange(16,raw.size),Base64.getDecoder().decode("vVfnp9ozfDQyonMKuqgZUWjtdV+7PtBqtMCwJqz2HKQ="),iv) to iv
        }
        override fun request(method:String,url:String,headers:Map<String,String>,body:String?,timeoutMillis:Int):HTTPResponse {
            val endpoint=URL(url);val route=endpoint.path;routes.add(route)
            assertEquals("POST",method);assertEquals("uaa-consumer.jetour.com.cn",endpoint.host);assertEquals("true",headers["encryptFlag"])
            listOf("tenantId","channelCode","X-BIZ-BRAND").forEach { assertFalse(headers.containsKey(it)) }
            val (query,qiv)=outer(URLDecoder.decode(endpoint.query.substringAfter("encryptParam="),"UTF-8"));val (plain,biv)=outer(body!!)
            assertEquals("access_token=&terminal=3",query);assertFalse(qiv.contentEquals(biv));val fields=JSONObject(plain);assertEquals(3,fields.getInt("terminal"))
            var status=200;var data:Any=JSONObject.NULL
            when(route){
                "/api/v1/common/mobile/sms" -> assertEquals(if(fields.has("slideVerifyParam"))3 else 2,fields.length())
                "/api/v1/common/secret" -> {
                    assertEquals("aes",fields.getString("algorithm"));data=JSONObject().put("random",if(mode=="bad-material")"bad" else "0123456789abcdef").put("iv","abcdef0123456789")
                    if(mode=="rejected"){status=400;data=JSONObject.NULL};if(mode=="lost")throw CheryException("transport")
                }
                "/api/v1/uaa/mobile/mobile-code-login","/api/v1/uaa/mobile/token/secret" -> {
                    assertEquals(2,fields.getInt("source"));assertEquals("stable-app-device",fields.getString("deviceId"));assertEquals("android",fields.getString("devicePlatform"));assertFalse(fields.has("deviceType"));assertEquals("manual",fields.getJSONObject("slideVerifyParam").getString("verified"))
                    val password=route.contains("/token/");val encrypted=fields.getString(if(password)"password" else "verificationCode")
                    assertEquals((if(password)"test-pass" else "001234")+"|0123456789abcdef",decrypt(Base64.getDecoder().decode(encrypted),"0123456789abcdef".toByteArray(),"abcdef0123456789".toByteArray()))
                    if(password)assertEquals("bigapp",fields.getString("client_id"))else assertFalse(fields.getBoolean("isCreatePassword"))
                    data=JSONObject().put("accessToken","access").put("externalToken",JSONObject().put("sdkToken","sdk"))
                }
                else -> error("Unexpected route")
            }
            return HTTPResponse(200,JSONObject().put("status",status).put("error",JSONObject.NULL).put("message",JSONObject.NULL).put("data",data).toString())
        }
    }
    @Test fun appDefaultEncryptsQueryBodyAndSecret() {
        val http=Server();val client=JetourAccountClient("stable-app-device",http);val phone="1"+"3800000000";val proof=JSONObject().put("verified","manual")
        client.sendSMS(phone);client.sendSMS(phone,proof);val session=client.loginSMS(phone,"001234",proof);client.login(phone,"test-pass",proof)
        assertEquals("sdk",session.getString("sdk_token"));assertFalse(session.has("password"));assertEquals(6,http.routes.size)
    }
    @Test fun rejectedOrMalformedSecretNeverContinuesOrFallsBack() {
        for(mode in listOf("rejected","bad-material","lost")){
            val http=Server(mode);val client=JetourAccountClient("stable-app-device",http)
            try{client.loginSMS("1"+"3800000000","001234");fail()}catch(e:STSPException){assertEquals("rejected",mode);assertEquals("400",e.code)}catch(e:CheryException){assertNotEquals("rejected",mode)}
            assertEquals(1,http.routes.size)
        }
    }
}
