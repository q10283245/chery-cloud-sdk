package io.github.cheryvehiclesdk

import org.json.JSONObject
import java.net.URLEncoder
import java.util.Base64

/** Explicit account operations; invoke on a worker thread. */
class JetourAccountClient(
    private val deviceId: String,
    private val transport: HTTPTransport,
    private val timeoutMillis: Int,
    private val profile: String
) {
    @JvmOverloads constructor(deviceId: String, transport: HTTPTransport = NativeHTTPTransport(), timeoutMillis: Int = 20_000) : this(deviceId,transport,timeoutMillis,"app")
    init {
        require(Regex("[\\x21-\\x7e]{1,256}").matches(deviceId))
        require(timeoutMillis in 1..120_000 && profile in setOf("app", "java"))
    }
    override fun toString() = "JetourAccountClient([redacted])"
    private fun phone(value: String) { require(Regex("1[3-9][0-9]{9}").matches(value)) }
    private fun verification(value: Any?, login: Boolean = false) {
        require(value == null || value is JSONObject || (profile == "java" && !login && value is String))
        require(!(profile == "java" && login && value != null))
    }
    private fun post(path: String, body: JSONObject): JSONObject {
        val headers = mutableMapOf("Content-Type" to "application/json; charset=UTF-8", "Accept" to "application/json, text/plain, */*", "agent" to "android")
        var url = "https://uaa-consumer.jetour.com.cn" + path
        val wire: String
        if (profile == "java") {
            headers.putAll(mapOf("User-Agent" to "okhttp/4.12.0", "request-channel" to "app", "appVersion" to "3.2.92", "appVersionCode" to "30292"))
            if (path != "/api/v1/common/mobile/sms") headers.putAll(mapOf("tenantId" to "jetour", "channelCode" to "jetour", "X-BIZ-BRAND" to "jetour"))
            wire = body.toString()
        } else {
            headers.putAll(mapOf("Accept-Language" to "zh-CN,zh;q=0.9", "encryptFlag" to "true", "App-Version" to "3.2.93",
                "App-Bundle-Id" to "com.jetour.traveller", "App-Build-Number" to "26113001", "App-OS" to "Android", "App-OS-Version" to "33", "App-Device-Model" to "generic"))
            val fields = JSONObject(body.toString()).put("terminal", 3)
            val key = Base64.getDecoder().decode(BODY_KEY)
            wire = ProtocolCrypto.appEncrypt(fields.toString(), key)
            url += "?encryptParam=" + URLEncoder.encode(ProtocolCrypto.appEncrypt("access_token=&terminal=3", key), "UTF-8")
        }
        val response = transport.request("POST", url, headers, wire, timeoutMillis)
        if (response.status != 200) throw CheryException("http", response.status.toString())
        if (response.body.toByteArray().size > 1_048_576) throw CheryException("protocol")
        val result = try { JSONObject(response.body) } catch (_: Exception) { throw CheryException("protocol") }
        val status = text(result, "status")
        if (status != "200" && !(profile == "java" && status == "SUCCEED")) {
            val message = listOf("message", "msg", "error").mapNotNull { result.opt(it) as? String }.filter { it.isNotEmpty() }.distinct().joinToString("；")
            throw STSPException(status.ifEmpty { text(result,"code").ifEmpty { "missing" } },message,"")
        }
        return result
    }
    @Synchronized fun sendSMS(phone: String, slideVerifyParam: Any? = null) {
        phone(phone); verification(slideVerifyParam)
        val body = JSONObject().put("mobile", phone)
        if (profile == "java") body.put("template", "register_verification_code").put("slideVerifyParam", slideVerifyParam ?: JSONObject.NULL).put("version", "3.2.92")
        else if (slideVerifyParam != null) body.put("slideVerifyParam", if(slideVerifyParam is JSONObject)JSONObject(slideVerifyParam.toString()) else slideVerifyParam)
        post("/api/v1/common/mobile/sms", body)
    }
    private fun session(response: JSONObject): JSONObject {
        val data = response.optJSONObject("data") ?: throw CheryException("protocol")
        val sdk = data.optJSONObject("externalToken")?.let { text(it,"sdkToken") } ?: ""
        val access = text(data,"accessToken")
        if (listOf(sdk, access).any { !Regex("[\\x21-\\x7e]{1,8192}").matches(it) }) throw CheryException("protocol")
        val candidates = listOf(data.opt("pwdToken"),data.opt("pcodeToken"),data.optJSONObject("externalToken")?.opt("pwdToken"))
        val pwd = candidates.firstOrNull { it is String && it.isNotEmpty() } as? String ?: ""
        val usablePwd = if (Regex("[\\x21-\\x7e]{1,4096}").matches(pwd)) pwd else ""
        return JSONObject().put("version",1).put("provider","jetour").put("device_id",deviceId).put("sdk_token",sdk).put("access_token",access).put("pwd_token",usablePwd)
    }
    private fun appLogin(phone: String, secret: String, password: Boolean, proof: JSONObject?): JSONObject {
        val material = post("/api/v1/common/secret",JSONObject().put("algorithm","aes").put("username",phone)).optJSONObject("data") ?: throw CheryException("protocol")
        val random = text(material,"random"); val iv = text(material,"iv")
        if (random.toByteArray().size !in listOf(16,24,32) || iv.toByteArray().size != 16) throw CheryException("protocol")
        val encoded = ProtocolCrypto.password(secret,random,iv)
        val body = if (password) JSONObject().put("username",phone).put("password",encoded).put("client_id","bigapp") else JSONObject().put("mobile",phone).put("verificationCode",encoded).put("isCreatePassword",false)
        body.put("slideVerifyParam",proof ?: JSONObject.NULL).put("source",2).put("deviceModel","generic").put("version","3.2.93")
            .put("devicePlatform","android").put("deviceBrand","generic").put("osVersion","33").put("devToken","").put("deviceId",deviceId)
        return session(post(if(password) "/api/v1/uaa/mobile/token/secret" else "/api/v1/uaa/mobile/mobile-code-login",body))
    }
    @JvmOverloads @Synchronized fun login(phone: String, password: String, slideVerifyParam: JSONObject? = null): JSONObject {
        phone(phone); require(password.isNotEmpty() && password.toByteArray().size <= 4096); verification(slideVerifyParam,true)
        if(profile=="java") return session(post("/api/v1/uaa/mobile/token",JSONObject().put("username",phone).put("password",password)))
        return appLogin(phone,password,true,slideVerifyParam?.let { JSONObject(it.toString()) })
    }
    @JvmOverloads @Synchronized fun loginSMS(phone: String, code: String, slideVerifyParam: JSONObject? = null): JSONObject {
        phone(phone); require(Regex("[0-9]{4,8}").matches(code)); verification(slideVerifyParam,true)
        if(profile=="java") return session(post("/api/v1/uaa/mobile/mobile-code-login",JSONObject().put("mobile",phone).put("verificationCode",code).put("source",20).put("deviceModel","Google").put("deviceType","android").put("deviceId",deviceId)))
        return appLogin(phone,code,false,slideVerifyParam?.let { JSONObject(it.toString()) })
    }
    companion object {
        private const val BODY_KEY="vVfnp9ozfDQyonMKuqgZUWjtdV+7PtBqtMCwJqz2HKQ="
        private fun text(value: JSONObject,key: String): String = if(value.isNull(key)) "" else value.optString(key,"")
    }
}
