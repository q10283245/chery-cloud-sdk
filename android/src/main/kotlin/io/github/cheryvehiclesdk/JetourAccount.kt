package io.github.cheryvehiclesdk

import org.json.JSONObject

/** Explicit Jetour account operations. Invoke on a worker thread. */
class JetourAccountClient(
    private val deviceId: String,
    private val transport: HTTPTransport = NativeHTTPTransport(),
    private val timeoutMillis: Int = 20_000
) {
    init {
        require(deviceId.isNotBlank() && deviceId.toByteArray().size <= 256)
        require(deviceId.none { it.code < 33 || it.code == 127 })
        require(timeoutMillis in 1..120_000)
    }
    override fun toString() = "JetourAccountClient([redacted])"

    private fun phone(value: String) { require(Regex("1[3-9][0-9]{9}").matches(value)) }

    private fun post(path: String, body: JSONObject): JSONObject {
        val headers = mutableMapOf("Content-Type" to "application/json; charset=UTF-8",
            "User-Agent" to "okhttp/4.12.0", "agent" to "android", "request-channel" to "app",
            "appVersion" to "3.2.92", "appVersionCode" to "30292")
        if (path != "/api/v1/common/mobile/sms") {
            headers.putAll(mapOf("tenantId" to "jetour", "channelCode" to "jetour", "X-BIZ-BRAND" to "jetour"))
        }
        val response = transport.request("POST", "https://uaa-consumer.jetour.com.cn" + path,
            headers, body.toString(), timeoutMillis)
        if (response.status != 200) throw CheryException("http", response.status.toString())
        if (response.body.toByteArray().size > 1_048_576) throw CheryException("protocol")
        val result = try { JSONObject(response.body) } catch (_: Exception) { throw CheryException("protocol") }
        if (result.opt("status")?.toString() !in setOf("200", "SUCCEED"))
            throw STSPException(result.optString("error", result.optString("status")),
                result.optString("message"), result.optString("msg"))
        return result
    }
    @Synchronized fun sendSMS(phone: String, slideVerifyParam: Any? = null) {
        phone(phone)
        require(slideVerifyParam == null || slideVerifyParam is String || slideVerifyParam is JSONObject)
        post("/api/v1/common/mobile/sms", JSONObject().put("mobile", phone)
            .put("template", "register_verification_code").put("slideVerifyParam", slideVerifyParam ?: JSONObject.NULL)
            .put("version", "3.2.92"))
    }
    private fun session(response: JSONObject): JSONObject {
        val data = response.optJSONObject("data") ?: throw CheryException("protocol")
        val sdk = data.optJSONObject("externalToken")?.optString("sdkToken") ?: ""
        val access = data.optString("accessToken")
        if (listOf(sdk, access).any { it.isEmpty() || it.toByteArray().size > 8192 || it.any { c -> c.code < 33 || c.code == 127 } })
            throw CheryException("protocol")
        val pwd = data.optString("pwdToken").ifEmpty { data.optString("pcodeToken") }.ifEmpty { data.optJSONObject("externalToken")?.optString("pwdToken") ?: "" }
        val usablePwd = pwd.takeIf { it.isNotEmpty() && it.toByteArray().size <= 4096 && it.none { c -> c.code < 33 || c.code == 127 } } ?: ""
        return JSONObject().put("version", 1).put("provider", "jetour").put("device_id", deviceId)
            .put("sdk_token", sdk).put("access_token", access).put("pwd_token", usablePwd)
    }
    @Synchronized fun login(phone: String, password: String): JSONObject {
        phone(phone)
        require(password.isNotEmpty() && password.toByteArray().size <= 4096)
        return session(post("/api/v1/uaa/mobile/token", JSONObject().put("username", phone).put("password", password)))
    }
    @Synchronized fun loginSMS(phone: String, code: String): JSONObject {
        phone(phone)
        require(Regex("[0-9]{4,8}").matches(code))
        return session(post("/api/v1/uaa/mobile/mobile-code-login", JSONObject()
            .put("mobile", phone).put("verificationCode", code).put("source", 20)
            .put("deviceModel", "Google").put("deviceType", "android").put("deviceId", deviceId)))
    }
}
