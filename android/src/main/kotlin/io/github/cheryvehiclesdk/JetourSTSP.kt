package io.github.cheryvehiclesdk

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.math.BigInteger
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.interfaces.RSAPublicKey
import java.security.spec.X509EncodedKeySpec
import java.text.SimpleDateFormat
import java.util.Base64
import java.util.Date
import java.util.Locale
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/** Server fields remain available explicitly; the exception description excludes payloads. */
class JetourNTSPException(val code: String, val serverMessage: String): Exception("Jetour NTSP business error")

/** Jetour STSP vehicle operations. Account login uses JetourAccountClient.
 * Synchronous serialized operations: call on a worker thread. The source Config is copied.
 */
class JetourSTSPClient(
    config: Config, sdkToken: String, deviceId: String,
    private val transport: HTTPTransport = NativeHTTPTransport(), private val timeoutMillis: Int = 20_000,
    pcodeToken: String = ""
) {
    private val settings = JSONObject(config.values.getJSONObject("stsp").toString())
    private var token = sdkToken
    private var device = deviceId
    private var authenticated: JSONObject? = null
    private var discovered: List<JSONObject> = emptyList()
    private var active = false
    private val random = SecureRandom()
    private var pcodeToken: String = pcodeToken
    private val statePaths = mutableMapOf<String, String>()
    private var ntspCredential = ""
    private var ntspCredentialDeadline: Long? = null
    private var ntspCredentialGeneration = 0L
    private var sessionGeneration = 0L
    private var lastNTSPSequence = 0L
    private var closed = false

    init {
        require((pcodeToken.isEmpty() || validCredential(pcodeToken, 4096)) && validCredential(sdkToken) && validCredential(deviceId) && timeoutMillis in 1..120_000)
        require(settings.getString("base_url") == "https://jetour.mychery.com:86")
        require(validCredential(settings.getString("app_id")) && validCredential(settings.getString("app_secret")))
        publicKey(settings)
    }
    override fun toString() = "JetourSTSPClient([redacted])"

    @Synchronized fun updateCredentials(sdkToken: String, deviceId: String) = operation {
        require(validCredential(sdkToken) && validCredential(deviceId))
        if (token != sdkToken || device != deviceId) {
            pcodeToken = ""; clearNTSPCredential(); sessionGeneration++
        }
        token = sdkToken; device = deviceId; authenticated = null; discovered = emptyList(); statePaths.clear()
    }
    /** Returns userId only; session AES material remains private. */
    @Synchronized fun sdkAuth(): JSONObject = operation {
        ensureAuthentication()
        JSONObject().put("userId",authenticated!!.getString("userId"))
    }
    @Synchronized fun vehicles(): List<JSONObject> = operation { fetchVehicles() }
    /** Sets the login response pwdToken (BFG JWT) sent as the pcode_token header on controls. */
    @Synchronized fun setControlCredential(value: String) = operation {
        if (value.isNotEmpty() && !validCredential(value,4096)) throw CheryException("invalidInput")
        pcodeToken = value
    }
    /** ev=null: auto-select (fuel first, EV fallback, cached per VIN); true=EV; false=fuel. */
    @Synchronized fun state(vin: String, ev: Boolean? = null): JSONObject = operation {
        val vehicle = authorizedVehicle(vin)
        if (isNTSP(vehicle)) return@operation ntspState(vin)
        val paths = when {
            ev == true -> listOf(STATE_EV)
            ev == false -> listOf(STATE)
            statePaths.containsKey(vin) -> listOf(statePaths[vin]!!, if (statePaths[vin] == STATE) STATE_EV else STATE)
            else -> listOf(STATE, STATE_EV)
        }
        var empty: JSONObject? = null
        var raw: JSONObject? = null
        for (path in paths) {
            val value = request(path,JSONObject().put("userId",authenticated!!.getString("userId")).put("vin",vin),sessionKey())
            if (value.has("vin") && value.opt("vin") != vin) throw CheryException("protocol")
            if (ev == null && !stateHasData(value)) { statePaths.remove(vin); empty = value; continue }
            raw = value
            if (ev == null) statePaths[vin] = path
            break
        }
        normalizeState(raw ?: empty ?: JSONObject(), vin)
    }
    @Synchronized fun permissions(vin: String): JSONObject = operation {
        requireVehicle(vin)
        request(PERMISSIONS,JSONObject().put("userId",authenticated!!.getString("userId")).put("vin",vin),sessionKey()).also {
            if (it.has("vin") && !it.isNull("vin") && it.opt("vin") != vin) throw CheryException("protocol")
        }
    }
    @Synchronized fun scenes(vin: String): JSONObject = operation {
        requireVehicle(vin)
        request(SCENES, vehicleBody(vin), sessionKey()).also { if(it.has("vin") && it.opt("vin") != vin)throw CheryException("protocol") }
    }
    fun submitControl(vin: String, action: String, parameters: JSONObject, modelCode: String, pcode: String = "",
                      beforeSubmit: ((CommandTicket) -> Unit)? = null): CommandTicket =
        submitCommand(vin, STSP.control(action, JSONObject(parameters.toString())).getJSONObject("command"),
                      modelCode, pcode, action, beforeSubmit)

    fun submitFeature(vin: String, feature: String, parameters: JSONObject, modelCode: String, pcode: String = "",
                      beforeSubmit: ((CommandTicket) -> Unit)? = null): CommandTicket =
        submitCommand(vin, STSPFeatures.command(feature, parameters), modelCode, pcode, feature, beforeSubmit)

    @Synchronized fun submitCommand(vin: String, command: JSONObject, modelCode: String, pcode: String = "",
                                    action: String = "command", beforeSubmit: ((CommandTicket) -> Unit)? = null): CommandTicket = operation {
        val body = STSP.rawBody(command, modelCode, pcode)
        require(validCredential(action))
        requireVehicle(vin)
        body.put("vin", vin).put("userId", authenticated!!.getString("userId"))
        val pending = CommandTicket(vin, "", "jetour:" + action, accepted = false, platform = 2)
        var sent = false
        try {
            val result = request(CONTROL, body, sessionKey(), beforeSend = {
                beforeSubmit?.invoke(pending)
                sent = true
            })
            val sendId = result.opt("sendId")
            if (sendId !is String || !validCredential(sendId) || sendId == "0") throw CheryException("protocol")
            CommandTicket(vin, sendId, pending.action, platform = 2)
        } catch (e: STSPException) {
            throw e
        } catch (e: Exception) {
            if (sent) throw CheryException("uncertain", ticket = pending)
            throw e
        }
    }
    private fun vehicleBody(vin: String): JSONObject =
        JSONObject().put("userId", authenticated!!.getString("userId")).put("vin", vin)

    private fun requireVehicle(vin: String) {
        if (isNTSP(authorizedVehicle(vin))) throw CheryException("unsupported")
    }
    private fun authorizedVehicle(vin: String): JSONObject {
        checkVIN(vin)
        return fetchVehicles().firstOrNull { it.getString("vin") == vin } ?: throw CheryException("authentication")
    }
    private fun isNTSP(vehicle: JSONObject): Boolean = when (val platform = vehicle.opt("platform")) {
        null, JSONObject.NULL, "2" -> false
        "0" -> true
        is Number -> when (platform.toDouble()) { 0.0 -> true; 2.0 -> false; else -> throw CheryException("unsupported") }
        else -> throw CheryException("unsupported")
    }
    private fun ntspState(vin: String): JSONObject {
        val result = ntspRequest("/asd/v1/rt/data",JSONObject().put("vin",vin)) ?: throw CheryException("protocol")
        if (result.opt("vin") != vin) throw CheryException("protocol")
        return result
    }

    /** Imports a normally verified opaque token in memory. Zero TTL permits one submission. */
    @Synchronized fun setNTSPControlCredential(value: String, expiresInMs: Long = 0) = operation {
        if ((value.isNotEmpty() && !validNTSPCredential(value)) || expiresInMs !in 0..604_800_000L) throw CheryException("invalid_input")
        storeNTSPCredential(value,expiresInMs)
    }
    @Synchronized fun close() {
        closed = true; sessionGeneration++; clearNTSPCredential()
        authenticated = null; discovered = emptyList(); statePaths.clear(); pcodeToken = ""
    }
    /** Normal X509 RSA/PIN exchange only; returns cache metadata, never the token. */
    @Synchronized fun verifyNTSPControlPassword(vin: String, password: String): JSONObject = operation {
        clearNTSPCredential()
        if (password.isEmpty() || password.toByteArray(Charsets.UTF_8).size > 64 || password.any { it.code !in 33..126 }) throw CheryException("invalid_input")
        requireNTSPVehicle(vin)
        val generation = sessionGeneration
        val publicData = ntspRequest("/asd/v1/password/getPublicKey",JSONObject().put("channelCode","jetour")) ?: throw CheryException("protocol")
        val encoded = publicData.opt("publicKey") as? String ?: throw CheryException("protocol")
        val key = ntspPublicKey(encoded)
        val cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding")
        cipher.init(Cipher.ENCRYPT_MODE,key)
        val encrypted = Base64.getEncoder().encodeToString(cipher.doFinal(password.toByteArray(Charsets.UTF_8)))
        val result = ntspRequest("/asd/v1/password/valid",JSONObject().put("tid",authenticated!!.getString("userId"))
            .put("channelCode","jetour").put("password",encrypted).put("type",0)) ?: throw CheryException("protocol")
        if (closed || generation != sessionGeneration) throw CheryException("authentication")
        val credential = result.opt("jtwToken") as? String ?: throw CheryException("protocol")
        if (!validNTSPCredential(credential)) throw CheryException("protocol")
        val ttl = ntspCacheTTL(result.opt("expiresIn"))
        storeNTSPCredential(credential,ttl)
        JSONObject().put("cache_expires_in_ms",ttl).put("reusable",ttl > 0)
    }
    /** Original three fixed-body controls, with the same public signature. */
    @Synchronized fun submitNTSPControl(vin: String, action: String, beforeSubmit: ((CommandTicket) -> Unit)? = null): CommandTicket {
        checkVIN(vin)
        if (action !in NTSP_ACTIONS) throw CheryException("unsupported")
        val path = if(action == "find_car") "/asc/v1/vc/findCar" else "/asc/v1/vc/lockControl"
        val params = if(action == "find_car") JSONObject().put("controlType",1) else JSONObject().put("lockType",if(action == "lock") "0" else "1")
        return submitNTSP(vin,action,path,params,beforeSubmit)
    }
    /** One catalog action, using existing schema and semantic validation. No hardware inference. */
    @Synchronized fun submitNTSPCommand(vin: String, action: String, params: JSONObject = JSONObject(), beforeSubmit: ((CommandTicket) -> Unit)? = null): CommandTicket {
        checkVIN(vin)
        val prepared = ControlCatalog.prepare(action,params)
        CheryClient.validateControl(action,prepared)
        // Retain the stricter 0/1 engine/tailgate contract without changing CheryClient behavior.
        if(action in setOf("engine","tailgate")) require(prepared.opt("controlType") in setOf("0","1"))
        val path = ControlCatalog.paths[action] ?: throw CheryException("unsupported")
        return submitNTSP(vin,action,path,prepared,beforeSubmit)
    }
    private fun submitNTSP(vin: String, action: String, path: String, params: JSONObject, beforeSubmit: ((CommandTicket) -> Unit)?): CommandTicket = operation {
        requireNTSPVehicle(vin)
        val credential = currentNTSPCredential()
        val credentialGeneration = ntspCredentialGeneration; val generation = sessionGeneration
        val user = authenticated!!.getString("userId")
        lastNTSPSequence = maxOf(System.currentTimeMillis(),lastNTSPSequence + 1)
        val pending = CommandTicket(vin,"$vin-$lastNTSPSequence","jetour-ntsp:$action",accepted=false,platform=0)
        val body = JSONObject(params.toString()).put("vin",vin).put("seq",pending.seq).put("clientType",1)
        val prepared = prepareNTSPRequest(path,body,credential)
        beforeSubmit?.invoke(pending)
        if (closed || sessionGeneration != generation || authenticated?.opt("userId") != user ||
            ntspCredentialGeneration != credentialGeneration || currentNTSPCredential() != credential) throw CheryException("authentication")
        if (ntspCredentialDeadline == null) clearNTSPCredential()
        try {
            sendNTSPRequest(prepared,setOf("000000","A00079"),requireHTTP200=true)
            CommandTicket(vin,pending.seq,pending.action,platform=0)
        } catch (error: JetourNTSPException) { throw error }
        catch (error: CheryException) {
            if (error.kind == "authentication") throw error
            throw CheryException("uncertain",ticket=pending)
        } catch (_: Exception) { throw CheryException("uncertain",ticket=pending) }
    }
    private fun requireNTSPVehicle(vin: String) {
        if (!isNTSP(authorizedVehicle(vin))) throw CheryException("unsupported")
    }
    private fun clearNTSPCredential() {
        ntspCredential = ""; ntspCredentialDeadline = null; ntspCredentialGeneration++
    }
    private fun storeNTSPCredential(value: String, expiresInMs: Long) {
        clearNTSPCredential(); ntspCredential = value
        if (value.isNotEmpty() && expiresInMs > 0) ntspCredentialDeadline = System.nanoTime() + expiresInMs * 1_000_000
    }
    private fun currentNTSPCredential(): String {
        if (ntspCredentialDeadline?.let { System.nanoTime() - it >= 0 } == true) clearNTSPCredential()
        if (ntspCredential.isEmpty()) throw CheryException("authentication")
        return ntspCredential
    }
    private data class NTSPWire(val url: String, val headers: Map<String,String>, val body: String)
    private fun prepareNTSPRequest(path: String, body: JSONObject, credential: String? = null): NTSPWire {
        if ((path !in NTSP_CONTROL_PATHS && path !in setOf("/asd/v1/rt/data","/asd/v1/password/getPublicKey","/asd/v1/password/valid","/asd/v1/vehicle/control/result")) ||
            (credential != null && path !in NTSP_CONTROL_PATHS)) throw CheryException("unsupported")
        val profile = settings.optJSONObject("jetour_ntsp") ?: throw CheryException("invalid_input")
        val base = profile.opt("base_url") as? String ?: throw CheryException("invalid_input")
        val secret = profile.opt("app_secret") as? String ?: throw CheryException("invalid_input")
        val endpoint = try { java.net.URI(base) } catch (_: Exception) { throw CheryException("invalid_input") }
        if (endpoint.scheme != "https" || endpoint.host.isNullOrEmpty() || endpoint.rawUserInfo != null ||
            endpoint.rawQuery != null || endpoint.rawFragment != null || endpoint.path !in listOf("", "/") ||
            profile.opt("brand") != "jetour" || !validCredential(secret)) throw CheryException("invalid_input")
        val stamp = System.currentTimeMillis().toString()
        val nonce = java.util.UUID.randomUUID().toString().replace("-","")
        val headers = mutableMapOf("Content-Type" to "application/json", "userId" to authenticated!!.getString("userId"),
            "Authorization" to token, "x-App-Id" to "jetour", "x-App-Sys" to "Android", "x-App-Sys-Version" to "33",
            "x-Mobile-Model" to "CheryVehicleSDK", "timestamp" to stamp, "nonce" to nonce,
            "sign" to ProtocolCrypto.sign(body,secret,nonce,stamp,"jetour"))
        if (credential != null) headers["x-Rc-Pwd"] = credential
        return NTSPWire(base.trimEnd('/') + path,headers,body.toString())
    }
    private fun ntspRequest(path: String, body: JSONObject, requestTimeout: Int = timeoutMillis): JSONObject? =
        sendNTSPRequest(prepareNTSPRequest(path,body),requestTimeout=requestTimeout)
    private fun sendNTSPRequest(wire: NTSPWire, acceptedCodes: Set<String> = setOf("000000"), requireHTTP200: Boolean = false,
                                requestTimeout: Int = timeoutMillis): JSONObject? {
        val response = transport.request("POST",wire.url,wire.headers,wire.body,requestTimeout)
        if (response.status == 401) { authenticated = null; discovered = emptyList(); clearNTSPCredential(); sessionGeneration++; throw CheryException("authentication") }
        if (response.status !in 200..299 || (requireHTTP200 && response.status != 200)) throw CheryException("http",response.status.toString())
        if (response.body.toByteArray(Charsets.UTF_8).size > 1_048_576) throw CheryException("protocol")
        try {
            val envelope = JSONObject(response.body)
            val code = (envelope.opt("code") as? String)?.takeIf { it.isNotEmpty() } ?: throw CheryException("protocol")
            if (code !in acceptedCodes) {
                val message = listOf("message","msg","description").firstNotNullOfOrNull { (envelope.opt(it) as? String)?.takeIf(String::isNotEmpty) } ?: ""
                throw JetourNTSPException(code,message)
            }
            // Control ACKs depend on the outer code; attached body data is not a receipt.
            if (requireHTTP200) return null
            return when (val value = envelope.opt("body")) {
                null,JSONObject.NULL,"" -> null
                is JSONObject -> value
                is String -> JSONObject(value)
                else -> throw CheryException("protocol")
            }
        } catch (error: CheryException) { throw error }
        catch (error: JetourNTSPException) { throw error }
        catch (_: Exception) { throw CheryException("protocol") }
    }

    private fun ntspReceipt(ticket: CommandTicket, requestTimeout: Int): CommandResult {
        checkVIN(ticket.vin)
        if (ticket.platform != 0 || !ticket.action.startsWith("jetour-ntsp:") || ticket.action.removePrefix("jetour-ntsp:") !in NTSP_RECEIPT_ACTIONS ||
            ticket.seq.toByteArray(Charsets.UTF_8).size > 64 || !ticket.seq.startsWith(ticket.vin + "-") ||
            !ticket.seq.removePrefix(ticket.vin + "-").matches(Regex("[0-9]+"))) throw CheryException("invalid_input")
        requireNTSPVehicle(ticket.vin)
        return ntspResult(ntspRequest("/asd/v1/vehicle/control/result",JSONObject().put("vin",ticket.vin).put("seq",ticket.seq),requestTimeout),ticket)
    }

    @Synchronized fun commandResult(ticket: CommandTicket): CommandResult = operation { receipt(ticket, timeoutMillis) }
    private fun receipt(ticket: CommandTicket, requestTimeout: Int): CommandResult {
        if (ticket.platform == 0 || ticket.action.startsWith("jetour-ntsp:")) return ntspReceipt(ticket,requestTimeout)
        require(ticket.platform == 2 && ticket.action.startsWith("jetour:") && validCredential(ticket.seq) && ticket.seq != "0")
        requireVehicle(ticket.vin)
        val value = request(RESULT, vehicleBody(ticket.vin).put("sendId", ticket.seq),sessionKey(),requestTimeoutMillis=requestTimeout)
        if(value.opt("status") !is String || value.optString("status").isEmpty())throw CheryException("protocol")
        return STSP.result(value,ticket)
    }
    @Synchronized fun waitForCommand(ticket: CommandTicket, timeoutMillis: Long = 50_000,
                                    intervalMillis: Long = 3_000): CommandResult = operation {
        require(timeoutMillis in 1..600_000 && intervalMillis in 1..60_000)
        val start = System.nanoTime()
        while (true) {
            val remaining = timeoutMillis - (System.nanoTime() - start) / 1_000_000
            if (remaining <= 0) throw CheryException("timeout", ticket = ticket)
            val result = receipt(ticket, minOf(this.timeoutMillis.toLong(), remaining).toInt().coerceAtLeast(1))
            if ((System.nanoTime() - start) / 1_000_000 >= timeoutMillis) throw CheryException("timeout", ticket = ticket)
            if (result.status in setOf("success", "failed")) return@operation result
            Thread.sleep(minOf(intervalMillis, timeoutMillis - (System.nanoTime() - start) / 1_000_000).coerceAtLeast(1))
        }
        @Suppress("UNREACHABLE_CODE")
        throw CheryException("timeout", ticket = ticket)
    }
    private inline fun <T> operation(block: () -> T): T {
        if (closed) throw CheryException("authentication")
        if (active) throw CheryException("busy")
        active = true
        try { return block() } finally { active = false }
    }
    private fun ensureAuthentication() {
        if (authenticated != null) return
        val body = JSONObject().put("userId","").put("phoneSn",md5(device))
            .put("osType","ANDROID").put("osVersion","33").put("deviceToken","")
        val result = request(AUTH,body,null)
        if (result.opt("aesKey") !is String || !validCredential(result.getString("aesKey"))) throw CheryException("protocol")
        result.put("userId",normalizeUserID(result.opt("userId")))
        authenticated = result
    }
    private fun sessionKey(): ByteArray = derivedKey(authenticated?.getString("aesKey") ?: throw CheryException("authentication"))
    private fun fetchVehicles(): List<JSONObject> {
        discovered = emptyList()
        ensureAuthentication()
        val raw = request(LIST,JSONObject().put("brandCode","JETOUR").put("userId",authenticated!!.getString("userId")),sessionKey())
        val merged = mergeVehicles(raw)
        discovered = merged.map { JSONObject(it.toString()) }
        return merged
    }
    private fun wire(path: String, body: JSONObject, key: ByteArray?): JSONObject {
        val app = settings.getString("app_id")
        val plain = body.toString()
        val salt = ByteArray(16).also { random.nextBytes(it) }.joinToString("") { "%02x".format(Locale.ROOT,it.toInt() and 255) }
        val fields = sortedMapOf("apiCode" to path,"appId" to app,"body" to plain,"randomstr" to salt,
            "transationid" to app + SimpleDateFormat("yyyyMMddHHmmss",Locale.ROOT).format(Date()) + String.format(Locale.ROOT,"%08d",random.nextInt(100_000_000)),
            "timestamp" to System.currentTimeMillis().toString())
        val encrypted = if (key != null) aes(plain.toByteArray(Charsets.UTF_8),key,true) else Cipher.getInstance("RSA/ECB/PKCS1Padding").run {
            init(Cipher.ENCRYPT_MODE,publicKey(settings)); doFinal(plain.toByteArray(Charsets.UTF_8))
        }
        val out = JSONObject(); fields.forEach { (name,value) -> out.put(name,value) }
        out.put("sign",signature(fields,settings.getString("app_secret")))
        out.put("body",Base64.getEncoder().encodeToString(encrypted))
        return out
    }
    private fun request(path: String, body: JSONObject, key: ByteArray?, beforeSend: (() -> Unit)? = null,
                        requestTimeoutMillis: Int = timeoutMillis): JSONObject {
        if (path !in setOf(AUTH,LIST,STATE,STATE_EV,PERMISSIONS,SCENES,CONTROL,RESULT) || (path in setOf(SCENES,CONTROL,RESULT) && key == null)) throw CheryException("unsupported")
        val prepared = wire(path, body, key).toString()
        if (path == CONTROL) beforeSend?.invoke()
        val headers = mutableMapOf("Content-Type" to "application/json; charset=utf-8","User-Agent" to "okhttp/4.12.0",
                "Access_token" to token,"tenantId" to "jetour","channelCode" to "jetour",
                "channel_code" to "jetour","X-BIZ-BRAND" to "jetour")
        if (path == CONTROL && pcodeToken.isNotEmpty()) headers["pcode_token"] = pcodeToken
        val response = transport.request("POST",settings.getString("base_url") + path,
            headers,prepared,requestTimeoutMillis)
        if (response.status == 401) { authenticated = null; discovered = emptyList(); clearNTSPCredential(); sessionGeneration++; throw CheryException("authentication") }
        if (response.status !in 200..299) throw CheryException("http",response.status.toString())
        if (response.body.toByteArray(Charsets.UTF_8).size > 2_000_000) throw CheryException("protocol")
        try {
            val envelope = JSONObject(response.body)
            if (envelope.opt("status") != "SUCCEED" || envelope.optString("errorCode") != "200")
                throw STSPException(envelope.optString("errorCode"),envelope.optString("errorMessage"),envelope.optString("extMessage"))
            if (envelope.has("apiCode") && !envelope.isNull("apiCode") && envelope.opt("apiCode") !in setOf(path,"/jetour.mychery.com:86"+path))
                throw CheryException("protocol")
            val encoded = envelope.opt("body") as? String ?: throw CheryException("protocol")
            val raw = Base64.getDecoder().decode(encoded.filterNot { it in " \t\r\n" })
            if (raw.isEmpty() || raw.size > 1_048_576) throw CheryException("protocol")
            val clear = if (key == null) recover(raw,publicKey(settings)) else aes(raw,key,false)
            val text = Charsets.UTF_8.newDecoder().onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT).decode(java.nio.ByteBuffer.wrap(clear)).toString()
            return JSONObject(text).also {
                if (key != null && it.has("userId") && normalizeUserID(it.opt("userId")) != authenticated!!.getString("userId")) throw CheryException("protocol")
            }
        } catch (error: CheryException) { throw error }
        catch (error: STSPException) { throw error }
        catch (_: Exception) { throw CheryException("protocol") }
    }

    companion object {
        private val NTSP_ACTIONS = setOf("find_car","lock","unlock")
        private val NTSP_CONTROL_PATHS = ControlCatalog.paths.values.toSet()
        private val NTSP_RECEIPT_ACTIONS = NTSP_ACTIONS + ControlCatalog.paths.keys
        private fun validNTSPCredential(value: String): Boolean = value.isNotEmpty() && value.length <= 4096 && value.all { it.code in 33..126 }
        internal fun ntspCacheTTL(value: Any?): Long {
            val parsed = when(value) {
                is String -> if(value.matches(Regex("[0-9]+"))) value.toLongOrNull() else null
                is Number -> value.toDouble().let { if(it.isFinite() && it > 0 && it <= 604_800_000 && it % 1.0 == 0.0) it.toLong() else null }
                else -> null
            }
            return parsed?.takeIf { it in 1..604_800_000L } ?: 0
        }
        internal fun ntspPublicKey(encoded: String): RSAPublicKey {
            try {
                if (encoded.length > 8192) throw CheryException("protocol")
                val key = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(encoded.filterNot { it in " \t\r\n" }))) as RSAPublicKey
                if (key.modulus.bitLength() !in 2048..4096) throw CheryException("protocol")
                return key
            } catch (error: CheryException) { throw error }
            catch (_: Exception) { throw CheryException("protocol") }
        }
        internal fun ntspResult(body: JSONObject?, ticket: CommandTicket): CommandResult {
            if (body == null || !body.has("content") || body.isNull("content")) return CommandResult("pending")
            val content = body.optJSONObject("content") ?: throw CheryException("protocol")
            if (content.has("vin") && content.opt("vin") != ticket.vin) throw CheryException("protocol")
            val data = if (content.isNull("data") || !content.has("data")) null else content.optJSONObject("data") ?: throw CheryException("protocol")
            if (data != null && data.has("seq") && data.opt("seq") != ticket.seq) throw CheryException("protocol")
            if (content.optString("serviceType") == "5A02" || data == null || !data.has("seq") || data.isNull("seq")) return CommandResult("pending")
            val result = data.optString("result","")
            val status = when {
                result in setOf("1","3","4","6") -> "failed"
                result == "5" || (result == "2" && data.optString("hasAsy") == "1") -> "intermediate"
                result == "2" -> "success"
                else -> "pending"
            }
            return CommandResult(status,result,data.optJSONArray("reason") ?: JSONArray(),resultTime=data.optString("resultTime",""))
        }
        private const val SCENES = "/app-vehicle/v1/appVehicle/getSceneControlTask"
        private const val CONTROL = "/app-vehicle/v1/appVehicle/remoteControl"
        private const val RESULT = "/app-vehicle/v1/appVehicle/remote/result"
        fun fromSession(config: Config, session: JSONObject, transport: HTTPTransport = NativeHTTPTransport()): JetourSTSPClient {
            require(session.opt("version") == 1 && session.opt("provider") == "jetour")
            val pwd = session.optString("pwd_token", session.optString("pcode_token", ""))
            return JetourSTSPClient(config, session.getString("sdk_token"), session.getString("device_id"), transport, pcodeToken = pwd)
        }

        private const val AUTH = "/app-vehicle/v1/appKey/sdkAuth"
        private const val LIST = "/app-btkey/v1/btKey/queryBindList"
        private const val STATE = "/app-vehicle/v2/appVehicle/queryVehStatus"
        private const val STATE_EV = "/app-vehicle/v2/appVehicle/queryVehStatusEV"
        private const val PERMISSIONS = "/app-vehicle/v1/appVehicle/getVehFuns"
        private val STATE_SIGNALS = setOf("vehStatus","mileage","drivMileage","fuelLevel","soc","batteryCapacity",
            "electricEnduranceMileage","electricitySurplus","lfbfDoor","rhbfDoor","lrbfDoor","rrbfDoor","doorLock",
            "lockParameter","fortification","airCondSwitch","batteryVoltage")
        private fun stateHasData(raw: JSONObject): Boolean = STATE_SIGNALS.any { key ->
            when (val value = raw.opt(key)) {
                is String -> value.isNotEmpty() && value != "0xFFFF"
                is Boolean -> true
                is Number -> value.toDouble().isFinite()
                else -> false
            }
        }
        fun bundled(context: Context, sdkToken: String, deviceId: String, transport: HTTPTransport = NativeHTTPTransport(), timeoutMillis: Int = 20_000) =
            JetourSTSPClient(Config.bundled(context),sdkToken,deviceId,transport,timeoutMillis)
        private fun validCredential(value: String, max: Int = 8192) = value.isNotEmpty() && value.toByteArray(Charsets.UTF_8).size <= max && value.none { it.code < 33 || it.code == 127 }
        private fun checkVIN(vin: String) { if (!Regex("[A-HJ-NPR-Z0-9]{17}").matches(vin)) throw CheryException("invalidInput") }
        internal fun normalizeUserID(value: Any?): String {
            if (value is String && value.isNotEmpty() && value.length <= 128 && value.all { it.code in 33..126 }) return value
            if (value is Number && Regex("[0-9]+").matches(value.toString())) {
                val number = value.toString().toLongOrNull()
                if (number != null && number <= 9_007_199_254_740_991L) return number.toString()
            }
            throw CheryException("protocol")
        }
        private fun publicKey(config: JSONObject): RSAPublicKey {
            val key = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(config.getString("public_key_base64")))) as RSAPublicKey
            require(key.modulus.bitLength() == 2048); return key
        }
        private fun md5(value: String) = MessageDigest.getInstance("MD5").digest(value.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(Locale.ROOT,it.toInt() and 255) }
        internal fun derivedKey(value: String) = md5(value).substring(8,24).toByteArray(Charsets.US_ASCII)
        internal fun signature(fields: Map<String,String>, secret: String): String {
            val canonical = fields.toSortedMap().entries.joinToString("") { it.key+"="+it.value.trim { c -> c.isWhitespace() }+"&" } + "secretKey=" + secret
            return Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(canonical.toByteArray(Charsets.UTF_8))).uppercase(Locale.ROOT)
        }
        internal fun aes(input: ByteArray, key: ByteArray, encrypt: Boolean): ByteArray {
            if (key.size != 16) throw CheryException("protocol")
            return Cipher.getInstance("AES/ECB/PKCS5Padding").run {
                init(if (encrypt) Cipher.ENCRYPT_MODE else Cipher.DECRYPT_MODE,SecretKeySpec(key,"AES")); doFinal(input)
            }
        }
        internal fun recover(raw: ByteArray, key: RSAPublicKey): ByteArray {
            val size = (key.modulus.bitLength()+7)/8
            if (raw.isEmpty() || raw.size > 1_048_576 || raw.size % size != 0) throw CheryException("protocol")
            val out = java.io.ByteArrayOutputStream()
            for (offset in raw.indices step size) {
                val number = BigInteger(1,raw.copyOfRange(offset,offset+size))
                if (number >= key.modulus) throw CheryException("protocol")
                val recovered = number.modPow(key.publicExponent,key.modulus).toByteArray()
                val block = ByteArray(size)
                val count = minOf(size,recovered.size)
                System.arraycopy(recovered,recovered.size-count,block,size-count,count)
                val end = (2 until size).firstOrNull { block[it] == 0.toByte() } ?: throw CheryException("protocol")
                if (block[0] != 0.toByte() || block[1] != 1.toByte() || end < 10 || (2 until end).any { block[it] != 0xff.toByte() }) throw CheryException("protocol")
                out.write(block,end+1,size-end-1)
            }
            return out.toByteArray()
        }
        internal fun mergeVehicles(raw: JSONObject): List<JSONObject> {
            if (!raw.has("bindDtos") && !raw.has("grantDtos")) throw CheryException("protocol")
            val merged = linkedMapOf<String,JSONObject>()
            for ((field,source) in listOf("bindDtos" to "bound","grantDtos" to "granted")) {
                val groupVINs = mutableSetOf<String>()
                val entries = if (!raw.has(field) || raw.isNull(field)) JSONArray() else raw.opt(field) as? JSONArray ?: throw CheryException("protocol")
                if (entries.length() > 4096) throw CheryException("protocol")
                for (i in 0 until entries.length()) {
                    val row = entries.opt(i) as? JSONObject ?: throw CheryException("protocol")
                    val vin = row.opt("vin") as? String ?: throw CheryException("protocol")
                    try { checkVIN(vin) } catch (_: CheryException) { throw CheryException("protocol") }
                    if (!groupVINs.add(vin)) throw CheryException("protocol")
                    val saved = merged[vin]
                    if (saved == null) merged[vin] = JSONObject(row.toString()).put("jetourListSources",JSONArray().put(source))
                    else {
                        row.keys().forEach { name -> if (name != "jetourListSources" && !saved.has(name)) saved.put(name,row.get(name)) }
                        val sources = saved.getJSONArray("jetourListSources")
                        if ((0 until sources.length()).none { sources.getString(it) == source }) sources.put(source)
                    }
                }
            }
            return merged.values.toList()
        }
        internal fun normalizeState(raw: JSONObject, vin: String): JSONObject {
            if (raw.has("vin") && raw.opt("vin") != vin) throw CheryException("protocol")
            val out = JSONObject(raw.toString())
            if (raw.has("doorLock")) out.put("stspRawDoorLock",raw.get("doorLock"))
            val fort = raw.opt("fortification")
            out.put("doorLock",when {
                raw.opt("lockParameter") == true -> "0"
                raw.opt("lockParameter") == false -> "1"
                fort == "0" || fort == 0 -> { out.put("stspRawFortification",fort); "0" }
                fort == "1" || fort == 1 -> { out.put("stspRawFortification",fort); "1" }
                else -> "0xFFFF"
            })
            for ((source,target) in listOf("lfbfDoor" to "frontLeftDoor","rhbfDoor" to "frontRightDoor","lrbfDoor" to "backLeftDoor","rrbfDoor" to "backRightDoor")) {
                val value = raw.opt(source)
                val valid = (value is String && value in setOf("0","1")) ||
                    (value is Number && value !is Float && value !is Double && value.toLong() in 0L..1L)
                out.put(target,if (valid) value else "0xFFFF")
            }
            for ((source,target) in listOf("soc" to "electricitySurplus","electricEnduranceMileage" to "electricitymileage","latitude" to "lat","longitude" to "lon"))
                if (out.has(source)) out.put(target,out.get(source))
            if (out.has("trunkDoor")) {
                out.put("stspRawTrunkDoor",raw.get("trunkDoor"))
                val td = raw.opt("trunkDoor")
                val numeric = (td as? Number)?.toDouble()
                out.put("trunkDoor",when {
                    td == "0" || td == "2" || numeric == 0.0 || numeric == 2.0 -> "0"
                    td == "1" || numeric == 1.0 -> "1"
                    else -> "0xFFFF"
                })
            }
            out.remove("latitude"); out.remove("longitude")
            return out
        }
    }
}
