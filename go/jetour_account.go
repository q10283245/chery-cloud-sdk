package cherysdk

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// JetourSession contains account credentials for explicit encrypted host storage.
type JetourSession struct {
	Version     int    `json:"version"`
	Provider    string `json:"provider"`
	DeviceID    string `json:"device_id"`
	AccessToken string `json:"access_token"`
	SDKToken    string `json:"sdk_token"`
	PcodeToken  string `json:"pwd_token,omitempty"` // 登录响应 pwdToken，车控 pcode_token 头
}

func (JetourSession) String() string   { return "JetourSession([redacted])" }
func (JetourSession) GoString() string { return "JetourSession([redacted])" }

type JetourAccountClient struct {
	mu       sync.Mutex
	deviceID string
	profile  string
	http     *Client
}

func (*JetourAccountClient) String() string { return "JetourAccountClient([redacted])" }

type JetourAccountOptions struct {
	Profile string // app (default) or explicit java compatibility
	HTTP    HTTPDoer
	Timeout time.Duration
}

func NewJetourAccountClient(deviceID string, options JetourAccountOptions) (*JetourAccountClient, error) {
	if !jetourCredential(deviceID, 256) {
		return nil, fmt.Errorf("stable Jetour device ID required")
	}
	if options.Timeout <= 0 {
		options.Timeout = 20 * time.Second
	}
	if options.Profile == "" {
		options.Profile = "app"
	}
	if options.Profile != "app" && options.Profile != "java" {
		return nil, fmt.Errorf("invalid Jetour account profile")
	}
	if options.Timeout > 120*time.Second {
		return nil, fmt.Errorf("invalid Jetour timeout")
	}
	if options.HTTP == nil {
		options.HTTP = &http.Client{Timeout: options.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return &JetourAccountClient{deviceID: deviceID, profile: options.Profile, http: &Client{http: options.HTTP, timeout: options.Timeout}}, nil
}
func jetourPhone(phone string) bool { return regexp.MustCompile("^1[3-9][0-9]{9}$").MatchString(phone) }

const jetourAccountBodyKey = "vVfnp9ozfDQyonMKuqgZUWjtdV+7PtBqtMCwJqz2HKQ="

func (c *JetourAccountClient) accountRequest(ctx context.Context, path string, body map[string]any) (map[string]any, error) {
	headers := map[string]string{"Content-Type": "application/json; charset=UTF-8", "Accept": "application/json, text/plain, */*", "agent": "android"}
	endpoint := "https://uaa-consumer.jetour.com.cn" + path
	wire, e := compact(body)
	if e != nil {
		return nil, e
	}
	if c.profile == "java" {
		for k, v := range map[string]string{"User-Agent": "okhttp/4.12.0", "request-channel": "app", "appVersion": "3.2.92", "appVersionCode": "30292"} {
			headers[k] = v
		}
		if path != "/api/v1/common/mobile/sms" {
			headers["tenantId"] = "jetour"
			headers["channelCode"] = "jetour"
			headers["X-BIZ-BRAND"] = "jetour"
		}
	} else {
		for k, v := range map[string]string{"Accept-Language": "zh-CN,zh;q=0.9", "encryptFlag": "true", "App-Version": "3.2.93", "App-Bundle-Id": "com.jetour.traveller", "App-Build-Number": "26113001", "App-OS": "Android", "App-OS-Version": "33", "App-Device-Model": "generic"} {
			headers[k] = v
		}
		bodyCopy := map[string]any{}
		for k, v := range body {
			bodyCopy[k] = v
		}
		bodyCopy["terminal"] = 3
		wire, e = compact(bodyCopy)
		if e != nil {
			return nil, e
		}
		key, _ := base64.StdEncoding.DecodeString(jetourAccountBodyKey)
		encrypted, e := appEncrypt(string(wire), key, nil)
		if e != nil {
			return nil, e
		}
		wire = []byte(encrypted)
		query, e := appEncrypt("access_token=&terminal=3", key, nil)
		if e != nil {
			return nil, e
		}
		endpoint += "?" + url.Values{"encryptParam": {query}}.Encode()
	}
	result, e := c.http.request(ctx, "POST", endpoint, headers, wire)
	if e != nil {
		return nil, e
	}
	status := text(result["status"])
	if status != "200" && !(c.profile == "java" && status == "SUCCEED") {
		code := status
		if code == "" {
			code = text(result["code"])
		}
		if code == "" {
			code = "missing"
		}
		messages := []string{}
		for _, k := range []string{"message", "msg", "error"} {
			v, _ := result[k].(string)
			if v != "" && !containsJetourMessage(messages, v) {
				messages = append(messages, v)
			}
		}
		return nil, &BusinessError{Code: code, Operation: path, ServerMessage: strings.Join(messages, "；")}
	}
	return result, nil
}
func containsJetourMessage(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}
func (c *JetourAccountClient) verification(value any, login bool) (any, error) {
	if value == nil {
		return nil, nil
	}
	_, object := value.(map[string]any)
	_, str := value.(string)
	if (!object && !(c.profile == "java" && !login && str)) || (c.profile == "java" && login) {
		return nil, fmt.Errorf("invalid manual verification object")
	}
	wire, e := compact(value)
	if e != nil {
		return nil, e
	}
	if object {
		var snapshot map[string]any
		if e = decode(wire, &snapshot); e != nil {
			return nil, e
		}
		return snapshot, nil
	}
	return value, nil
}
func (c *JetourAccountClient) SendSMS(ctx context.Context, phone string, slideVerifyParam any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !jetourPhone(phone) {
		return fmt.Errorf("invalid phone")
	}
	proof, e := c.verification(slideVerifyParam, false)
	if e != nil {
		return e
	}
	body := map[string]any{"mobile": phone}
	if c.profile == "java" {
		body["template"] = "register_verification_code"
		body["slideVerifyParam"] = proof
		body["version"] = "3.2.92"
	} else if proof != nil {
		body["slideVerifyParam"] = proof
	}
	_, e = c.accountRequest(ctx, "/api/v1/common/mobile/sms", body)
	return e
}
func (c *JetourAccountClient) loginSession(response map[string]any) (JetourSession, error) {
	data, _ := response["data"].(map[string]any)
	external, _ := data["externalToken"].(map[string]any)
	access, sdk := text(data["accessToken"]), text(external["sdkToken"])
	if !jetourCredential(access, 8192) || !jetourCredential(sdk, 8192) {
		return JetourSession{}, fmt.Errorf("Jetour login missing tokens")
	}
	pwd := text(data["pwdToken"])
	if pwd == "" { pwd = text(data["pcodeToken"]) }
	if pwd == "" { pwd = text(external["pwdToken"]) }
	if pwd != "" && !jetourCredential(pwd, 4096) { pwd = "" }
	return JetourSession{Version: 1, Provider: "jetour", DeviceID: c.deviceID, AccessToken: access, SDKToken: sdk, PcodeToken: pwd}, nil
}

// Login retains the original method signature. Use LoginWithVerification for a manual verification result.
func (c *JetourAccountClient) Login(ctx context.Context, phone, password string) (JetourSession, error) {
	return c.LoginWithVerification(ctx, phone, password, nil)
}
func (c *JetourAccountClient) LoginWithVerification(ctx context.Context, phone, password string, proof map[string]any) (JetourSession, error) {
	if !jetourPhone(phone) || password == "" || len(password) > 4096 {
		return JetourSession{}, fmt.Errorf("invalid login input")
	}
	return c.login(ctx, phone, password, true, proof)
}
func (c *JetourAccountClient) LoginSMS(ctx context.Context, phone, code string) (JetourSession, error) {
	return c.LoginSMSWithVerification(ctx, phone, code, nil)
}
func (c *JetourAccountClient) LoginSMSWithVerification(ctx context.Context, phone, code string, proof map[string]any) (JetourSession, error) {
	if !jetourPhone(phone) || !regexp.MustCompile("^[0-9]{4,8}$").MatchString(code) {
		return JetourSession{}, fmt.Errorf("invalid SMS login")
	}
	return c.login(ctx, phone, code, false, proof)
}
func (c *JetourAccountClient) login(ctx context.Context, phone, secret string, password bool, verification map[string]any) (JetourSession, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var proof any
	if verification != nil {
		proof = verification
	}
	proof, e := c.verification(proof, true)
	if e != nil {
		return JetourSession{}, e
	}
	path := "/api/v1/uaa/mobile/mobile-code-login"
	body := map[string]any{}
	if c.profile == "java" {
		if password {
			path = "/api/v1/uaa/mobile/token"
			body = map[string]any{"username": phone, "password": secret}
		} else {
			body = map[string]any{"mobile": phone, "verificationCode": secret, "source": 20, "deviceModel": "Google", "deviceType": "android", "deviceId": c.deviceID}
		}
	} else {
		value, e := c.accountRequest(ctx, "/api/v1/common/secret", map[string]any{"algorithm": "aes", "username": phone})
		if e != nil {
			return JetourSession{}, e
		}
		material, _ := value["data"].(map[string]any)
		random, ok := material["random"].(string)
		iv, valid := material["iv"].(string)
		if !ok || !valid {
			return JetourSession{}, fmt.Errorf("Jetour login encryption material missing")
		}
		encoded, e := passwordEncrypt(secret, random, iv)
		if e != nil {
			return JetourSession{}, fmt.Errorf("invalid Jetour login encryption material")
		}
		if password {
			path = "/api/v1/uaa/mobile/token/secret"
			body["username"] = phone
			body["password"] = encoded
			body["client_id"] = "bigapp"
		} else {
			body["mobile"] = phone
			body["verificationCode"] = encoded
			body["isCreatePassword"] = false
		}
		for k, v := range map[string]any{"slideVerifyParam": proof, "source": 2, "deviceModel": "generic", "version": "3.2.93", "devicePlatform": "android", "deviceBrand": "generic", "osVersion": "33", "devToken": "", "deviceId": c.deviceID} {
			body[k] = v
		}
	}
	result, e := c.accountRequest(ctx, path, body)
	if e != nil {
		return JetourSession{}, e
	}
	return c.loginSession(result)
}
func NewJetourSTSPFromSession(session JetourSession, options JetourSTSPOptions) (*JetourSTSPClient, error) {
	if session.Version != 1 || session.Provider != "jetour" {
		return nil, fmt.Errorf("invalid Jetour session")
	}
	if session.PcodeToken != "" && options.PcodeToken == "" { options.PcodeToken = session.PcodeToken }
	return NewJetourSTSPClient(session.SDKToken, session.DeviceID, options)
}
