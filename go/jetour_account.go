package cherysdk

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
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
	deviceID string
	http     *Client
}

func (*JetourAccountClient) String() string { return "JetourAccountClient([redacted])" }

type JetourAccountOptions struct {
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
	if options.HTTP == nil {
		options.HTTP = &http.Client{Timeout: options.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return &JetourAccountClient{deviceID: deviceID, http: &Client{http: options.HTTP, timeout: options.Timeout}}, nil
}
func jetourPhone(phone string) bool { return regexp.MustCompile("^1[3-9][0-9]{9}$").MatchString(phone) }
func (c *JetourAccountClient) accountRequest(ctx context.Context, path string, body map[string]any) (map[string]any, error) {
	headers := map[string]string{"Content-Type": "application/json; charset=UTF-8", "User-Agent": "okhttp/4.12.0", "agent": "android", "request-channel": "app", "appVersion": "3.2.92", "appVersionCode": "30292"}
	if path != "/api/v1/common/mobile/sms" {
		headers["tenantId"] = "jetour"
		headers["channelCode"] = "jetour"
		headers["X-BIZ-BRAND"] = "jetour"
	}
	wire, e := compact(body)
	if e != nil {
		return nil, e
	}
	result, e := c.http.request(ctx, "POST", "https://uaa-consumer.jetour.com.cn"+path, headers, wire)
	if e != nil {
		return nil, e
	}
	if text(result["status"]) != "200" && text(result["status"]) != "SUCCEED" {
		return nil, &BusinessError{Code: text(result["error"]), Operation: path, ServerMessage: text(result["message"])}
	}
	return result, nil
}
func (c *JetourAccountClient) SendSMS(ctx context.Context, phone string, slideVerifyParam any) error {
	if !jetourPhone(phone) {
		return fmt.Errorf("invalid phone")
	}
	if slideVerifyParam != nil {
		switch slideVerifyParam.(type) {
		case string, map[string]any:
		default:
			return fmt.Errorf("invalid verification parameter")
		}
	}
	_, e := c.accountRequest(ctx, "/api/v1/common/mobile/sms", map[string]any{"mobile": phone, "template": "register_verification_code", "slideVerifyParam": slideVerifyParam, "version": "3.2.92"})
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
func (c *JetourAccountClient) Login(ctx context.Context, phone, password string) (JetourSession, error) {
	if !jetourPhone(phone) || password == "" || len(password) > 4096 {
		return JetourSession{}, fmt.Errorf("invalid login input")
	}
	result, e := c.accountRequest(ctx, "/api/v1/uaa/mobile/token", map[string]any{"username": phone, "password": password})
	if e != nil {
		return JetourSession{}, e
	}
	return c.loginSession(result)
}
func (c *JetourAccountClient) LoginSMS(ctx context.Context, phone, code string) (JetourSession, error) {
	if !jetourPhone(phone) || !regexp.MustCompile("^[0-9]{4,8}$").MatchString(code) {
		return JetourSession{}, fmt.Errorf("invalid SMS login")
	}
	result, e := c.accountRequest(ctx, "/api/v1/uaa/mobile/mobile-code-login", map[string]any{"mobile": phone, "verificationCode": code, "source": 20, "deviceModel": "Google", "deviceType": "android", "deviceId": c.deviceID})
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
