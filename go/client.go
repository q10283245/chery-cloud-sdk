package cherysdk

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

//go:embed protocol_defaults.json
var defaults []byte

type Config struct {
	AuthBase       string `json:"auth_base"`
	BFFBase        string `json:"bff_base"`
	NTSPBase       string `json:"ntsp_base"`
	DTSPBase       string `json:"dtsp_base,omitempty"`
	DTSPAppID      string `json:"dtsp_app_id,omitempty"`
	DTSPSecret     string `json:"dtsp_app_secret,omitempty"`
	AppBodyKey     string `json:"app_body_key_base64"`
	NTSPSecret     string `json:"ntsp_app_secret"`
	Brand          string `json:"brand"`
	AppVersion     string `json:"app_version"`
	AppVersionCode string `json:"app_version_code"`
}

func (Config) String() string   { return "Config([redacted])" }
func (Config) GoString() string { return "Config([redacted])" }
func DefaultConfig() Config {
	var c Config
	if e := json.Unmarshal(defaults, &c); e != nil {
		panic("invalid bundled config")
	}
	return c
}

type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}
type Options struct {
	Config  *Config
	Store   Store
	HTTP    HTTPDoer
	Timeout time.Duration
}
type Client struct {
	controlCredential string
	stsp              stspSession
	cfg               Config
	store             Store
	http              HTTPDoer
	timeout           time.Duration
	session           Session
	bodyKey           []byte
	lastSeq           int64
}

func (*Client) String() string   { return "CheryClient([redacted])" }
func (*Client) GoString() string { return "CheryClient([redacted])" }
func NewClient(o Options) (*Client, error) {
	cfg := DefaultConfig()
	if o.Config != nil {
		cfg = *o.Config
	}
	if cfg.DTSPBase == "" {
		cfg.DTSPBase = dtspBase
	}
	if cfg.DTSPAppID == "" {
		cfg.DTSPAppID = dtspAppID
	}
	if cfg.DTSPSecret == "" {
		cfg.DTSPSecret = dtspSecret
	}
	for _, base := range []string{cfg.AuthBase, cfg.BFFBase, cfg.NTSPBase, cfg.DTSPBase} {
		u, e := url.Parse(base)
		if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return nil, fmt.Errorf("valid HTTPS API bases required")
		}
	}
	key, e := base64.StdEncoding.DecodeString(cfg.AppBodyKey)
	if e != nil || (len(key) != 16 && len(key) != 24 && len(key) != 32) {
		return nil, fmt.Errorf("invalid App encryption key")
	}
	if o.Store == nil {
		o.Store = &MemoryStore{}
	}
	if o.Timeout <= 0 {
		o.Timeout = 20 * time.Second
	}
	if o.HTTP == nil {
		o.HTTP = &http.Client{Timeout: o.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	b := make([]byte, 16)
	if _, e = rand.Read(b); e != nil {
		return nil, e
	}
	return &Client{cfg: cfg, store: o.Store, http: o.HTTP, timeout: o.Timeout, bodyKey: key, session: Session{Version: 1, DeviceID: formatDeviceID(b), App: map[string]any{}, SDK: map[string]any{}}}, nil
}
func (c *Client) Restore() (bool, error) {
	s, e := c.store.Load()
	if e != nil {
		return false, e
	}
	if s == nil {
		return false, nil
	}
	return true, c.ImportSession(*s)
}
func (c *Client) ImportSession(s Session) error {
	if s.Version != 1 || text(s.App["accessToken"]) == "" {
		return fmt.Errorf("invalid session")
	}
	if s.DeviceID == "" {
		s.DeviceID = c.session.DeviceID
	}
	s = cleanSession(s)
	c.controlCredential = ""
	c.stsp = stspSession{}
	c.session = s
	return c.store.Save(s)
}
func (c *Client) ClearSession() error {
	if e := c.store.Clear(); e != nil {
		return e
	}
	c.controlCredential = ""
	c.stsp = stspSession{}
	c.session = Session{Version: 1, DeviceID: c.session.DeviceID, App: map[string]any{}, SDK: map[string]any{}}
	return nil
}

// SetControlCredential accepts only an already-established opaque x-Rc-Pwd value.
func (c *Client) SetControlCredential(value string) error {
	if strings.ContainsAny(value, "\r\n") {
		return fmt.Errorf("invalid control credential header")
	}
	c.controlCredential = value
	return nil
}
func (c *Client) save() error { return c.store.Save(cleanSession(c.session)) }
func (c *Client) request(ctx context.Context, method, address string, headers map[string]string, body []byte) (map[string]any, error) {
	return c.requestLimit(ctx, method, address, headers, body, 8*1024*1024)
}
func (c *Client) requestLimit(ctx context.Context, method, address string, headers map[string]string, body []byte, limit int64, requiredStatus ...int) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	r, e := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body))
	if e != nil {
		return nil, fmt.Errorf("invalid request")
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	res, e := c.http.Do(r)
	if e != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("network request failed")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 || (len(requiredStatus) > 0 && res.StatusCode != requiredStatus[0]) {
		return nil, &HTTPError{res.StatusCode}
	}
	data, e := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if e != nil || int64(len(data)) > limit {
		return nil, fmt.Errorf("response missing or too large")
	}
	var out map[string]any
	if e = decode(data, &out); e != nil || out == nil {
		return nil, fmt.Errorf("invalid JSON response")
	}
	return out, nil
}
func (c *Client) ensureApp(ctx context.Context) error {
	if text(c.session.App["accessToken"]) == "" {
		return fmt.Errorf("login or restore session first")
	}
	if expired(c.session.App["expireAt"]) {
		return c.RefreshAppToken(ctx)
	}
	return nil
}
func (c *Client) app(ctx context.Context, path string, body any, auth, authService bool, method string, query map[string]any, retry bool) (any, error) {
	if auth {
		if e := c.ensureApp(ctx); e != nil {
			return nil, e
		}
	}
	q := ""
	if auth {
		q = "access_token=" + text(c.session.App["accessToken"]) + "&"
	}
	q += "terminal=3"
	keys := []string{}
	for k := range query {
		if k == "access_token" || k == "terminal" {
			return nil, fmt.Errorf("reserved query parameter")
		}
		keys = append(keys, k)
	}
	sortStrings(keys)
	for _, k := range keys {
		q += "&" + k + "=" + text(query[k])
	}
	encoded, e := appEncrypt(q, c.bodyKey, nil)
	if e != nil {
		return nil, e
	}
	var payload []byte
	if body != nil {
		raw, e := compact(body)
		if e != nil {
			return nil, e
		}
		encrypted, e := appEncrypt(string(raw), c.bodyKey, nil)
		if e != nil {
			return nil, e
		}
		payload = []byte(encrypted)
	}
	base := c.cfg.BFFBase
	if authService {
		base = c.cfg.AuthBase
	}
	address := strings.TrimRight(base, "/") + "/" + strings.TrimLeft(path, "/") + "?" + url.Values{"encryptParam": {encoded}}.Encode()
	headers := map[string]string{"Content-Type": "application/json; charset=UTF-8", "Accept": "application/json, text/plain, */*", "Accept-Language": "zh-CN,zh;q=0.9", "agent": "android", "request-channel": "app", "appVersion": c.cfg.AppVersion, "appVersionCode": c.cfg.AppVersionCode, "encryptFlag": "true"}
	v, e := c.request(ctx, method, address, headers, payload)
	var he *HTTPError
	unauth := (errors.As(e, &he) && he.Status == 401) || (e == nil && text(v["status"]) == "401")
	if unauth && auth && retry {
		if e = c.RefreshAppToken(ctx); e != nil {
			return nil, e
		}
		return c.app(ctx, path, body, auth, authService, method, query, false)
	}
	if e != nil {
		return nil, e
	}
	if text(v["status"]) != "200" {
		return nil, &BusinessError{Code: text(v["status"]), Operation: path, ServerMessage: responseMessage(v)}
	}
	return v["data"], nil
}
func sortStrings(v []string) {
	for i := 1; i < len(v); i++ {
		for j := i; j > 0 && v[j] < v[j-1]; j-- {
			v[j], v[j-1] = v[j-1], v[j]
		}
	}
}
func (c *Client) Login(ctx context.Context, phone, password string) error {
	if !regexp.MustCompile(`^\d{11}$`).MatchString(phone) {
		return fmt.Errorf("expected 11-digit mobile number")
	}
	v, e := c.app(ctx, "api/v1/common/secret", map[string]any{"algorithm": "aes", "username": phone}, false, true, "POST", nil, false)
	if e != nil {
		return e
	}
	info, ok := v.(map[string]any)
	if !ok {
		return fmt.Errorf("missing AES login parameters")
	}
	key, ok := info["random"].(string)
	if !ok {
		return fmt.Errorf("missing random")
	}
	iv, ok := info["iv"].(string)
	if !ok {
		return fmt.Errorf("missing IV")
	}
	pwd, e := passwordEncrypt(password, key, iv)
	if e != nil {
		return e
	}
	v, e = c.app(ctx, "api/v1/uaa/mobile/token/secret/app", map[string]any{"username": phone, "password": pwd, "client_id": "bigapp", "source": 20, "deviceCode": "Google", "deviceType": "android", "deviceId": c.session.DeviceID}, false, true, "POST", nil, false)
	if e != nil {
		return e
	}
	app, ok := v.(map[string]any)
	if !ok || text(app["accessToken"]) == "" {
		return fmt.Errorf("missing accessToken")
	}
	c.controlCredential = ""
	c.stsp = stspSession{}
	c.session = Session{Version: 1, Phone: phone, DeviceID: c.session.DeviceID, App: app, SDK: map[string]any{}}
	return c.save()
}

// SendSMSCode sends one request. slideVerifyParam is the legitimate slider result or nil.
// A transport failure does not imply no SMS was sent; callers must not blindly retry.
func (c *Client) SendSMSCode(ctx context.Context, phone string, slideVerifyParam map[string]any) (any, error) {
	if !regexp.MustCompile(`^[0-9]{11}$`).MatchString(phone) {
		return nil, fmt.Errorf("expected 11-digit mobile number")
	}
	return c.app(ctx, "api/v1/common/mobile/sms", map[string]any{"mobile": phone, "template": "register_verification_code", "slideVerifyParam": slideVerifyParam, "version": c.cfg.AppVersion}, false, true, "POST", nil, false)
}

// LoginSMS consumes a user-entered code string; an optional model overrides the known protocol profile.
func (c *Client) LoginSMS(ctx context.Context, phone, code string, deviceModel ...string) error {
	if !regexp.MustCompile(`^[0-9]{11}$`).MatchString(phone) || len([]rune(code)) < 4 || strings.TrimSpace(code) == "" {
		return fmt.Errorf("expected mobile number and code string of at least four characters")
	}
	model := "Google"
	if len(deviceModel) > 1 {
		return fmt.Errorf("at most one device model")
	}
	if len(deviceModel) == 1 {
		model = deviceModel[0]
	}
	if strings.TrimSpace(model) == "" {
		return fmt.Errorf("device model required")
	}
	v, e := c.app(ctx, "api/v1/uaa/mobile/mobile-code-login", map[string]any{"mobile": phone, "verificationCode": code, "source": 20, "deviceModel": model, "deviceType": "android", "deviceId": c.session.DeviceID}, false, true, "POST", nil, false)
	if e != nil {
		return e
	}
	app, ok := v.(map[string]any)
	if !ok || text(app["accessToken"]) == "" {
		return fmt.Errorf("SMS login missing accessToken")
	}
	c.controlCredential = ""
	c.stsp = stspSession{}
	c.session = Session{Version: 1, Phone: phone, DeviceID: c.session.DeviceID, App: app, SDK: map[string]any{}}
	return c.save()
}
func (c *Client) RefreshAppToken(ctx context.Context) error {
	token := text(c.session.App["refreshToken"])
	if token == "" {
		return fmt.Errorf("no refresh token; login again")
	}
	v, e := c.app(ctx, "api/v1/uaa/oauth/refresh-token", map[string]any{"client_id": "bigapp", "grant_type": "refresh_token", "refresh_token": token}, false, true, "POST", nil, false)
	if e != nil {
		return e
	}
	a, ok := v.(map[string]any)
	if !ok || text(a["accessToken"]) == "" {
		return fmt.Errorf("refresh missing accessToken")
	}
	delete(c.session.App, "expireAt")
	for k, v := range a {
		if v != nil {
			c.session.App[k] = v
		}
	}
	return c.save()
}
func (c *Client) Vehicles(ctx context.Context) ([]map[string]any, error) {
	v, e := c.app(ctx, "web/chery/car-service/v2/car-manage/list", nil, true, false, "GET", map[string]any{"mergeAuthFlag": 1}, true)
	if e != nil {
		return nil, e
	}
	list, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("invalid vehicle list")
	}
	out := []map[string]any{}
	for _, x := range list {
		m, ok := x.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid vehicle record")
		}
		out = append(out, m)
	}
	return out, nil
}
func (c *Client) Vehicle(ctx context.Context, vin string) (map[string]any, error) {
	cars, e := c.Vehicles(ctx)
	if e != nil {
		return nil, e
	}
	matches := []map[string]any{}
	for _, car := range cars {
		if vin == "" || text(car["vin"]) == vin {
			matches = append(matches, car)
		}
	}
	if len(matches) != 1 {
		return nil, fmt.Errorf("select one bound vehicle by VIN")
	}
	car := matches[0]
	if !regexp.MustCompile(`^[A-HJ-NPR-Z0-9]{17}$`).MatchString(text(car["vin"])) {
		return nil, fmt.Errorf("invalid VIN")
	}
	if text(car["platform"]) != "0" && text(car["platform"]) != "1" && text(car["platform"]) != "2" {
		return nil, fmt.Errorf("only platforms 0, 1 and 2 are supported")
	}
	return car, nil
}
func (c *Client) RefreshSDKToken(ctx context.Context) error {
	if c.session.Phone == "" {
		return fmt.Errorf("session has no phone")
	}
	v, e := c.app(ctx, "web/chery/car-service/v2/car-appsdk/getTspSdkToken", map[string]any{"phone": c.session.Phone}, true, false, "POST", nil, true)
	if e != nil {
		return e
	}
	sdk, ok := v.(map[string]any)
	if !ok || text(sdk["sdk_token"]) == "" || text(sdk["userId"]) == "" {
		return fmt.Errorf("SDK exchange requires verification or returned no token")
	}
	c.session.SDK = sdk
	return c.save()
}
func (c *Client) ensureSDK(ctx context.Context) error {
	if text(c.session.SDK["sdk_token"]) == "" || expired(c.session.SDK["sdk_token_expire"]) {
		if e := c.RefreshSDKToken(ctx); e != nil {
			return e
		}
	}
	if text(c.session.SDK["userId"]) == "" {
		return fmt.Errorf("no SDK userId")
	}
	return nil
}
func (c *Client) native(ctx context.Context, path string, body map[string]any, codes ...string) (any, error) {
	if e := c.ensureSDK(ctx); e != nil {
		return nil, e
	}
	raw, e := compact(body)
	if e != nil {
		return nil, e
	}
	var normalized map[string]any
	if e = decode(raw, &normalized); e != nil {
		return nil, e
	}
	n, e := nonce()
	if e != nil {
		return nil, e
	}
	ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
	signature, e := sign(normalized, c.cfg.NTSPSecret, n, ts, c.cfg.Brand)
	if e != nil {
		return nil, e
	}
	headers := map[string]string{"Content-Type": "application/json", "userId": text(c.session.SDK["userId"]), "Authorization": text(c.session.SDK["sdk_token"]), "x-App-Id": c.cfg.Brand, "x-App-Sys": "Android", "x-App-Sys-Version": "33", "x-Mobile-Model": "Pixel 5", "timestamp": ts, "nonce": n, "sign": signature}
	if c.controlCredential != "" {
		headers["x-Rc-Pwd"] = c.controlCredential
	}
	v, e := c.request(ctx, "POST", strings.TrimRight(c.cfg.NTSPBase, "/")+path, headers, raw)
	if e != nil {
		return nil, e
	}
	accepted := false
	for _, code := range codes {
		if text(v["code"]) == code {
			accepted = true
		}
	}
	if !accepted {
		return nil, &BusinessError{Code: text(v["code"]), Operation: path, ServerMessage: responseMessage(v)}
	}
	b := v["body"]
	if s, ok := b.(string); ok {
		if strings.TrimSpace(s) == "" {
			return nil, nil
		}
		var parsed any
		if e = decode([]byte(s), &parsed); e != nil {
			return nil, fmt.Errorf("invalid native body")
		}
		return parsed, nil
	}
	return b, nil
}
func (c *Client) State(ctx context.Context, vin string) (VehicleState, error) {
	car, e := c.Vehicle(ctx, vin)
	if e != nil {
		return VehicleState{}, e
	}
	var v any
	if text(car["platform"]) == "2" {
		var state map[string]any
		state, e = c.stspRead(ctx, "/app-vehicle/v2/appVehicle/queryVehStatusEV", text(car["vin"]))
		if e == nil {
			v = stspState(state)
		}
	} else if text(car["platform"]) == "1" {
		v, e = c.dtsp(ctx, "/cheryAppData/vehicleRealtimeData/getVehicleConditionData", map[string]any{"vin": car["vin"]})
	} else {
		v, e = c.native(ctx, "/asd/v1/rt/data", map[string]any{"vin": car["vin"]}, "000000")
	}
	if e != nil {
		return VehicleState{}, e
	}
	b, ok := v.(map[string]any)
	if !ok || text(b["vin"]) != text(car["vin"]) {
		return VehicleState{}, fmt.Errorf("state VIN mismatch")
	}
	return VehicleState{b, time.Now()}, nil
}
func (c *Client) Permissions(ctx context.Context, vin string) (any, error) {
	car, e := c.Vehicle(ctx, vin)
	if e != nil {
		return nil, e
	}
	if text(car["platform"]) == "2" {
		return c.stspRead(ctx, "/app-vehicle/v1/appVehicle/getVehFuns", text(car["vin"]))
	}

	auth := []any{}
	for _, a := range strings.Split(text(car["autMethod"]), ",") {
		if a == "" {
			continue
		}
		n, e := strconv.Atoi(a)
		if e != nil {
			return nil, fmt.Errorf("invalid authType")
		}
		auth = append(auth, n)
	}
	if text(car["platform"]) == "1" {
		return c.dtsp(ctx, "/cheryAppData/baseData/vehicle/permissionList", map[string]any{"vin": car["vin"], "vehicleTypeId": car["vehicleTypeId"], "appRoleTypeList": auth})
	}
	return c.native(ctx, "/asd/v1/baseData/vehicle/permissions", map[string]any{"vin": car["vin"], "vehicleTypeId": car["vehicleTypeId"], "authType": auth}, "000000")
}
func (c *Client) submit(ctx context.Context, vin, action, path string, params map[string]any) (Ticket, error) {
	car, e := c.Vehicle(ctx, vin)
	if e != nil {
		return Ticket{}, e
	}
	if text(car["platform"]) == "2" {
		return c.submitSTSP(ctx, car, action, params)
	}
	if text(car["platform"]) == "1" {
		return c.submitDTSP(ctx, car, action, params)
	}
	return c.submitNTSP(ctx, text(car["vin"]), action, path, params)
}
func (c *Client) submitNTSP(ctx context.Context, vin, action, path string, params map[string]any) (Ticket, error) {
	var e error
	if e = c.ensureSDK(ctx); e != nil {
		return Ticket{}, e
	}
	ms := time.Now().UnixMilli()
	if ms <= c.lastSeq {
		ms = c.lastSeq + 1
	}
	c.lastSeq = ms
	t := Ticket{VIN: vin, Seq: vin + "-" + strconv.FormatInt(ms, 10), Action: action}
	body := map[string]any{"vin": t.VIN, "seq": t.Seq, "clientType": 1}
	for k, v := range params {
		if _, reserved := body[k]; reserved {
			return Ticket{}, fmt.Errorf("reserved command field")
		}
		body[k] = v
	}
	_, e = c.native(ctx, path, body, "A00079")
	if e != nil {
		var business *BusinessError
		var he *HTTPError
		if errors.As(e, &business) || (errors.As(e, &he) && he.Status >= 400 && he.Status < 500) {
			return t, e
		}
		return t, &CommandUncertainError{t}
	}
	t.Accepted = true
	return t, nil
}
func (c *Client) Lock(ctx context.Context, vin string) (Ticket, error) {
	return c.submit(ctx, vin, "lock", "/asc/v1/vc/lockControl", map[string]any{"lockType": "0"})
}
func (c *Client) Unlock(ctx context.Context, vin string, allowUnverified bool) (Ticket, error) {
	if !allowUnverified {
		return Ticket{}, fmt.Errorf("unlock is unverified; explicit opt-in required")
	}
	return c.submit(ctx, vin, "unlock", "/asc/v1/vc/lockControl", map[string]any{"lockType": "1"})
}

var unverifiedPaths = func() map[string]string {
	out := map[string]string{}
	for k, v := range ControlCatalog() {
		out[k] = v.Path
	}
	return out
}()

func (c *Client) SubmitUnverified(ctx context.Context, vin, action string, params map[string]any, allow bool) (Ticket, error) {
	path, ok := unverifiedPaths[action]
	if !allow || !ok {
		return Ticket{}, fmt.Errorf("unsupported or unverified command requires explicit opt-in")
	}
	prepared, e := prepareControl(action, params)
	if e != nil {
		return Ticket{}, e
	}
	if e = validateRawControl(action, prepared); e != nil {
		return Ticket{}, e
	}
	return c.submit(ctx, vin, action, path, prepared)
}
func (c *Client) CommandResult(ctx context.Context, t Ticket) (Result, error) {
	if t.Platform == 2 {
		return c.stspResult(ctx, t)
	}
	if t.Platform == 1 {
		if t.Seq == "" {
			return Result{}, fmt.Errorf("DTSP server sequence unavailable; do not resubmit")
		}
		v, e := c.dtsp(ctx, "/cheryAppControl/remoteResult/find", map[string]any{"vin": t.VIN, "seq": t.Seq})
		if e != nil {
			return Result{}, e
		}
		return parseDTSPResult(v, t), nil
	}
	if t.Platform != 0 {
		return Result{}, fmt.Errorf("unsupported ticket platform")
	}
	v, e := c.native(ctx, "/asd/v1/vehicle/control/result", map[string]any{"vin": t.VIN, "seq": t.Seq}, "000000")
	if e != nil {
		return Result{}, e
	}
	return parseResult(v, t), nil
}
func parseResult(v any, t Ticket) Result {
	pending := Result{Status: "pending"}
	b, ok := v.(map[string]any)
	if !ok {
		return pending
	}
	content, ok := b["content"].(map[string]any)
	if !ok || text(content["serviceType"]) == "5A02" {
		return pending
	}
	if vin := text(content["vin"]); vin != "" && vin != t.VIN {
		return pending
	}
	data, ok := content["data"].(map[string]any)
	if !ok || text(data["seq"]) != t.Seq {
		return pending
	}
	code := text(data["result"])
	r := Result{Status: "pending", ResultCode: code, ResultTime: text(data["resultTime"])}
	switch code {
	case "1", "3", "4", "6":
		r.Status = "failed"
		r.Reasons, _ = data["reason"].([]any)
	case "5":
		r.Status = "success"
	case "2":
		if text(data["hasAsy"]) == "1" {
			r.Status = "intermediate"
		} else {
			r.Status = "success"
		}
	}
	return r
}
func (c *Client) WaitForCommand(ctx context.Context, t Ticket, timeout, interval time.Duration) (Result, error) {
	if timeout <= 0 || interval <= 0 {
		return Result{}, fmt.Errorf("positive timeout and interval required")
	}
	wait, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		r, e := c.CommandResult(wait, t)
		if e != nil {
			if wait.Err() != nil && ctx.Err() == nil {
				return Result{}, &CommandTimeoutError{t}
			}
			return Result{}, e
		}
		if r.Status == "success" || r.Status == "failed" {
			return r, nil
		}
		timer := time.NewTimer(interval)
		select {
		case <-wait.Done():
			timer.Stop()
			if ctx.Err() != nil {
				return Result{}, ctx.Err()
			}
			return Result{}, &CommandTimeoutError{t}
		case <-timer.C:
		}
	}
}

func formatDeviceID(b []byte) string {
	b[6] = (b[6] & 15) | 64
	b[8] = (b[8] & 63) | 128
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

var readPaths = map[string]bool{"/asd/v1/rt/data": true, "/asd/v1/baseData/vehicle/permissions": true, "/asd/v1/vehicle/location": true, "/asd/v1/vehicle/travel": true, "/asd/v1/vehicle/charge": true, "/asd/v1/vehicle/theft": true, "/asd/v1/vehicle/drive/record/state": true, "/asd/v1/vehicle/drive/record": true, "/asd/v1/vehicle/drive/record/day": true, "/asd/v1/vehicle/drive/record/last": true, "/asd/v1/vehicle/drive/record/last/detail": true, "/asd/v1/vehicle/inspection": true}

func (c *Client) QueryNTSP(ctx context.Context, path string, params map[string]any, vin string) (any, error) {
	if !readPaths[path] {
		return nil, fmt.Errorf("path is not in read-only allowlist")
	}
	car, e := c.Vehicle(ctx, vin)
	if e != nil {
		return nil, e
	}
	if text(car["platform"]) != "0" {
		return nil, fmt.Errorf("QueryNTSP requires platform=0")
	}
	body := map[string]any{}
	for k, v := range params {
		body[k] = v
	}
	if v, ok := body["vin"]; ok && text(v) != text(car["vin"]) {
		return nil, fmt.Errorf("body VIN mismatch")
	}
	body["vin"] = car["vin"]
	return c.native(ctx, path, body, "000000")
}
