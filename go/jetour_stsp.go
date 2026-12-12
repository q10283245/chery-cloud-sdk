package cherysdk

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	jetourSTSPAuth        = "/app-vehicle/v1/appKey/sdkAuth"
	jetourSTSPVehicles    = "/app-btkey/v1/btKey/queryBindList"
	jetourSTSPState       = "/app-vehicle/v2/appVehicle/queryVehStatus"
	jetourSTSPStateEV     = "/app-vehicle/v2/appVehicle/queryVehStatusEV"
	jetourSTSPPermissions = "/app-vehicle/v1/appVehicle/getVehFuns"
)

// JetourSTSPConfig supplies application-scoped interoperability settings, not user credentials.
type JetourSTSPConfig struct {
	BaseURL, AppID, AppSecret, PublicKeyBase64 string
	JetourNTSP                                 *JetourNTSPConfig `json:"jetour_ntsp"`
}

// JetourNTSPConfig supplies the separate NTSP vehicle-state profile.
type JetourNTSPConfig struct {
	BaseURL   string `json:"base_url"`
	Brand     string `json:"brand"`
	AppSecret string `json:"app_secret"`
}

func (JetourNTSPConfig) String() string   { return "JetourNTSPConfig([redacted])" }
func (JetourNTSPConfig) GoString() string { return "JetourNTSPConfig([redacted])" }

func (JetourSTSPConfig) String() string   { return "JetourSTSPConfig([redacted])" }
func (JetourSTSPConfig) GoString() string { return "JetourSTSPConfig([redacted])" }

type JetourSTSPOptions struct {
	Config     *JetourSTSPConfig
	HTTP       HTTPDoer
	Timeout    time.Duration
	PcodeToken string // 登录响应 pwdToken；车控请求以 pcode_token 头发送
}

// JetourSTSPClient is a Jetour STSP adapter with NTSP vehicle-state routing. Constructors do not log in,
// send SMS, register keys or contact the service. The caller supplies an existing SDK token.
// Operations are serialized; no POST retry or fallback to another brand is performed.
type JetourSTSPClient struct {
	mu                      sync.Mutex
	cfg                     stspConfig
	public                  *rsa.PublicKey
	token, deviceID, userID string
	key                     []byte
	http                    *Client
	pcodeToken              string
	statePaths              map[string]string // vin -> selected state path, cached
}

func (*JetourSTSPClient) String() string   { return "JetourSTSPClient([redacted])" }
func (*JetourSTSPClient) GoString() string { return "JetourSTSPClient([redacted])" }
func NewJetourSTSPClient(sdkToken, deviceID string, options JetourSTSPOptions) (*JetourSTSPClient, error) {
	if !jetourCredential(sdkToken, 8192) || !jetourCredential(deviceID, 128) {
		return nil, fmt.Errorf("usable SDK token and stable device ID required")
	}
	cfg, e := stspSettings()
	if e != nil {
		return nil, e
	}
	if options.Config != nil {
		v := *options.Config
		cfg = stspConfig{Base: v.BaseURL, AppID: v.AppID, Secret: v.AppSecret, PublicKey: v.PublicKeyBase64, Brand: "jetour"}
		if v.JetourNTSP != nil {
			profile := *v.JetourNTSP
			cfg.JetourNTSP = &profile
		}
	}
	u, e := url.Parse(cfg.Base)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("valid HTTPS Jetour base required")
	}
	if !jetourCredential(cfg.AppID, 256) || !jetourCredential(cfg.Secret, 4096) {
		return nil, fmt.Errorf("invalid Jetour application configuration")
	}
	public, e := stspPublic(cfg)
	if e != nil {
		return nil, e
	}
	if options.Timeout <= 0 {
		options.Timeout = 20 * time.Second
	}
	if options.HTTP == nil {
		options.HTTP = &http.Client{Timeout: options.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	if options.PcodeToken != "" && !jetourCredential(options.PcodeToken, 4096) {
		return nil, fmt.Errorf("invalid Jetour control credential")
	}
	return &JetourSTSPClient{cfg: cfg, public: public, token: sdkToken, deviceID: deviceID,
		pcodeToken: options.PcodeToken, statePaths: map[string]string{},
		http: &Client{http: options.HTTP, timeout: options.Timeout}}, nil
}
func jetourCredential(value string, max int) bool {
	if value == "" || len(value) > max || strings.TrimSpace(value) != value {
		return false
	}
	for _, c := range value {
		if c < 32 || c == 127 {
			return false
		}
	}
	return true
}
func jetourVIN(vin string) bool { return regexp.MustCompile(`^[A-HJ-NPR-Z0-9]{17}$`).MatchString(vin) }

// UpdateCredentials invalidates the cached SDK-auth identity on any token/device change.
func (c *JetourSTSPClient) UpdateCredentials(sdkToken, deviceID string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !jetourCredential(sdkToken, 8192) || !jetourCredential(deviceID, 128) {
		return fmt.Errorf("invalid Jetour credentials")
	}
	if c.token != sdkToken || c.deviceID != deviceID {
		for i := range c.key {
			c.key[i] = 0
		}
		c.key = nil
		c.userID = ""
		c.token = sdkToken
		c.deviceID = deviceID
		c.statePaths = map[string]string{}
		c.pcodeToken = ""
	}
	return nil
}

// SetControlCredential sets the login response pwdToken (BFG JWT) used as the
// pcode_token header on control requests. Empty input clears it.
func (c *JetourSTSPClient) SetControlCredential(pcodeToken string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if pcodeToken != "" && !jetourCredential(pcodeToken, 4096) {
		return fmt.Errorf("invalid Jetour control credential")
	}
	c.pcodeToken = pcodeToken
	return nil
}
func (c *JetourSTSPClient) Authenticate(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.authenticate(ctx); e != nil {
		return "", e
	}
	return c.userID, nil
}
func (c *JetourSTSPClient) authenticate(ctx context.Context) error {
	if len(c.key) != 0 && c.userID != "" {
		return nil
	}
	hash := md5.Sum([]byte(c.deviceID))
	value, e := c.request(ctx, jetourSTSPAuth, map[string]any{"userId": "", "phoneSn": hex.EncodeToString(hash[:]), "osType": "ANDROID", "osVersion": "33", "deviceToken": ""}, nil)
	if e != nil {
		return e
	}
	user, validUser := jetourSTSPUserID(value["userId"])
	if !validUser {
		return fmt.Errorf("Jetour sdkAuth missing user ID")
	}
	secret, ok := value["aesKey"].(string)
	if !ok || !jetourCredential(secret, 4096) {
		return fmt.Errorf("Jetour sdkAuth missing AES material")
	}
	sum := md5.Sum([]byte(secret))
	c.key = []byte(hex.EncodeToString(sum[:])[8:24])
	c.userID = user
	return nil
}
func (c *JetourSTSPClient) request(ctx context.Context, path string, body map[string]any, key []byte, beforeSend ...func() error) (map[string]any, error) {
	if (path != jetourSTSPAuth && path != jetourSTSPVehicles && path != jetourSTSPState && path != jetourSTSPStateEV && path != jetourSTSPPermissions && path != jetourSTSPScenes && path != jetourSTSPControl && path != jetourSTSPResult) || ((path == jetourSTSPControl || path == jetourSTSPResult || path == jetourSTSPScenes) && len(key) == 0) {
		return nil, fmt.Errorf("unsupported Jetour read route")
	}
	plain, e := compact(body)
	if e != nil {
		return nil, fmt.Errorf("invalid Jetour request object")
	}
	random := make([]byte, 16)
	if _, e = rand.Read(random); e != nil {
		return nil, e
	}
	n, e := rand.Int(rand.Reader, big.NewInt(100000000))
	if e != nil {
		return nil, e
	}
	now := time.Now()
	fields := map[string]any{"apiCode": path, "appId": c.cfg.AppID, "body": string(plain), "randomstr": hex.EncodeToString(random), "transationid": c.cfg.AppID + now.Format("20060102150405") + fmt.Sprintf("%08d", n.Int64()), "timestamp": strconv.FormatInt(now.UnixMilli(), 10)}
	signature := stspSign(fields, c.cfg.Secret)
	var encrypted []byte
	if key == nil {
		encrypted, e = stspEncryptRSA(plain, c.public)
	} else {
		encrypted, e = stspAES(plain, key, false)
	}
	if e != nil {
		return nil, e
	}
	fields["sign"] = signature
	fields["body"] = base64.StdEncoding.EncodeToString(encrypted)
	wire, e := compact(fields)
	if e != nil {
		return nil, e
	}
	if path == jetourSTSPControl && len(beforeSend) > 0 {
		if e := beforeSend[0](); e != nil {
			return nil, e
		}
	}
	headers := map[string]string{"Content-Type": "application/json; charset=utf-8", "User-Agent": "okhttp/4.12.0", "Access_token": c.token, "tenantId": "jetour", "channelCode": "jetour", "channel_code": "jetour", "X-BIZ-BRAND": "jetour"}
	if path == jetourSTSPControl && c.pcodeToken != "" {
		headers["pcode_token"] = c.pcodeToken
	}
	response, e := c.http.request(ctx, "POST", strings.TrimRight(c.cfg.Base, "/")+path, headers, wire)
	if e != nil {
		return nil, e
	}
	if text(response["status"]) != "SUCCEED" || text(response["errorCode"]) != "200" {
		return nil, &BusinessError{Code: text(response["errorCode"]), Operation: path, ServerMessage: strings.TrimSpace(text(response["errorMessage"]) + " " + text(response["extMessage"]))}
	}
	if route, exists := response["apiCode"]; exists {
		v, ok := route.(string)
		if !ok || (v != path && v != "/jetour.mychery.com:86"+path) {
			return nil, fmt.Errorf("Jetour response route mismatch")
		}
	}
	encoded, ok := response["body"].(string)
	if !ok || len(encoded) > 1400000 {
		return nil, fmt.Errorf("invalid Jetour body")
	}
	raw, e := stspDecodeBody(encoded)
	if e != nil || len(raw) == 0 || len(raw) > 1024*1024 {
		return nil, fmt.Errorf("invalid Jetour encrypted response")
	}
	var clear []byte
	if key == nil {
		clear, e = stspRecoverRSA(raw, c.public)
	} else {
		clear, e = stspAES(raw, key, true)
	}
	if e != nil {
		return nil, e
	}
	var result map[string]any
	if decode(clear, &result) != nil || result == nil {
		return nil, fmt.Errorf("invalid Jetour response object")
	}
	if key != nil {
		if actual, exists := result["userId"]; exists {
			user, valid := jetourSTSPUserID(actual)
			if !valid || user != c.userID {
				return nil, fmt.Errorf("Jetour response account mismatch")
			}
		}
	}
	return result, nil
}

// Vehicles merges bound and granted rows without inferring command permission from their source.
// jetourListSources contains bound/granted; a bound row wins overlapping fields for the same VIN.
func (c *JetourSTSPClient) Vehicles(ctx context.Context) ([]map[string]any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.vehicles(ctx)
}
func (c *JetourSTSPClient) vehicles(ctx context.Context) ([]map[string]any, error) {
	if e := c.authenticate(ctx); e != nil {
		return nil, e
	}
	raw, e := c.request(ctx, jetourSTSPVehicles, map[string]any{"brandCode": "JETOUR", "userId": c.userID}, c.key)
	if e != nil {
		return nil, e
	}
	result := []map[string]any{}
	index := map[string]int{}
	for _, source := range []struct{ key, label string }{{"bindDtos", "bound"}, {"grantDtos", "granted"}} {
		rows, ok := raw[source.key].([]any)
		if !ok || len(rows) > 4096 {
			return nil, fmt.Errorf("invalid Jetour vehicle list")
		}
		seenInGroup := map[string]bool{}
		for _, item := range rows {
			row, ok := item.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("invalid Jetour vehicle row")
			}
			vin, ok := row["vin"].(string)
			if !ok || !jetourVIN(vin) {
				return nil, fmt.Errorf("invalid Jetour list VIN")
			}
			if seenInGroup[vin] {
				return nil, fmt.Errorf("duplicate VIN within Jetour list group")
			}
			seenInGroup[vin] = true
			if at, exists := index[vin]; exists {
				sources := result[at]["jetourListSources"].([]string)
				if len(sources) == 0 || sources[len(sources)-1] != source.label {
					result[at]["jetourListSources"] = append(sources, source.label)
				}
				continue
			}
			if len(result) >= 4096 {
				return nil, fmt.Errorf("Jetour merged list exceeds limit")
			}
			copied := map[string]any{}
			for k, v := range row {
				copied[k] = v
			}
			copied["jetourListSources"] = []string{source.label}
			index[vin] = len(result)
			result = append(result, copied)
		}
	}
	return result, nil
}
func (c *JetourSTSPClient) boundVehicle(ctx context.Context, vin string) (map[string]any, error) {
	if !jetourVIN(vin) {
		return nil, fmt.Errorf("invalid Jetour VIN")
	}
	rows, e := c.vehicles(ctx)
	if e != nil {
		return nil, e
	}
	for _, row := range rows {
		if row["vin"] == vin {
			return row, nil
		}
	}
	return nil, fmt.Errorf("vehicle is not in current Jetour account list")
}
func jetourVehiclePlatform(row map[string]any) (int, error) {
	value := row["platform"]
	if value == nil {
		return 2, nil
	}
	var platform float64
	switch v := value.(type) {
	case string:
		if v == "0" {
			return 0, nil
		}
		if v == "2" {
			return 2, nil
		}
		return 0, fmt.Errorf("unsupported Jetour vehicle platform")
	case json.Number:
		var e error
		platform, e = strconv.ParseFloat(string(v), 64)
		if e != nil {
			return 0, fmt.Errorf("unsupported Jetour vehicle platform")
		}
	case float64:
		platform = v
	case float32:
		platform = float64(v)
	case int:
		platform = float64(v)
	case int64:
		platform = float64(v)
	default:
		return 0, fmt.Errorf("unsupported Jetour vehicle platform")
	}
	if platform == 0 {
		return 0, nil
	}
	if platform == 2 {
		return 2, nil
	}
	return 0, fmt.Errorf("unsupported Jetour vehicle platform")
}
func (c *JetourSTSPClient) bound(ctx context.Context, vin string) error {
	row, e := c.boundVehicle(ctx, vin)
	if e != nil {
		return e
	}
	platform, e := jetourVehiclePlatform(row)
	if e != nil {
		return e
	}
	if platform != 2 {
		return fmt.Errorf("Jetour NTSP operation is not supported")
	}
	return nil
}
func (c *JetourSTSPClient) ntspState(ctx context.Context, vin string) (map[string]any, error) {
	profile := c.cfg.JetourNTSP
	if profile == nil {
		return nil, fmt.Errorf("Jetour NTSP profile required")
	}
	u, e := url.Parse(profile.BaseURL)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(profile.BaseURL, "#") || (u.Path != "" && u.Path != "/") || profile.Brand != "jetour" || !jetourCredential(profile.AppSecret, 4096) {
		return nil, fmt.Errorf("invalid Jetour NTSP profile")
	}
	body := map[string]any{"vin": vin}
	wire, e := compact(body)
	if e != nil {
		return nil, e
	}
	random := make([]byte, 16)
	if _, e = rand.Read(random); e != nil {
		return nil, e
	}
	nonce, timestamp := hex.EncodeToString(random), strconv.FormatInt(time.Now().UnixMilli(), 10)
	signature, e := sign(body, profile.AppSecret, nonce, timestamp, profile.Brand)
	if e != nil {
		return nil, e
	}
	const path = "/asd/v1/rt/data"
	response, e := c.http.requestLimit(ctx, "POST", strings.TrimRight(profile.BaseURL, "/")+path, map[string]string{
		"Content-Type": "application/json; charset=utf-8", "userId": c.userID, "Authorization": c.token,
		"x-App-Id": profile.Brand, "x-App-Sys": "Android", "x-App-Sys-Version": "33", "x-Mobile-Model": "CheryVehicleSDK",
		"nonce": nonce, "timestamp": timestamp, "sign": signature,
	}, wire, 1024*1024)
	if e != nil {
		var httpError *HTTPError
		if errors.As(e, &httpError) && httpError.Status == http.StatusUnauthorized {
			for i := range c.key {
				c.key[i] = 0
			}
			c.key = nil
			c.userID = ""
		}
		return nil, e
	}
	if text(response["code"]) != "000000" {
		message := ""
		for _, field := range []string{"message", "msg", "description"} {
			if value, ok := response[field].(string); ok && value != "" {
				message = value
				break
			}
		}
		return nil, &BusinessError{Code: text(response["code"]), Operation: path, ServerMessage: message}
	}
	var raw map[string]any
	switch value := response["body"].(type) {
	case string:
		if len(value) > 1024*1024 || decode([]byte(value), &raw) != nil || raw == nil {
			return nil, fmt.Errorf("invalid Jetour NTSP state body")
		}
	case map[string]any:
		encoded, e := compact(value)
		if e != nil || len(encoded) > 1024*1024 {
			return nil, fmt.Errorf("invalid Jetour NTSP state body")
		}
		raw = value
	default:
		return nil, fmt.Errorf("invalid Jetour NTSP state body")
	}
	if raw["vin"] != vin {
		return nil, fmt.Errorf("Jetour NTSP state VIN mismatch")
	}
	return raw, nil
}

var jetourStateSignals = []string{"vehStatus", "mileage", "drivMileage", "fuelLevel", "soc",
	"batteryCapacity", "electricEnduranceMileage", "electricitySurplus", "lfbfDoor", "rhbfDoor",
	"lrbfDoor", "rrbfDoor", "doorLock", "lockParameter", "fortification", "airCondSwitch", "batteryVoltage"}

func jetourStateHasData(raw map[string]any) bool {
	for _, key := range jetourStateSignals {
		if value, exists := raw[key]; exists && value != nil {
			switch v := value.(type) {
			case string:
				if v != "" && v != "0xFFFF" {
					return true
				}
			case bool:
				return true
			case json.Number:
				number, err := v.Float64()
				if err == nil && !math.IsNaN(number) && !math.IsInf(number, 0) {
					return true
				}
			case float64:
				if !math.IsNaN(v) && !math.IsInf(v, 0) {
					return true
				}
			case int, int64:
				return true
			}
		}
	}
	return false
}

// State auto-selects a useful endpoint, rechecking the other one if a cached
// endpoint becomes empty. Pass one optional bool to force EV (true) or general (false).
func (c *JetourSTSPClient) State(ctx context.Context, vin string, ev ...bool) (VehicleState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(ev) > 1 {
		return VehicleState{}, fmt.Errorf("at most one EV override is allowed")
	}
	vehicle, scopeErr := c.boundVehicle(ctx, vin)
	if scopeErr != nil {
		return VehicleState{}, scopeErr
	}
	platform, scopeErr := jetourVehiclePlatform(vehicle)
	if scopeErr != nil {
		return VehicleState{}, scopeErr
	}
	if platform == 0 {
		value, readErr := c.ntspState(ctx, vin)
		if readErr != nil {
			return VehicleState{}, readErr
		}
		return VehicleState{Values: value, FetchedAt: time.Now()}, nil
	}
	forced := len(ev) > 0
	paths := []string{jetourSTSPState}
	if forced && ev[0] {
		paths = []string{jetourSTSPStateEV}
	} else if !forced {
		if cached, ok := c.statePaths[vin]; ok {
			paths = []string{cached}
			if cached == jetourSTSPState {
				paths = append(paths, jetourSTSPStateEV)
			} else {
				paths = append(paths, jetourSTSPState)
			}
		} else {
			paths = []string{jetourSTSPState, jetourSTSPStateEV}
		}
	}
	var empty map[string]any
	var raw map[string]any
	var e error
	for _, path := range paths {
		raw, e = c.request(ctx, path, map[string]any{"userId": c.userID, "vin": vin}, c.key)
		if e != nil {
			return VehicleState{}, e
		}
		if value, ok := raw["vin"]; ok && value != vin {
			return VehicleState{}, fmt.Errorf("Jetour state VIN mismatch")
		}
		if !forced && !jetourStateHasData(raw) {
			delete(c.statePaths, vin)
			empty = raw
			continue
		}
		if !forced {
			c.statePaths[vin] = path
		}
		break
	}
	if raw == nil {
		raw = empty
	}
	return VehicleState{Values: JetourVehicleState(raw), FetchedAt: time.Now()}, nil
}
func (c *JetourSTSPClient) Permissions(ctx context.Context, vin string) (map[string]any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.bound(ctx, vin); e != nil {
		return nil, e
	}
	raw, e := c.request(ctx, jetourSTSPPermissions, map[string]any{"userId": c.userID, "vin": vin}, c.key)
	if e != nil {
		return nil, e
	}
	if actual, exists := raw["vin"]; exists && actual != vin {
		return nil, fmt.Errorf("Jetour permission VIN mismatch")
	}
	return raw, nil
}

// Numeric JSON user IDs are accepted only as non-negative, exactly representable integers.
func jetourSTSPUserID(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		if !jetourCredential(v, 256) {
			return "", false
		}
		for _, ch := range v {
			if ch > 126 {
				return "", false
			}
		}
		return v, true
	case json.Number:
		text := string(v)
		if !regexp.MustCompile(`^(0|[1-9][0-9]*)$`).MatchString(text) {
			return "", false
		}
		number, e := strconv.ParseUint(text, 10, 64)
		if e != nil || number > 9007199254740991 {
			return "", false
		}
		return text, true
	case int:
		if v >= 0 && uint64(v) <= 9007199254740991 {
			return strconv.Itoa(v), true
		}
	case int64:
		if v >= 0 && v <= 9007199254740991 {
			return strconv.FormatInt(v, 10), true
		}
	}
	return "", false
}
