package cherysdk

import (
	"context"
	"crypto/aes"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed stsp_defaults.json
var stspDefaults []byte

type stspConfig struct {
	Base       string            `json:"base_url"`
	AppID      string            `json:"app_id"`
	Secret     string            `json:"app_secret"`
	PublicKey  string            `json:"public_key_base64"`
	Brand      string            `json:"brand"`
	JetourNTSP *JetourNTSPConfig `json:"jetour_ntsp"`
}
type stspSession struct {
	binding, userID string
	key             []byte
}

func stspDecodeBody(encoded string) ([]byte, error) {
	return base64.StdEncoding.Strict().DecodeString(strings.NewReplacer("\r", "", "\n", "", "\t", "", " ", "").Replace(encoded))
}
func stspSettings() (stspConfig, error) {
	var c stspConfig
	e := json.Unmarshal(stspDefaults, &c)
	return c, e
}
func stspPublic(c stspConfig) (*rsa.PublicKey, error) {
	b, e := base64.StdEncoding.DecodeString(c.PublicKey)
	if e != nil {
		return nil, fmt.Errorf("invalid STSP public key")
	}
	k, e := x509.ParsePKIXPublicKey(b)
	if e == nil {
		if r, ok := k.(*rsa.PublicKey); ok && r.Size() == 256 {
			return r, nil
		}
	}
	r, e := x509.ParsePKCS1PublicKey(b)
	if e != nil || r.Size() != 256 {
		return nil, fmt.Errorf("invalid STSP RSA2048 public key")
	}
	return r, nil
}
func stspEncryptRSA(plain []byte, key *rsa.PublicKey) ([]byte, error) {
	if key == nil || key.N == nil || key.Size() != 256 {
		return nil, fmt.Errorf("invalid STSP RSA2048 public key")
	}
	if len(plain) > 245 {
		return nil, fmt.Errorf("STSP RSA request exceeds 245 bytes")
	}
	return rsa.EncryptPKCS1v15(rand.Reader, key, plain)
}
func stspRecoverRSA(raw []byte, key *rsa.PublicKey) ([]byte, error) {
	if len(raw) == 0 || len(raw)%256 != 0 {
		return nil, fmt.Errorf("invalid STSP RSA response")
	}
	out := []byte{}
	for len(raw) > 0 {
		v := new(big.Int).SetBytes(raw[:256])
		if v.Cmp(key.N) >= 0 {
			return nil, fmt.Errorf("invalid STSP RSA block")
		}
		block := new(big.Int).Exp(v, big.NewInt(int64(key.E)), key.N).FillBytes(make([]byte, 256))
		if block[0] != 0 || block[1] != 1 {
			return nil, fmt.Errorf("invalid STSP RSA padding")
		}
		i := 2
		for i < len(block) && block[i] == 255 {
			i++
		}
		if i < 10 || i >= len(block) || block[i] != 0 {
			return nil, fmt.Errorf("invalid STSP RSA padding")
		}
		out = append(out, block[i+1:]...)
		raw = raw[256:]
	}
	return out, nil
}
func stspAES(plain, key []byte, decrypt bool) ([]byte, error) {
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	if decrypt {
		if len(plain) == 0 || len(plain)%16 != 0 {
			return nil, fmt.Errorf("invalid STSP AES ciphertext")
		}
	} else {
		n := 16 - len(plain)%16
		b := append([]byte{}, plain...)
		for i := 0; i < n; i++ {
			b = append(b, byte(n))
		}
		plain = b
	}
	out := make([]byte, len(plain))
	for i := 0; i < len(plain); i += 16 {
		if decrypt {
			block.Decrypt(out[i:i+16], plain[i:i+16])
		} else {
			block.Encrypt(out[i:i+16], plain[i:i+16])
		}
	}
	if decrypt {
		n := int(out[len(out)-1])
		if n < 1 || n > 16 || n > len(out) {
			return nil, fmt.Errorf("invalid STSP AES padding")
		}
		for _, b := range out[len(out)-n:] {
			if int(b) != n {
				return nil, fmt.Errorf("invalid STSP AES padding")
			}
		}
		out = out[:len(out)-n]
	}
	return out, nil
}
func stspSign(fields map[string]any, secret string) string {
	keys := []string{}
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + "=" + strings.TrimSpace(text(fields[k])) + "&")
	}
	b.WriteString("secretKey=" + secret)
	sum := sha256.Sum256([]byte(b.String()))
	return strings.ToUpper(base64.StdEncoding.EncodeToString(sum[:]))
}
func (c *Client) stspRequest(ctx context.Context, path string, body map[string]any, key []byte) (map[string]any, error) {
	cfg, e := stspSettings()
	if e != nil {
		return nil, e
	}
	plain, e := compact(body)
	if e != nil {
		return nil, e
	}
	random, e := nonce()
	if e != nil {
		return nil, e
	}
	digits := ""
	for i := 0; i < 8; i++ {
		n, e := rand.Int(rand.Reader, big.NewInt(10))
		if e != nil {
			return nil, e
		}
		digits += n.String()
	}
	fields := map[string]any{"apiCode": path, "appId": cfg.AppID, "body": string(plain), "randomstr": random, "transationid": cfg.AppID + time.Now().Format("20060102150405") + digits, "timestamp": strconv.FormatInt(time.Now().UnixMilli(), 10)}
	signature := stspSign(fields, cfg.Secret)
	var cipher []byte
	var pub *rsa.PublicKey
	if key == nil {
		pub, e = stspPublic(cfg)
		if e == nil {
			cipher, e = stspEncryptRSA(plain, pub)
		}
	} else {
		cipher, e = stspAES(plain, key, false)
	}
	if e != nil {
		return nil, e
	}
	fields["body"] = base64.StdEncoding.EncodeToString(cipher)
	fields["sign"] = signature
	wire, e := compact(fields)
	if e != nil {
		return nil, e
	}
	headers := map[string]string{"Content-Type": "application/json", "Access_token": text(c.session.SDK["sdk_token"]), "channelCode": cfg.Brand, "channel_code": cfg.Brand, "X-BIZ-BRAND": cfg.Brand}
	v, e := c.request(ctx, "POST", strings.TrimRight(cfg.Base, "/")+path, headers, wire)
	if e != nil {
		return nil, e
	}
	if _, ok := v["status"]; !ok || v["errorCode"] == nil {
		return nil, fmt.Errorf("invalid STSP response envelope")
	}
	if text(v["status"]) != "SUCCEED" || text(v["errorCode"]) != "200" {
		message := text(v["errorMessage"])
		if extra := text(v["extMessage"]); extra != "" {
			if message != "" {
				message += "; "
			}
			message += extra
		}
		return nil, &BusinessError{Code: text(v["errorCode"]), Operation: path, ServerMessage: message}
	}
	encoded, ok := v["body"].(string)
	if !ok {
		return nil, fmt.Errorf("missing STSP response body")
	}
	raw, e := stspDecodeBody(encoded)
	if e != nil {
		return nil, fmt.Errorf("invalid STSP body encoding")
	}
	var decoded []byte
	if key == nil {
		decoded, e = stspRecoverRSA(raw, pub)
	} else {
		decoded, e = stspAES(raw, key, true)
	}
	if e != nil {
		return nil, e
	}
	var result map[string]any
	if e = decode(decoded, &result); e != nil || result == nil {
		return nil, fmt.Errorf("invalid STSP response object")
	}
	return result, nil
}
func (c *Client) ensureSTSP(ctx context.Context) error {
	if e := c.ensureSDK(ctx); e != nil {
		return e
	}
	token, user := text(c.session.SDK["sdk_token"]), text(c.session.SDK["stspUserId"])
	bindingBytes, _ := json.Marshal([]string{token, user, c.session.DeviceID})
	binding := string(bindingBytes)
	if c.stsp.binding != binding {
		c.stsp = stspSession{}
	}
	if token == "" || user == "" || c.session.DeviceID == "" {
		return fmt.Errorf("STSP session identity missing")
	}
	if c.stsp.binding == "" {
		auth, e := c.stspRequest(ctx, "/app-vehicle/v1/appKey/sdkAuth", map[string]any{"userId": user, "phoneSn": c.session.DeviceID, "osType": "ANDROID", "osVersion": "33", "deviceToken": ""}, nil)
		if e != nil {
			return e
		}
		secret, ok := auth["aesKey"].(string)
		uid, okID := auth["userId"].(string)
		if !ok || secret == "" || !okID || uid == "" {
			return fmt.Errorf("STSP authentication response missing key or user")
		}
		hash := md5.Sum([]byte(secret))
		key := []byte(hex.EncodeToString(hash[:])[8:24])
		c.stsp = stspSession{binding: binding, userID: uid, key: key}
	}
	return nil
}
func (c *Client) stspRead(ctx context.Context, path, vin string) (map[string]any, error) {
	if e := c.ensureSTSP(ctx); e != nil {
		return nil, e
	}
	return c.stspRequest(ctx, path, map[string]any{"userId": c.stsp.userID, "vin": vin}, c.stsp.key)
}

func stspState(v map[string]any) map[string]any {
	out := map[string]any{}
	for k, x := range v {
		out[k] = x
	}
	for from, to := range map[string]string{"latitude": "lat", "longitude": "lon"} {
		if x, ok := out[from]; ok {
			out[to] = x
			delete(out, from)
		}
	}
	if x, ok := out["soc"]; ok {
		out["electricitySurplus"] = x
	}
	if x, ok := out["electricEnduranceMileage"]; ok {
		out["electricitymileage"] = x
	}
	for _, field := range []string{"doorLock", "trunkDoor"} {
		if raw, ok := out[field]; ok {
			out["stspRaw"+strings.ToUpper(field[:1])+field[1:]] = raw
			mapped := "0xFFFF"
			if field == "doorLock" {
				if text(raw) == "1" {
					mapped = "0"
				} else if text(raw) == "2" {
					mapped = "1"
				}
			} else {
				if text(raw) == "2" {
					mapped = "0"
				} else if text(raw) == "1" {
					mapped = "1"
				}
			}
			out[field] = mapped
		}
	}

	return out
}

func stspCommand(action string, params map[string]any) (map[string]any, error) {
	if value, ok := params["frontDefrosting"]; action == "air" && ok {
		if len(params) != 1 {
			return nil, fmt.Errorf("STSP defrost must be independent")
		}
		if value != "0" && value != "1" {
			return nil, fmt.Errorf("invalid defrost state")
		}
		state := 1
		if value == "0" {
			state = 2
		}
		return map[string]any{"code": "DEFROSTING", "value": state}, nil
	}

	switch action {
	case "find_car":
		for key := range params {
			if !(key == "controlType") {
				return nil, fmt.Errorf("unsupported STSP parameters")
			}
		}
		switch params["controlType"].(type) {
		case int, int64, float64, json.Number:
		default:
			return nil, fmt.Errorf("invalid STSP mode")
		}
		value, ok := map[string]int{"1": 0, "2": 1, "3": 2}[text(params["controlType"])]
		if !ok {
			return nil, fmt.Errorf("invalid STSP mode")
		}
		command := map[string]any{"code": "FindCar", "value": value}
		return command, nil
	case "sunroof":
		for key := range params {
			if !(key == "controlType" || key == "skylightType") {
				return nil, fmt.Errorf("unsupported STSP parameters")
			}
		}
		if params["skylightType"] != "0" {
			return nil, fmt.Errorf("unsupported STSP skylight type")
		}
		if _, ok := params["controlType"].(string); !ok {
			return nil, fmt.Errorf("invalid STSP mode")
		}
		value, ok := map[string]int{"0": 1, "1": 0, "2": 3}[text(params["controlType"])]
		if !ok {
			return nil, fmt.Errorf("invalid STSP mode")
		}
		command := map[string]any{"code": "SkyWindow", "value": value}
		return command, nil
	case "charge_start_stop_control":
		for key := range params {
			if !(key == "controlType") {
				return nil, fmt.Errorf("unsupported STSP parameters")
			}
		}
		if _, ok := params["controlType"].(string); !ok {
			return nil, fmt.Errorf("invalid STSP mode")
		}
		value, ok := map[string]int{"0": 0, "1": 2}[text(params["controlType"])]
		if !ok {
			return nil, fmt.Errorf("invalid STSP mode")
		}
		command := map[string]any{"code": "CHARGE_TYPE", "value": value}
		return command, nil
	case "steering_wheel_control":
		for key := range params {
			if !(key == "controlType" || key == "level") {
				return nil, fmt.Errorf("unsupported STSP parameters")
			}
		}
		if _, ok := params["controlType"].(string); !ok {
			return nil, fmt.Errorf("invalid STSP mode")
		}
		value, ok := map[string]int{"0": 2, "1": 1}[text(params["controlType"])]
		if !ok {
			return nil, fmt.Errorf("invalid STSP mode")
		}
		command := map[string]any{"code": "STEERING_WHEEL_HEATING", "value": value}
		level := 0
		if v, ok := params["level"]; ok {
			n, err := strconv.Atoi(text(v))
			if err != nil || n < 0 || n > 2147483647 {
				return nil, fmt.Errorf("invalid heating level")
			}
			switch v.(type) {
			case int, int64, float64, json.Number:
			default:
				return nil, fmt.Errorf("invalid heating level")
			}
			level = n
		}
		command["extCmd"] = []any{map[string]any{"code": "STEERING_WHEEL_HEATING_TEMPT", "value": 0}, map[string]any{"code": "HEATING_GEAR_TEMPT", "value": level}}
		return command, nil
	case "seat":
		return stspSeatCommand(params)
	case "lock", "unlock":
		value := "0"
		if action == "unlock" {
			value = "1"
		}
		if text(params["lockType"]) != value {
			return nil, fmt.Errorf("STSP lockType mismatch")
		}
		return map[string]any{"code": "Fortification", "value": value}, nil
	case "engine_start", "engine_stop", "engine":
		state := text(params["controlType"])
		if state != "0" && state != "1" {
			return nil, fmt.Errorf("unsupported STSP engine action")
		}
		value := 2
		if state == "1" {
			value = 1
		}
		return map[string]any{"code": "StartVehicle", "value": value}, nil
	case "tailgate_open", "tailgate_close", "tailgate":
		state := text(params["controlType"])
		if state != "0" && state != "1" {
			return nil, fmt.Errorf("unsupported STSP tailgate action")
		}
		value := 2
		if state == "1" {
			value = 1
		}
		return map[string]any{"code": "TRUNK_DOOR", "value": value}, nil
	case "back_lock_control":
		return map[string]any{"code": "TRUNK_DOOR", "value": 1}, nil
	case "window_close", "window_vent", "window_open", "window":
		state := text(params["controlType"])
		for k, v := range params {
			if k != "controlType" && text(v) != "" {
				return nil, fmt.Errorf("individual STSP window parameters require experimental command")
			}
		}
		if state == "0" {
			return map[string]any{"code": "WINDOW_ALL", "value": 2}, nil
		}
		if state == "2" {
			return map[string]any{"code": "WINDOW_ALL", "value": 1}, nil
		}
		if state != "1" {
			return nil, fmt.Errorf("unsupported STSP window action")
		}
		ext := []any{}
		for _, name := range []string{"leftBackWindow", "rightBackWindow", "leftFrontWindow", "rightFrontWindow"} {
			ext = append(ext, map[string]any{"code": name, "value": 2})
		}
		return map[string]any{"code": "WinSkylight", "extCmd": ext}, nil
	case "air":
		for k, v := range params {
			if k != "airType" && k != "airControlType" && k != "temperature" && k != "times" && text(v) != "" {
				return nil, fmt.Errorf("unsupported STSP air parameter")
			}
		}
		if text(params["airType"]) != "0" {
			return nil, fmt.Errorf("STSP supports main air conditioner only")
		}
		value := text(params["airControlType"])
		if value != "0" && value != "1" {
			return nil, fmt.Errorf("unsupported STSP air action")
		}
		command := map[string]any{"code": "AutoAirConditioner", "value": 0}
		if value == "1" {
			temperature, e := strconv.ParseFloat(text(params["temperature"]), 64)
			if e != nil || math.IsNaN(temperature) || math.IsInf(temperature, 0) || temperature < 16 || temperature > 32 {
				return nil, fmt.Errorf("STSP air temperature must be between 16 and 32")
			}
			command["value"] = 1
			command["extCmd"] = []any{map[string]any{"code": "mainAcTemperature", "value": temperature}, map[string]any{"code": "viceAcTemperature", "value": temperature}}
		}
		return command, nil
	default:
		return nil, fmt.Errorf("unsupported STSP typed control; use explicit experimental command if required")
	}
}
func (c *Client) submitSTSP(ctx context.Context, car map[string]any, action string, params map[string]any) (Ticket, error) {
	command, e := stspCommand(action, params)
	if e != nil {
		return Ticket{}, e
	}
	return c.submitSTSPCommand(ctx, car, action, command, "KX65EV", "")
}
func (c *Client) submitSTSPCommand(ctx context.Context, car map[string]any, action string, command map[string]any, modelCode, pcode string) (Ticket, error) {
	var e error
	if e = c.ensureSTSP(ctx); e != nil {
		return Ticket{}, e
	}
	ticket := Ticket{VIN: text(car["vin"]), Action: action, Platform: 2}
	body := map[string]any{"userId": c.stsp.userID, "vin": ticket.VIN, "modelCode": modelCode, "pcode": pcode, "command": command}
	v, e := c.stspRequest(ctx, "/app-vehicle/v1/appVehicle/remoteControl", body, c.stsp.key)
	if e != nil {
		var business *BusinessError
		var he *HTTPError
		if errors.As(e, &business) || (errors.As(e, &he) && he.Status >= 400 && he.Status < 500) {
			return ticket, e
		}
		return ticket, &CommandUncertainError{ticket}
	}
	seq, ok := v["sendId"].(string)
	if !ok || seq == "" || seq == "0" {
		return ticket, &CommandUncertainError{ticket}
	}
	ticket.Seq = seq
	ticket.Accepted = true
	return ticket, nil
}
func parseSTSPResult(v map[string]any, ticket Ticket) Result {
	pending := Result{Status: "pending"}
	sendID, ok := v["sendId"].(string)
	if ticket.Seq == "" || !ok || sendID != ticket.Seq {
		return pending
	}
	if vin, ok := v["vin"]; ok && text(vin) != ticket.VIN {
		return pending
	}
	status := text(v["status"])
	reason := text(v["failedReason"])
	result := Result{Status: "failed", ResultCode: status, Message: reason}
	if reason != "" {
		result.Reasons = []any{reason}
	}
	switch status {
	case "CMD_SUCCEED", "CMD_START_SUCCEED":
		result.Status = "success"
	case "CMD_PROCESSING":
		result.Status = "pending"
	}
	return result
}
func (c *Client) stspResult(ctx context.Context, ticket Ticket) (Result, error) {
	if ticket.Seq == "" || ticket.Seq == "0" {
		return Result{}, fmt.Errorf("STSP sendId unavailable; do not resubmit")
	}
	if e := c.ensureSTSP(ctx); e != nil {
		return Result{}, e
	}
	v, e := c.stspRequest(ctx, "/app-vehicle/v1/appVehicle/remote/result", map[string]any{"userId": c.stsp.userID, "vin": ticket.VIN, "sendId": ticket.Seq}, c.stsp.key)
	if e != nil {
		return Result{}, e
	}
	return parseSTSPResult(v, ticket), nil
}

// SubmitSTSPExperimental submits one unverified STSP command for an authorized platform-2 vehicle.
// It never retries a command. REMOTE_START_UP value=0 is one-way remote start;
// POWER_ON_OFF values 1/2 are power on/off, not an engine-stop substitute.
func (c *Client) SubmitSTSPExperimental(ctx context.Context, vin string, command map[string]any, modelCode, pcode string) (Ticket, error) {
	if !explicitNTSPVIN.MatchString(vin) {
		return Ticket{}, fmt.Errorf("explicit uppercase VIN required")
	}
	if modelCode == "" {
		modelCode = "KX65EV"
	}
	if !qqSafe(modelCode) || len(modelCode) > 128 || (pcode != "" && !qqSafe(pcode)) || len(pcode) > 256 {
		return Ticket{}, fmt.Errorf("invalid STSP modelCode or pcode")
	}
	normalized, e := validateSTSPCommand(command)
	if e != nil {
		return Ticket{}, e
	}
	car, e := c.Vehicle(ctx, vin)
	if e != nil {
		return Ticket{}, e
	}
	if text(car["platform"]) != "2" {
		return Ticket{}, fmt.Errorf("experimental STSP command requires platform=2")
	}
	return c.submitSTSPCommand(ctx, car, "stsp_experimental", normalized, modelCode, pcode)
}
func stspScalar(value any) error {
	if value == nil {
		return nil
	}
	kind := reflect.TypeOf(value).Kind()
	if kind != reflect.String && kind != reflect.Bool && (kind < reflect.Int || kind > reflect.Float64) {
		return fmt.Errorf("STSP command value must be JSON scalar")
	}
	if _, e := compact(value); e != nil {
		return fmt.Errorf("invalid STSP command scalar")
	}
	return nil
}
func validateSTSPCommand(command map[string]any) (map[string]any, error) {
	nodes := 0
	var visit func(map[string]any, int) error
	fieldPattern := regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)
	visit = func(node map[string]any, depth int) error {
		nodes++
		if node == nil || depth > 8 || nodes > 128 {
			return fmt.Errorf("STSP command exceeds object bounds")
		}
		code, ok := node["code"].(string)
		if !ok || !qqSafe(code) || len(code) > 128 {
			return fmt.Errorf("STSP command code required")
		}
		for field, value := range node {
			if !fieldPattern.MatchString(field) {
				return fmt.Errorf("invalid STSP command field")
			}
			switch field {
			case "userId", "vin", "path", "modelCode", "pcode", "apiCode":
				return fmt.Errorf("reserved STSP command field")
			case "code":
			case "extCmd":
				list := reflect.ValueOf(value)
				if !list.IsValid() || list.Kind() != reflect.Slice || list.IsNil() || list.Len() > 32 {
					return fmt.Errorf("STSP extCmd must be bounded object array")
				}
				for i := 0; i < list.Len(); i++ {
					child, ok := list.Index(i).Interface().(map[string]any)
					if !ok {
						return fmt.Errorf("STSP extCmd object required")
					}
					if e := visit(child, depth+1); e != nil {
						return e
					}
				}
			default:
				if e := stspScalar(value); e != nil {
					return e
				}
			}
		}
		return nil
	}
	if e := visit(command, 1); e != nil {
		return nil, e
	}
	wire, e := compact(command)
	if e != nil || len(wire) > 65536 {
		return nil, fmt.Errorf("STSP command exceeds JSON size limit")
	}
	var normalized map[string]any
	if e = decode(wire, &normalized); e != nil {
		return nil, e
	}
	return normalized, nil
}
