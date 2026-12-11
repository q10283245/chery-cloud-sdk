package cherysdk

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestJetourSTSPSharedVectors(t *testing.T) {
	data, e := os.ReadFile("../protocol/jetour_stsp_vectors.json")
	if e != nil {
		t.Fatal(e)
	}
	var root map[string]json.RawMessage
	json.Unmarshal(data, &root)
	var cases []map[string]any
	json.Unmarshal(root["crypto"], &cases)
	for _, v := range cases {
		if stspSign(v["fields"].(map[string]any), v["appSecret"].(string)) != v["signature"] {
			t.Fatal("shared sign")
		}
		digest := md5.Sum([]byte(v["aesKeyInput"].(string)))
		key := []byte(hex.EncodeToString(digest[:])[8:24])
		if hex.EncodeToString(key) != v["sessionKeyHex"] {
			t.Fatal("shared key")
		}
		cipher, e := stspAES([]byte(v["plainJson"].(string)), key, false)
		if e != nil || base64.StdEncoding.EncodeToString(cipher) != v["encryptedBody"] {
			t.Fatal("shared cipher", e)
		}
		clear, e := stspAES(cipher, key, true)
		if e != nil || string(clear) != v["plainJson"] {
			t.Fatal("shared decrypt", e)
		}
	}
	var state struct{ Input, Expected map[string]any }
	json.Unmarshal(root["state"], &state)
	got := JetourVehicleState(state.Input)
	for k, want := range state.Expected {
		if !reflect.DeepEqual(got[k], want) {
			t.Fatal("state field", k)
		}
	}
}

type jetourTestDoer func(*http.Request) (*http.Response, error)

func (f jetourTestDoer) Do(r *http.Request) (*http.Response, error) { return f(r) }

type jetourFixture struct {
	private              *rsa.PrivateKey
	config               JetourSTSPConfig
	token, device        string
	auths, lists, states int
	mode                 string
	controls             int
	receipt              string
	lastAuth             map[string]any
	stateByPath          map[string]map[string]any
	routes               []string
	headers              []http.Header
	platform             any
	hasPlatform          bool
	ntspCalls            int
	ntspMode             string
}

func newJetourFixture(t *testing.T) (*JetourSTSPClient, *jetourFixture) {
	t.Helper()
	priv, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	der, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	f := &jetourFixture{private: priv, token: "fixture-token", device: "fixture-device", config: JetourSTSPConfig{BaseURL: "https://jetour.invalid", AppID: "fixture-app", AppSecret: "fixture-secret", PublicKeyBase64: base64.StdEncoding.EncodeToString(der)}}
	f.config.JetourNTSP = &JetourNTSPConfig{BaseURL: "https://ntsp.example.invalid", Brand: "jetour", AppSecret: "synthetic-jetour-ntsp-secret"}
	httpDoer := jetourTestDoer(func(r *http.Request) (*http.Response, error) {
		f.routes = append(f.routes, r.URL.Path)
		f.headers = append(f.headers, r.Header.Clone())
		if r.URL.Host == "ntsp.example.invalid" {
			f.ntspCalls++
			if r.Method != "POST" || r.URL.Path != "/asd/v1/rt/data" {
				t.Fatal("NTSP route")
			}
			data, _ := io.ReadAll(r.Body)
			var body map[string]any
			if decode(data, &body) != nil || len(body) != 1 || body["vin"] != "LVVTEST0000000001" {
				t.Fatal("NTSP body must only contain VIN")
			}
			for name, want := range map[string]string{"userId": "user-" + f.token, "Authorization": f.token, "x-App-Id": "jetour", "x-App-Sys": "Android", "x-App-Sys-Version": "33", "x-Mobile-Model": "CheryVehicleSDK", "Content-Type": "application/json; charset=utf-8"} {
				if r.Header.Get(name) != want {
					t.Fatal("NTSP header", name)
				}
			}
			for _, name := range []string{"Access_token", "tenantId", "channelCode", "channel_code", "X-BIZ-BRAND"} {
				if r.Header.Get(name) != "" {
					t.Fatal("STSP header on NTSP", name)
				}
			}
			signature, err := sign(body, f.config.JetourNTSP.AppSecret, r.Header.Get("nonce"), r.Header.Get("timestamp"), "jetour")
			if err != nil || signature != r.Header.Get("sign") || len(r.Header.Get("nonce")) != 32 {
				t.Fatal("NTSP signature")
			}
			if f.ntspMode == "401" {
				return response(401, `{}`), nil
			}
			if f.ntspMode == "business" {
				return response(200, `{"code":"401999","msg":"synthetic refusal","body":{}}`), nil
			}
			if f.ntspMode == "business-message" {
				return response(200, `{"code":"401999","message":"message refusal","msg":"","description":"description refusal"}`), nil
			}
			if f.ntspMode == "business-priority" {
				return response(200, `{"code":"401999","message":"message refusal","msg":"msg refusal","description":"description refusal"}`), nil
			}
			if f.ntspMode == "business-msg" {
				return response(200, `{"code":"401999","message":false,"msg":"msg refusal"}`), nil
			}
			if f.ntspMode == "business-description" {
				return response(200, `{"code":"401999","message":"","msg":44,"description":"description refusal"}`), nil
			}
			if f.ntspMode == "oversize-envelope" {
				encoded, _ := json.Marshal(map[string]any{"code": "000000", "body": map[string]any{"vin": body["vin"]}, "padding": strings.Repeat("车", 1024*1024/3+1)})
				return response(200, string(encoded)), nil
			}
			var value any = map[string]any{"vin": body["vin"], "doorLock": "0", "frontLeftDoor": "1", "onlineState": "1"}
			switch f.ntspMode {
			case "string":
				value = `{"vin":"LVVTEST0000000001","doorLock":"0","frontLeftDoor":"1","onlineState":"1"}`
			case "wrong-vin":
				value = map[string]any{"vin": "LVVTEST0000000002"}
			case "null":
				value = nil
			case "array":
				value = []any{}
			case "string-array":
				value = `[]`
			case "malformed":
				value = `{`
			case "oversize":
				value = strings.Repeat("x", 1024*1024+1)
			}
			encoded, _ := json.Marshal(map[string]any{"code": "000000", "body": value})
			return response(200, string(encoded)), nil
		}
		if r.Method != "POST" || r.URL.Host != "jetour.invalid" {
			t.Fatal("unexpected route")
		}
		for _, name := range []string{"tenantId", "channelCode", "channel_code", "X-BIZ-BRAND"} {
			if r.Header.Get(name) != "jetour" {
				t.Fatal("header", name)
			}
		}
		if r.Header.Get("Access_token") != f.token {
			t.Fatal("token binding")
		}
		var wire map[string]any
		if json.NewDecoder(r.Body).Decode(&wire) != nil {
			t.Fatal("wire JSON")
		}
		encrypted, _ := base64.StdEncoding.DecodeString(text(wire["body"]))
		sum := md5.Sum([]byte("fixture-aes-" + f.token))
		key := []byte(hex.EncodeToString(sum[:])[8:24])
		auth := r.URL.Path == jetourSTSPAuth
		var plain []byte
		if auth {
			f.auths++
			plain, e = rsa.DecryptPKCS1v15(rand.Reader, priv, encrypted)
		} else {
			plain, e = stspAES(encrypted, key, true)
		}
		if e != nil {
			t.Fatal("request cipher", e)
		}
		var body map[string]any
		json.Unmarshal(plain, &body)
		signature := wire["sign"]
		delete(wire, "sign")
		wire["body"] = string(plain)
		if signature != stspSign(wire, f.config.AppSecret) || wire["apiCode"] != r.URL.Path {
			t.Fatal("sign/path")
		}
		if f.mode == "business" {
			return response(200, `{"status":"FAILED","errorCode":"616","errorMessage":"denied"}`), nil
		}
		var value map[string]any
		switch r.URL.Path {
		case jetourSTSPAuth:
			f.lastAuth = body
			if body["userId"] != "" || body["phoneSn"] == "" || body["osType"] != "ANDROID" {
				t.Fatal("auth identity")
			}
			value = map[string]any{"userId": "user-" + f.token, "aesKey": "fixture-aes-" + f.token}
		case jetourSTSPVehicles:
			f.lists++
			if body["brandCode"] != "JETOUR" || body["userId"] != "user-"+f.token {
				t.Fatal("list body")
			}
			value = map[string]any{"bindDtos": []any{map[string]any{"vin": "LVVTEST0000000001", "modelCode": "bound"}}, "grantDtos": []any{map[string]any{"vin": "LVVTEST0000000001", "modelCode": "grant", "nickname": "shared-only"}, map[string]any{"vin": "LVVTEST0000000002"}}}
			if f.hasPlatform {
				value["bindDtos"].([]any)[0].(map[string]any)["platform"] = f.platform
			}
			if f.mode == "duplicate" {
				value["bindDtos"] = []any{map[string]any{"vin": "LVVTEST0000000001"}, map[string]any{"vin": "LVVTEST0000000001"}}
			}
		case jetourSTSPState, jetourSTSPStateEV:
			f.states++
			vin := body["vin"]
			if f.mode == "wrong-vin" {
				vin = "LVVTEST0000000003"
			}
			value = map[string]any{"vin": vin, "lockParameter": true, "unlockStatus": "1", "soc": nil, "trunkDoor": "2"}
			if replacement, ok := f.stateByPath[r.URL.Path]; ok {
				value = replacement
			}
		case jetourSTSPControl:
			f.controls++
			if f.mode == "control-password" {
				if body["pcode"] != "654321" {
					t.Fatal("control credential not forwarded")
				}
				return response(200, `{"status":"FAILED","errorCode":"508","errorMessage":"车控密码错误"}`), nil
			}
			if f.mode == "lost" {
				return nil, fmt.Errorf("synthetic transport interruption")
			}
			if body["modelCode"] != "fixture-model" {
				t.Fatal("explicit model lost")
			}
			value = map[string]any{"sendId": "fixture-command"}
			if f.mode == "bad-ack" {
				value["sendId"] = ""
			}
		case jetourSTSPResult:
			value = map[string]any{"sendId": body["sendId"], "vin": body["vin"], "status": "CMD_SUCCEED"}
			if f.receipt == "failed" {
				value["status"] = "CMD_FAILED"
				value["failedReason"] = "synthetic refusal"
			}
			if f.receipt == "mismatch" {
				value["sendId"] = "other"
			}
		case jetourSTSPScenes:
			value = map[string]any{"vin": body["vin"], "tasks": []any{}}
		case jetourSTSPPermissions:
			value = map[string]any{"funs": []any{}, "modelCode": "fixture"}
		default:
			t.Fatal("unlisted endpoint")
		}
		if !auth && f.mode == "wrong-user" {
			value["userId"] = "unrelated-account"
		}
		clear, _ := json.Marshal(value)
		if auth {
			encrypted = stspSealRSA(t, priv, clear)
		} else {
			encrypted, e = stspAES(clear, key, false)
			if e != nil {
				t.Fatal(e)
			}
		}
		if f.mode == "bad-padding" {
			encrypted = make([]byte, 256)
		}
		route := r.URL.Path
		if f.mode == "prefixed" {
			route = "/jetour.mychery.com:86" + route
		}
		if f.mode == "wrong-route" {
			route = "/evil.invalid" + route
		}
		return response(200, fmt.Sprintf(`{"status":"SUCCEED","errorCode":200,"apiCode":%q,"body":%q}`, route, base64.StdEncoding.EncodeToString(encrypted))), nil
	})
	c, e := NewJetourSTSPClient(f.token, f.device, JetourSTSPOptions{Config: &f.config, HTTP: httpDoer})
	if e != nil {
		t.Fatal(e)
	}
	return c, f
}
func TestJetourSTSPReadFlowAndCredentials(t *testing.T) {
	c, f := newJetourFixture(t)
	ctx := context.Background()
	rows, e := c.Vehicles(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if len(rows) != 2 || rows[0]["modelCode"] != "bound" || !reflect.DeepEqual(rows[0]["jetourListSources"], []string{"bound", "granted"}) || !reflect.DeepEqual(rows[1]["jetourListSources"], []string{"granted"}) {
		t.Fatal("merged rows")
	}
	if _, exists := rows[0]["nickname"]; exists {
		t.Fatal("shared fields filled a bound record")
	}
	state, e := c.State(ctx, "LVVTEST0000000002")
	if e != nil || state.Values["doorLock"] != "0" || state.Values["electricitySurplus"] != nil {
		t.Fatal("shared state", e)
	}
	if _, e = c.Permissions(ctx, "LVVTEST0000000001"); e != nil || f.auths != 1 {
		t.Fatal("auth cache/permission", e)
	}
	hash := md5.Sum([]byte(f.device))
	if f.lastAuth["phoneSn"] != hex.EncodeToString(hash[:]) {
		t.Fatal("stable device hash")
	}
	f.token = "second-token"
	f.device = "second-device"
	if e = c.UpdateCredentials(f.token, f.device); e != nil {
		t.Fatal(e)
	}
	if _, e = c.State(ctx, "LVVTEST0000000001"); e != nil || f.auths != 2 {
		t.Fatal("credential cache invalidation", e)
	}
}

func TestJetourSTSPRejectsDuplicateGroupAndWrongAccount(t *testing.T) {
	c, f := newJetourFixture(t)
	f.mode = "duplicate"
	if _, e := c.Vehicles(context.Background()); e == nil {
		t.Fatal("duplicate group accepted")
	}
	f.mode = "wrong-user"
	if _, e := c.Vehicles(context.Background()); e == nil {
		t.Fatal("foreign account response accepted")
	}
	if f.states != 0 {
		t.Fatal("state requested after invalid list")
	}
}
func TestJetourSTSPRejectsCrossVINRoutesAndBusinessErrors(t *testing.T) {
	c, f := newJetourFixture(t)
	ctx := context.Background()
	if _, e := c.State(ctx, "LVVTEST0000000003"); e == nil || f.states != 0 {
		t.Fatal("unlisted VIN request")
	}
	f.mode = "wrong-vin"
	if _, e := c.State(ctx, "LVVTEST0000000001"); e == nil {
		t.Fatal("mismatched response VIN")
	}
	f.mode = "prefixed"
	if _, e := c.State(ctx, "LVVTEST0000000001"); e != nil {
		t.Fatal("known prefix", e)
	}
	f.mode = "wrong-route"
	if _, e := c.State(ctx, "LVVTEST0000000001"); e == nil {
		t.Fatal("foreign route")
	}
	f.mode = "business"
	before := f.lists
	if _, e := c.Vehicles(ctx); e == nil || f.lists != before {
		t.Fatal("business/retry")
	}
	if strings.Contains(fmt.Sprintf("%v", c), f.token) {
		t.Fatal("debug credential leak")
	}
}
func TestJetourSTSPMalformedAuthDoesNotCacheOrAllowControls(t *testing.T) {
	c, f := newJetourFixture(t)
	f.mode = "bad-padding"
	if _, e := c.Authenticate(context.Background()); e == nil {
		t.Fatal("bad RSA padding")
	}
	if c.userID != "" || len(c.key) != 0 {
		t.Fatal("invalid auth cached")
	}
	before := f.auths
	if _, e := c.request(context.Background(), "/app-vehicle/v1/appVehicle/remoteControl", map[string]any{}, nil); e == nil || f.auths != before {
		t.Fatal("control path accepted")
	}
}

func TestJetourFullFlowSubmitReceiptAndUncertainty(t *testing.T) {
	c, f := newJetourFixture(t)
	ctx := context.Background()
	vin := "LVVTEST0000000001"
	journal := 0
	ticket, e := c.SubmitControl(ctx, vin, "lock", map[string]any{"lockType": "0"}, "fixture-model", "", func(v Ticket) error {
		if v.Accepted || f.controls != 0 {
			t.Fatal("journal order")
		}
		journal++
		return nil
	})
	if e != nil || ticket.Seq != "fixture-command" || journal != 1 {
		t.Fatal("submit", e)
	}
	result, e := c.WaitForCommand(ctx, ticket, time.Second, time.Millisecond)
	if e != nil || result.Status != "success" || f.controls != 1 {
		t.Fatal("receipt", e)
	}
	f.receipt = "failed"
	result, e = c.CommandResult(ctx, ticket)
	if e != nil || result.Status != "failed" || result.Message != "synthetic refusal" {
		t.Fatal("reason", e)
	}
	f.receipt = "mismatch"
	if _, e = c.CommandResult(ctx, ticket); e == nil {
		t.Fatal("wrong receipt accepted")
	}
	for _, mode := range []string{"lost", "bad-ack"} {
		f.mode = mode
		before := f.controls
		_, e = c.SubmitControl(ctx, vin, "lock", map[string]any{"lockType": "0"}, "fixture-model", "", nil)
		var uncertain *CommandUncertainError
		if !errors.As(e, &uncertain) || f.controls != before+1 {
			t.Fatal("must not retry", e)
		}
	}
	before := f.controls
	_, e = c.SubmitControl(ctx, vin, "lock", map[string]any{"lockType": "0"}, "fixture-model", "", func(Ticket) error { return fmt.Errorf("journal refused") })
	if e == nil || f.controls != before {
		t.Fatal("callback failure sent")
	}
}
func TestJetourAccountHeadersAndSession(t *testing.T) {
	calls := 0
	phone := "1" + "3800000000"
	transport := jetourTestDoer(func(r *http.Request) (*http.Response, error) {
		calls++
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		if strings.HasSuffix(r.URL.Path, "/sms") {
			if r.Header.Get("tenantId") != "" || body["slideVerifyParam"] == nil {
				t.Fatal("SMS profile")
			}
		} else {
			if r.Header.Get("channelCode") != "jetour" {
				t.Fatal("login profile")
			}
			if strings.HasSuffix(r.URL.Path, "mobile-code-login") && body["deviceId"] != "stable-device" {
				t.Fatal("device identity")
			}
		}
		return response(200, `{"status":200,"data":{"accessToken":"access","externalToken":{"sdkToken":"sdk"}}}`), nil
	})
	account, e := NewJetourAccountClient("stable-device", JetourAccountOptions{HTTP: transport, Profile: "java"})
	if e != nil {
		t.Fatal(e)
	}
	if e = account.SendSMS(context.Background(), phone, map[string]any{"verified": "manual"}); e != nil {
		t.Fatal(e)
	}
	session, e := account.LoginSMS(context.Background(), phone, "123456")
	if e != nil || session.SDKToken != "sdk" {
		t.Fatal(e)
	}
	_, e = account.Login(context.Background(), phone, "synthetic-password")
	if e != nil || calls != 3 {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(session)
	if strings.Contains(string(raw), "password") || !strings.Contains(string(raw), "sdk_token") {
		t.Fatal("session export")
	}
}

func TestJetourControlCredential508RemainsBusinessError(t *testing.T) {
	c, f := newJetourFixture(t)
	f.mode = "control-password"
	_, e := c.SubmitControl(context.Background(), "LVVTEST0000000001", "lock", map[string]any{"lockType": "0"}, "fixture-model", "654321", nil)
	var rejected *BusinessError
	if !errors.As(e, &rejected) || rejected.Code != "508" || rejected.ServerMessage != "车控密码错误" || f.controls != 1 {
		t.Fatal("508 must preserve message without retry", e)
	}
}
