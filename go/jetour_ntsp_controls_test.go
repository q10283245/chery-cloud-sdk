package cherysdk

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

const jetourControlVIN = "LVVTEST0000000001"

type jetourNTSPCall struct {
	path    string
	body    map[string]any
	headers http.Header
}
type jetourNTSPControlFixture struct {
	base         *jetourFixture
	calls        []jetourNTSPCall
	mode         string
	receipt      any
	ttl          any
	publicKey    string
	stringBodies bool
}

func newJetourNTSPControlFixture(t *testing.T) (*JetourSTSPClient, *jetourNTSPControlFixture) {
	t.Helper()
	c, base := newJetourFixture(t)
	base.hasPlatform, base.platform = true, "0"
	der, _ := x509.MarshalPKIXPublicKey(&base.private.PublicKey)
	f := &jetourNTSPControlFixture{base: base, ttl: 60000, publicKey: base64.StdEncoding.EncodeToString(der)}
	original := c.http.http
	c.http.http = jetourTestDoer(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "ntsp.example.invalid" || r.URL.Path == "/asd/v1/rt/data" {
			if f.mode == "list-401" && r.URL.Path == jetourSTSPVehicles {
				return &http.Response{StatusCode: 401, Body: io.NopCloser(strings.NewReader("{}"))}, nil
			}
			return original.Do(r)
		}
		wire, _ := io.ReadAll(r.Body)
		var body map[string]any
		if decode(wire, &body) != nil {
			t.Fatal("invalid outgoing NTSP JSON")
		}
		f.calls = append(f.calls, jetourNTSPCall{r.URL.Path, body, r.Header.Clone()})
		for name, value := range map[string]string{"userId": "user-" + base.token, "Authorization": base.token, "x-App-Id": "jetour", "x-App-Sys": "Android", "x-App-Sys-Version": "33", "x-Mobile-Model": "CheryVehicleSDK", "Content-Type": "application/json; charset=utf-8"} {
			if r.Header.Get(name) != value {
				t.Fatalf("NTSP header %s", name)
			}
		}
		for _, name := range []string{"Access_token", "tenantId", "channelCode", "channel_code", "X-BIZ-BRAND", "pcode_token"} {
			if r.Header.Get(name) != "" {
				t.Fatalf("STSP header leaked: %s", name)
			}
		}
		signature, err := sign(body, "synthetic-jetour-ntsp-secret", r.Header.Get("nonce"), r.Header.Get("timestamp"), "jetour")
		if err != nil || signature != r.Header.Get("sign") {
			t.Fatal("NTSP runtime signature")
		}
		control := r.URL.Path != "/asd/v1/password/getPublicKey" && r.URL.Path != "/asd/v1/password/valid" && r.URL.Path != "/asd/v1/vehicle/control/result"
		if control {
			if r.Header.Get("x-Rc-Pwd") != "synthetic-ntsp-credential" {
				t.Fatal("opaque NTSP control credential missing")
			}
		} else if r.Header.Get("x-Rc-Pwd") != "" {
			t.Fatal("control credential leaked on read/verification")
		}
		status, code, message := 200, "000000", ""
		var result any
		switch r.URL.Path {
		case "/asd/v1/password/getPublicKey":
			result = map[string]any{"publicKey": f.publicKey, "expiresIn": 3600}
		case "/asd/v1/password/valid":
			if len(body) != 4 || body["tid"] != "user-"+base.token || body["channelCode"] != "jetour" || text(body["type"]) != "0" {
				t.Fatal("validation body contract")
			}
			cipher, _ := base64.StdEncoding.DecodeString(text(body["password"]))
			plain, err := rsa.DecryptPKCS1v15(rand.Reader, base.private, cipher)
			if err != nil || string(plain) != "synthetic-PIN" {
				t.Fatal("PIN must use public-key encryption")
			}
			result = map[string]any{"jtwToken": "synthetic-ntsp-credential", "expiresIn": f.ttl}
		case "/asd/v1/vehicle/control/result":
			result = f.receipt
		default:
			if !control {
				t.Fatal("unexpected NTSP route")
			}
			code = "A00079"
			if f.mode == "missing-code" || f.mode == "null-code" || f.mode == "empty-code" || f.mode == "object-code" {
				var response = map[string]any{"body": nil}
				switch f.mode {
				case "null-code":
					response["code"] = nil
				case "empty-code":
					response["code"] = ""
				case "object-code":
					response["code"] = map[string]any{}
				}
				encoded, _ := compact(response)
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(encoded)))}, nil
			}
			switch f.mode {
			case "business":
				code, message = "A08980", "synthetic refusal"
			case "401":
				status = 401
			case "201":
				status = 201
			case "lost":
				return nil, fmt.Errorf("synthetic lost response")
			case "malformed":
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{"))}, nil
			case "000000":
				code = "000000"
			}
		}
		if f.stringBodies && result != nil {
			encoded, _ := compact(result)
			result = string(encoded)
		}
		encoded, _ := compact(map[string]any{"code": code, "msg": message, "body": result})
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(string(encoded)))}, nil
	})
	return c, f
}

func TestJetourNTSPControlSharedVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/jetour_ntsp_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Profile  JetourNTSPConfig
		Request  struct{ Nonce, Timestamp string }
		Controls []struct {
			Action, Path, Sign string
			Fields, Body       map[string]any
		}
		Receipts []struct{ Result, HasAsy, Status string } `json:"control_receipts"`
	}
	if err = json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, row := range vectors.Controls {
		path, fields, err := jetourNTSPCommand(row.Action)
		got, _ := compact(fields)
		want, _ := compact(row.Fields)
		if err != nil || path != row.Path || string(got) != string(want) {
			t.Fatal("shared control mapping", row.Action)
		}
		signature, err := sign(row.Body, vectors.Profile.AppSecret, vectors.Request.Nonce, vectors.Request.Timestamp, vectors.Profile.Brand)
		if err != nil || signature != row.Sign {
			t.Fatal("shared control signature", row.Action)
		}
	}
	for _, row := range vectors.Receipts {
		result, err := jetourNTSPResult(map[string]any{"content": map[string]any{"vin": jetourControlVIN, "data": map[string]any{"seq": jetourControlVIN + "-1", "result": row.Result, "hasAsy": row.HasAsy}}}, Ticket{VIN: jetourControlVIN, Seq: jetourControlVIN + "-1"})
		if err != nil || result.Status != row.Status {
			t.Fatal("shared receipt classification", row)
		}
	}
}

func TestJetourNTSPControlActionsAndIsolation(t *testing.T) {
	c, f := newJetourNTSPControlFixture(t)
	ctx := context.Background()
	if err := c.SetControlCredential("stsp-only"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SubmitNTSPControl(ctx, jetourControlVIN, "lock", nil); err == nil || len(f.calls) != 0 {
		t.Fatal("STSP credential substituted")
	}
	if err := c.SetNTSPControlCredential("synthetic-ntsp-credential", 60000); err != nil {
		t.Fatal(err)
	}
	previous := int64(0)
	for _, action := range []string{"find_car", "lock", "unlock"} {
		f.mode = "000000"
		var journal Ticket
		ticket, err := c.SubmitNTSPControl(ctx, jetourControlVIN, action, func(pending Ticket) error {
			journal = pending
			if pending.Accepted || pending.Seq == "" {
				t.Fatal("pending journal")
			}
			return nil
		})
		if err != nil || !ticket.Accepted || ticket.Seq != journal.Seq || ticket.Action != "jetour-ntsp:"+action || ticket.Platform != 0 {
			t.Fatal("NTSP ticket", err)
		}
		sequence, _ := strconv.ParseInt(strings.TrimPrefix(ticket.Seq, jetourControlVIN+"-"), 10, 64)
		if sequence <= previous {
			t.Fatal("sequence monotonicity")
		}
		previous = sequence
		call := f.calls[len(f.calls)-1]
		path, fields, _ := jetourNTSPCommand(action)
		fields["vin"], fields["seq"], fields["clientType"] = jetourControlVIN, ticket.Seq, 1
		got, _ := compact(call.body)
		want, _ := compact(fields)
		if call.path != path || string(got) != string(want) {
			t.Fatal("fixed control body", action)
		}
	}
	before := len(f.calls)
	for _, action := range []string{"engine_off", "engine_on", "air_on", "window_open", "tailgate_open", "command", "lock "} {
		if _, err := c.SubmitNTSPControl(ctx, jetourControlVIN, action, nil); err == nil {
			t.Fatal("unsupported action", action)
		}
	}
	if len(f.calls) != before {
		t.Fatal("unsupported action reached control")
	}
	for _, platform := range []any{"2", false, 1} {
		f.base.platform = platform
		if _, err := c.SubmitNTSPControl(ctx, jetourControlVIN, "lock", nil); err == nil || len(f.calls) != before {
			t.Fatal("wrong platform submitted")
		}
	}
	f.base.platform = "0"
	if _, err := c.SubmitNTSPControl(ctx, "LVVTEST0000000003", "lock", nil); err == nil || len(f.calls) != before {
		t.Fatal("foreign VIN submitted")
	}
}

func TestJetourNTSPVerificationAndTTL(t *testing.T) {
	ctx := context.Background()
	for _, ttl := range []any{60000, "60000", json.Number("60000.0"), json.Number("6e4"), nil, 0, -1, true, 1.5, "1.0", "-1", "1e3", "６", 604800001, "999999999999999999999999"} {
		c, f := newJetourNTSPControlFixture(t)
		f.ttl = ttl
		f.stringBodies = true
		metadata, err := c.VerifyNTSPControlPassword(ctx, jetourControlVIN, "synthetic-PIN")
		reusable := reflect.DeepEqual(ttl, 60000) || ttl == "60000" || ttl == json.Number("60000.0") || ttl == json.Number("6e4")
		if err != nil || len(metadata) != 2 || metadata["reusable"] != reusable || len(f.calls) != 2 {
			t.Fatal("verification metadata", ttl, err)
		}
		if reusable && metadata["cache_expires_in_ms"] != int64(60000) {
			t.Fatal("millisecond TTL")
		}
		if !reusable && metadata["cache_expires_in_ms"] != int64(0) {
			t.Fatal("invalid TTL must be single-use")
		}
		if _, err = c.SubmitNTSPControl(ctx, jetourControlVIN, "lock", nil); err != nil {
			t.Fatal(err)
		}
		_, err = c.SubmitNTSPControl(ctx, jetourControlVIN, "unlock", nil)
		if (err == nil) != reusable {
			t.Fatal("credential reuse", ttl, err)
		}
	}
	c, f := newJetourNTSPControlFixture(t)
	for _, password := range []string{"", "has space", "bad\nvalue", strings.Repeat("a", 65), "密码"} {
		if _, err := c.VerifyNTSPControlPassword(ctx, jetourControlVIN, password); err == nil || len(f.calls) != 0 {
			t.Fatal("invalid PIN reached network")
		}
	}
	for _, key := range []string{"invalid", "", base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PublicKey(&f.base.private.PublicKey))} {
		c.SetNTSPControlCredential("synthetic-ntsp-credential", 60000)
		f.publicKey = key
		before := len(f.calls)
		if _, err := c.VerifyNTSPControlPassword(ctx, jetourControlVIN, "synthetic-PIN"); err == nil || len(f.calls) != before+1 {
			t.Fatal("invalid key reached password validation")
		}
		if c.ntspCredential != "" {
			t.Fatal("failed verification retained old credential")
		}
	}
}

func TestJetourNTSPSubmissionOutcomes(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"business", "lost", "malformed", "401", "201", "missing-code", "null-code", "empty-code", "object-code"} {
		c, f := newJetourNTSPControlFixture(t)
		f.mode = mode
		c.SetNTSPControlCredential("synthetic-ntsp-credential")
		var pending Ticket
		_, err := c.SubmitNTSPControl(ctx, jetourControlVIN, "lock", func(ticket Ticket) error { pending = ticket; return nil })
		if err == nil || len(f.calls) != 1 {
			t.Fatal("failure retried", mode)
		}
		if mode == "business" {
			var business *BusinessError
			if !errors.As(err, &business) || business.Code != "A08980" || business.ServerMessage != "synthetic refusal" || strings.Contains(err.Error(), "refusal") {
				t.Fatal("business status/message", err)
			}
		} else if mode == "401" {
			var status *HTTPError
			if !errors.As(err, &status) || status.Status != 401 || c.ntspCredential != "" || c.userID != "" {
				t.Fatal("401 must retain explicit authentication failure", err)
			}
		} else {
			var uncertain *CommandUncertainError
			if !errors.As(err, &uncertain) || uncertain.Ticket != pending || pending.Accepted {
				t.Fatal("uncertain original ticket", mode, err)
			}
		}
		if _, err = c.SubmitNTSPControl(ctx, jetourControlVIN, "lock", nil); err == nil || len(f.calls) != 1 {
			t.Fatal("single-use credential reused", mode)
		}
		if mode == "401" && f.base.auths != 2 {
			t.Fatal("401 failed to invalidate auth")
		}
	}
}

func TestJetourNTSPCredentialLifecycleAndCallbacks(t *testing.T) {
	ctx := context.Background()
	for _, value := range []string{"bad value", "line\nvalue", "非ASCII", strings.Repeat("a", 4097)} {
		c, _ := newJetourNTSPControlFixture(t)
		if c.SetNTSPControlCredential(value) == nil {
			t.Fatal("invalid opaque credential")
		}
	}
	c, f := newJetourNTSPControlFixture(t)
	for _, ttl := range []int64{-1, 604800001} {
		if c.SetNTSPControlCredential("synthetic-ntsp-credential", ttl) == nil {
			t.Fatal("invalid setter lifetime")
		}
	}
	c.SetNTSPControlCredential("synthetic-ntsp-credential", 60000)
	c.UpdateCredentials(f.base.token, f.base.device)
	if _, err := c.SubmitNTSPControl(ctx, jetourControlVIN, "lock", nil); err != nil {
		t.Fatal("same credentials lost cached token", err)
	}
	c.SetNTSPControlCredential("")
	if _, err := c.SubmitNTSPControl(ctx, jetourControlVIN, "lock", nil); err == nil {
		t.Fatal("empty setter failed to clear")
	}
	c, f = newJetourNTSPControlFixture(t)
	c.SetNTSPControlCredential("synthetic-ntsp-credential")
	if _, err := c.SubmitNTSPControl(ctx, jetourControlVIN, "lock", func(Ticket) error { return fmt.Errorf("journal aborted") }); err == nil {
		t.Fatal("callback abort accepted")
	}
	if _, err := c.SubmitNTSPControl(ctx, jetourControlVIN, "lock", nil); err != nil || len(f.calls) != 1 {
		t.Fatal("callback abort consumed single-use credential", err)
	}
	for _, mode := range []string{"abort", "credential", "session", "expiry", "concurrent"} {
		c, f := newJetourNTSPControlFixture(t)
		c.SetNTSPControlCredential("synthetic-ntsp-credential", 60000)
		_, err := c.SubmitNTSPControl(ctx, jetourControlVIN, "lock", func(Ticket) error {
			switch mode {
			case "abort":
				return fmt.Errorf("journal aborted")
			case "credential":
				return c.SetNTSPControlCredential("synthetic-ntsp-credential", 60000)
			case "session":
				return c.UpdateCredentials("changed-token", f.base.device)
			case "expiry":
				c.mu.Lock()
				c.ntspCredentialExpires = time.Now().Add(-time.Second)
				c.mu.Unlock()
			case "concurrent":
				_, nested := c.SubmitNTSPControl(ctx, jetourControlVIN, "lock", nil)
				if nested == nil {
					t.Fatal("nested submission allowed")
				}
			}
			return nil
		})
		if mode == "concurrent" {
			if err != nil || len(f.calls) != 1 {
				t.Fatal("outer submission", err)
			}
		} else if err == nil || len(f.calls) != 0 {
			t.Fatal("callback change sent control", mode, err)
		}
	}
	c, f = newJetourNTSPControlFixture(t)
	c.SetNTSPControlCredential("synthetic-ntsp-credential", 60000)
	f.mode = "list-401"
	if _, err := c.SubmitNTSPControl(ctx, jetourControlVIN, "lock", nil); err == nil || c.ntspCredential != "" || len(f.calls) != 0 {
		t.Fatal("list HTTP401 did not clear NTSP credential")
	}
}

func TestJetourNTSPReceiptRoutingAndBinding(t *testing.T) {
	c, f := newJetourNTSPControlFixture(t)
	ctx := context.Background()
	ticket := Ticket{VIN: jetourControlVIN, Seq: jetourControlVIN + "-1", Action: "jetour-ntsp:lock", Platform: 0}
	for _, row := range []struct{ code, asy, status string }{{"1", "0", "failed"}, {"2", "0", "success"}, {"2", "1", "intermediate"}, {"3", "0", "failed"}, {"4", "0", "failed"}, {"5", "0", "intermediate"}, {"6", "0", "failed"}, {"unknown", "0", "pending"}} {
		f.receipt = map[string]any{"content": map[string]any{"vin": ticket.VIN, "data": map[string]any{"seq": ticket.Seq, "result": row.code, "hasAsy": row.asy, "resultTime": "synthetic-time", "reason": []any{"raw-reason"}}}}
		f.stringBodies = true
		result, err := c.CommandResult(ctx, ticket)
		if err != nil || result.Status != row.status || result.ResultCode != row.code || result.ResultTime != "synthetic-time" || !reflect.DeepEqual(result.Reasons, []any{"raw-reason"}) {
			t.Fatal("receipt semantics", row, err)
		}
		call := f.calls[len(f.calls)-1]
		if len(call.body) != 2 || call.body["vin"] != ticket.VIN || call.body["seq"] != ticket.Seq {
			t.Fatal("receipt request binding")
		}
	}
	f.stringBodies = false
	for _, body := range []any{nil, "", map[string]any{}, map[string]any{"content": map[string]any{"serviceType": "5A02"}}, map[string]any{"content": map[string]any{"data": map[string]any{}}}} {
		f.receipt = body
		if result, err := c.CommandResult(ctx, ticket); err != nil || result.Status != "pending" {
			t.Fatal("pending receipt", err)
		}
	}
	for _, body := range []any{[]any{}, "[]", "null", "{", map[string]any{"content": map[string]any{"vin": "other", "serviceType": "5A02"}}, map[string]any{"content": map[string]any{"data": map[string]any{"seq": "other"}}}} {
		f.receipt = body
		if _, err := c.CommandResult(ctx, ticket); err == nil {
			t.Fatal("invalid/mismatched receipt accepted")
		}
	}
	before := len(f.calls)
	for _, bad := range []Ticket{{VIN: ticket.VIN, Seq: ticket.Seq, Action: "jetour-ntsp:engine_off", Platform: 0}, {VIN: ticket.VIN, Seq: ticket.Seq, Action: ticket.Action, Platform: 2}, {VIN: ticket.VIN, Seq: "other-1", Action: ticket.Action}, {VIN: ticket.VIN, Seq: ticket.VIN + "-x", Action: ticket.Action}, {VIN: ticket.VIN, Seq: strings.Repeat("1", 65), Action: ticket.Action}, {VIN: ticket.VIN, Seq: ticket.Seq, Action: "jetour:lock"}} {
		if _, err := c.CommandResult(ctx, bad); err == nil || len(f.calls) != before {
			t.Fatal("mixed/invalid ticket reached endpoint")
		}
	}
	f.receipt = map[string]any{"content": map[string]any{"vin": ticket.VIN, "data": map[string]any{"seq": ticket.Seq, "result": "2"}}}
	if result, err := c.WaitForCommand(ctx, ticket, time.Second, time.Millisecond); err != nil || !result.Succeeded() {
		t.Fatal("wait did not dispatch NTSP receipt", err)
	}
}
