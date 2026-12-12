package cherysdk

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"
)

func TestJetourNTSPSharedVector(t *testing.T) {
	data, err := os.ReadFile("testdata/jetour_ntsp_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Profile JetourNTSPConfig `json:"profile"`
		Request struct {
			Body                   map[string]any
			Timestamp, Nonce, Sign string
		}
	}
	if err = json.Unmarshal(data, &vector); err != nil {
		t.Fatal(err)
	}
	got, err := sign(vector.Request.Body, vector.Profile.AppSecret, vector.Request.Nonce, vector.Request.Timestamp, vector.Profile.Brand)
	if err != nil || got != vector.Request.Sign {
		t.Fatal("NTSP shared signature", err)
	}
	defaults, err := stspSettings()
	if err != nil || defaults.JetourNTSP == nil || defaults.JetourNTSP.Brand != "jetour" || defaults.JetourNTSP.BaseURL == "" {
		t.Fatal("bundled NTSP profile", err)
	}
}

func TestJetourPlatformDispatchAndRawNTSPState(t *testing.T) {
	c, f := newJetourFixture(t)
	ctx := context.Background()
	for _, platform := range []any{"0", json.Number("0"), json.Number("0.0"), float64(0)} {
		f.hasPlatform, f.platform = true, platform
		state, err := c.State(ctx, "LVVTEST0000000001")
		want := map[string]any{"vin": "LVVTEST0000000001", "doorLock": "0", "frontLeftDoor": "1", "onlineState": "1"}
		if err != nil || !reflect.DeepEqual(state.Values, want) || f.states != 0 {
			t.Fatal("raw NTSP dispatch", platform, err)
		}
	}
	f.ntspMode = "string"
	if _, err := c.State(ctx, "LVVTEST0000000001"); err != nil {
		t.Fatal("JSON-string NTSP body", err)
	}
	for _, platform := range []any{nil, "2", json.Number("2"), float64(2)} {
		f.platform = platform
		state, err := c.State(ctx, "LVVTEST0000000001")
		if err != nil || state.Values["doorLock"] != "0" {
			t.Fatal("legacy STSP dispatch", err)
		}
	}
	f.hasPlatform = false
	if _, err := c.State(ctx, "LVVTEST0000000001"); err != nil {
		t.Fatal("missing platform", err)
	}
	if f.auths != 1 || f.ntspCalls != 5 || f.states != 5 {
		t.Fatal("routing/auth cache counts")
	}
	for _, platform := range []any{true, false, "1", "3", "garbage", "0.0", json.Number("1"), json.Number("3"), json.Number("0.5"), []any{}, map[string]any{}} {
		f.hasPlatform, f.platform = true, platform
		before := f.ntspCalls + f.states
		if _, err := c.State(ctx, "LVVTEST0000000001"); err == nil || f.ntspCalls+f.states != before {
			t.Fatal("unsupported platform sent state", platform, err)
		}
	}
}

func TestJetourNTSPRejectsForeignVINAndSTSPActions(t *testing.T) {
	c, f := newJetourFixture(t)
	f.hasPlatform, f.platform = true, "0"
	ctx := context.Background()
	if _, err := c.State(ctx, "LVVTEST0000000003"); err == nil || f.ntspCalls != 0 {
		t.Fatal("unbound NTSP VIN sent")
	}
	if _, err := c.Permissions(ctx, "LVVTEST0000000001"); err == nil {
		t.Fatal("NTSP permissions supported")
	}
	if _, err := c.Scenes(ctx, "LVVTEST0000000001"); err == nil {
		t.Fatal("NTSP scenes supported")
	}
	if _, err := c.SubmitControl(ctx, "LVVTEST0000000001", "lock", map[string]any{"lockType": "0"}, "fixture-model", "", nil); err == nil {
		t.Fatal("NTSP STSP control supported")
	}
	if _, err := c.CommandResult(ctx, Ticket{VIN: "LVVTEST0000000001", Action: "jetour:lock", Platform: 2, Seq: "fixture-command"}); err == nil {
		t.Fatal("NTSP STSP receipt supported")
	}
	if f.controls != 0 || f.states != 0 || f.ntspCalls != 0 {
		t.Fatal("wrong NTSP endpoint used")
	}
}

func TestJetourNTSPFailuresDoNotFallbackOrRetry(t *testing.T) {
	c, f := newJetourFixture(t)
	f.hasPlatform, f.platform = true, "0"
	ctx := context.Background()
	for _, mode := range []string{"wrong-vin", "null", "array", "string-array", "malformed", "oversize", "oversize-envelope", "business", "business-message", "business-priority", "business-msg", "business-description", "401"} {
		f.ntspMode = mode
		before := f.ntspCalls
		_, err := c.State(ctx, "LVVTEST0000000001")
		if err == nil || f.ntspCalls != before+1 || f.states != 0 {
			t.Fatal("NTSP failure fallback/retry", mode, err)
		}
		if want, isBusiness := map[string]string{"business": "synthetic refusal", "business-message": "message refusal", "business-priority": "message refusal", "business-msg": "msg refusal", "business-description": "description refusal"}[mode]; isBusiness {
			var business *BusinessError
			if !errors.As(err, &business) || business.Code != "401999" || business.ServerMessage != want {
				t.Fatal("business details lost", err)
			}
		}
		if mode == "401" {
			var httpError *HTTPError
			if !errors.As(err, &httpError) || httpError.Status != 401 || c.userID != "" || len(c.key) != 0 || f.auths != 1 {
				t.Fatal("401 auth invalidation", err)
			}
		}
	}
	f.ntspMode = ""
	if _, err := c.State(ctx, "LVVTEST0000000001"); err != nil || f.auths != 2 {
		t.Fatal("fresh auth after 401", err)
	}
	for _, profile := range []*JetourNTSPConfig{nil, {BaseURL: "http://ntsp.example.invalid", Brand: "jetour", AppSecret: "x"}, {BaseURL: "https://ntsp.example.invalid", Brand: "chery", AppSecret: "x"}, {BaseURL: "https://ntsp.example.invalid", Brand: "jetour"}} {
		c.cfg.JetourNTSP = profile
		before := f.ntspCalls
		if _, err := c.State(ctx, "LVVTEST0000000001"); err == nil || f.ntspCalls != before {
			t.Fatal("invalid profile sent NTSP request", err)
		}
	}
}
