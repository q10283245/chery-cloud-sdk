package cherysdk

import (
	"context"
	"os"
	"reflect"
	"testing"
)

func TestJetourSTSPSharedRoutingAndNormalizationContracts(t *testing.T) {
	data, err := os.ReadFile("../protocol/jetour_stsp_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		NormalizationCases []struct {
			Name            string
			Input, Expected map[string]any
		}
		StateRoutingCases []struct {
			Name  string
			Steps []struct {
				General, EV, Expected map[string]any
				ExpectedPaths         []string
			}
		}
	}
	if err = decode(data, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, row := range vectors.NormalizationCases {
		actual := JetourVehicleState(row.Input)
		for key, expected := range row.Expected {
			if !reflect.DeepEqual(actual[key], expected) {
				t.Fatalf("%s %s: got %#v want %#v", row.Name, key, actual[key], expected)
			}
		}
	}
	for _, row := range vectors.StateRoutingCases {
		t.Run(row.Name, func(t *testing.T) {
			c, fake := newJetourFixture(t)
			for _, step := range row.Steps {
				fake.stateByPath = map[string]map[string]any{jetourSTSPState: step.General, jetourSTSPStateEV: step.EV}
				before := len(fake.routes)
				state, err := c.State(context.Background(), "LVVTEST0000000001")
				if err != nil {
					t.Fatal(err)
				}
				actual := []string{}
				for _, path := range fake.routes[before:] {
					if path == jetourSTSPState {
						actual = append(actual, "general")
					}
					if path == jetourSTSPStateEV {
						actual = append(actual, "ev")
					}
				}
				if !reflect.DeepEqual(actual, step.ExpectedPaths) {
					t.Fatalf("routes got %v want %v", actual, step.ExpectedPaths)
				}
				for key, expected := range step.Expected {
					if !reflect.DeepEqual(state.Values[key], expected) {
						t.Fatalf("%s got %#v want %#v", key, state.Values[key], expected)
					}
				}
			}
		})
	}
}

func TestJetourControlCredentialSessionAndHeaderScope(t *testing.T) {
	c, fake := newJetourFixture(t)
	c, err := NewJetourSTSPFromSession(JetourSession{Version: 1, Provider: "jetour", SDKToken: fake.token,
		DeviceID: fake.device, PcodeToken: "synthetic-control-A"}, JetourSTSPOptions{Config: &fake.config, HTTP: c.http.http})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	vin := "LVVTEST0000000001"
	if _, err = c.State(ctx, vin); err != nil {
		t.Fatal(err)
	}
	for _, header := range fake.headers {
		if header.Get("pcode_token") != "" {
			t.Fatal("control credential escaped to a read/auth route")
		}
	}
	submit := func(want string) {
		t.Helper()
		if _, err := c.SubmitControl(ctx, vin, "lock", map[string]any{"lockType": "0"}, "fixture-model", "", nil); err != nil {
			t.Fatal(err)
		}
		if got := fake.headers[len(fake.headers)-1].Get("pcode_token"); got != want {
			t.Fatalf("control credential got %q want %q", got, want)
		}
	}
	submit("synthetic-control-A")
	if err = c.UpdateCredentials(fake.token, fake.device); err != nil {
		t.Fatal(err)
	}
	submit("synthetic-control-A")
	fake.token = "synthetic-next-token"
	if err = c.UpdateCredentials(fake.token, fake.device); err != nil {
		t.Fatal(err)
	}
	submit("")
	if err = c.SetControlCredential("synthetic-control-B"); err != nil {
		t.Fatal(err)
	}
	if err = c.SetControlCredential(""); err != nil {
		t.Fatal(err)
	}
	submit("")
	if err = c.SetControlCredential("synthetic-control-B"); err != nil {
		t.Fatal(err)
	}
	fake.device = "synthetic-next-device"
	if err = c.UpdateCredentials(fake.token, fake.device); err != nil {
		t.Fatal(err)
	}
	submit("")
}
