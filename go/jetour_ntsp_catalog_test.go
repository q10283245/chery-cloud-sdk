package cherysdk

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

type jetourCatalogVector struct {
	Action, Path   string
	Params, Fields map[string]any
}

func jetourCatalogVectors(t *testing.T) ([]jetourCatalogVector, []jetourCatalogVector) {
	t.Helper()
	data, e := os.ReadFile("testdata/jetour_ntsp_vectors.json")
	if e != nil {
		t.Fatal(e)
	}
	var v struct {
		Catalog []jetourCatalogVector `json:"catalog_controls"`
		Extra   []jetourCatalogVector `json:"catalog_extra_cases"`
	}
	if e = decode(data, &v); e != nil {
		t.Fatal(e)
	}
	if len(v.Catalog) != 53 || len(v.Extra) != 8 {
		t.Fatal("shared catalog vector coverage")
	}
	return v.Catalog, v.Extra
}

func TestJetourNTSPCatalogSharedHTTPRequestsAndReceipts(t *testing.T) {
	catalog, extra := jetourCatalogVectors(t)
	c, f := newJetourNTSPControlFixture(t)
	ctx := context.Background()
	if e := c.SetNTSPControlCredential("synthetic-ntsp-credential", 600000); e != nil {
		t.Fatal(e)
	}
	paths := map[string]bool{}
	actions := map[string]bool{}
	lastSeq := ""
	for _, row := range append(catalog, extra...) {
		t.Run(row.Action, func(t *testing.T) {
			before := len(f.calls)
			original, _ := compact(row.Params)
			var journal Ticket
			ticket, e := c.SubmitNTSPCommand(ctx, jetourControlVIN, row.Action, row.Params, func(pending Ticket) error {
				journal = pending
				if pending.Accepted || pending.Seq == "" || len(f.calls) != before {
					t.Fatal("catalog journal must precede control")
				}
				return nil
			})
			if e != nil || !ticket.Accepted || ticket.Seq != journal.Seq || ticket.Seq == lastSeq || ticket.Action != "jetour-ntsp:"+row.Action || ticket.Platform != 0 {
				t.Fatal("catalog submission", row.Action, e)
			}
			lastSeq = ticket.Seq
			if len(f.calls) != before+1 {
				t.Fatal("catalog action emitted extra requests")
			}
			call := f.calls[before]
			body := map[string]any{"vin": jetourControlVIN, "seq": ticket.Seq, "clientType": 1}
			for k, v := range row.Fields {
				body[k] = v
			}
			got, _ := compact(call.body)
			want, _ := compact(body)
			if call.path != row.Path || string(got) != string(want) {
				t.Fatal("catalog path/body mismatch", row.Action)
			}
			after, _ := compact(row.Params)
			if string(original) != string(after) {
				t.Fatal("catalog mutated caller parameters")
			}
			f.receipt = map[string]any{"content": map[string]any{"vin": ticket.VIN, "data": map[string]any{"seq": ticket.Seq, "result": "2", "hasAsy": "0"}}}
			result, e := c.CommandResult(ctx, ticket)
			if e != nil || !result.Succeeded() || len(f.calls) != before+2 || f.calls[before+1].path != "/asd/v1/vehicle/control/result" {
				t.Fatal("catalog ticket receipt without original params", e)
			}
			paths[row.Path] = true
			actions[row.Action] = true
		})
	}
	if len(actions) != 53 || len(paths) != 47 {
		t.Fatal("catalog coverage count")
	}
}

func TestJetourNTSPCatalogRejectsInvalidInputBeforeHTTP(t *testing.T) {
	c, f := newJetourNTSPControlFixture(t)
	ctx := context.Background()
	c.SetNTSPControlCredential("synthetic-ntsp-credential", 600000)
	cases := []struct {
		action string
		params map[string]any
	}{
		{"unknown", nil}, {"/asc/v1/vc/engineControl", nil}, {"unlock", nil},
		{"engine", map[string]any{"controlType": "0", "vin": jetourControlVIN}}, {"engine", map[string]any{"controlType": "0", "seq": "other"}}, {"engine", map[string]any{"controlType": "0", "clientType": 1}},
		{"engine", map[string]any{"controlType": "1"}}, {"engine", map[string]any{"controlType": 1, "times": 5}}, {"engine", map[string]any{"controlType": "1", "times": 0}}, {"engine", map[string]any{"controlType": "1", "times": "5"}},
		{"voltage", map[string]any{"controlType": 0}}, {"voltage", map[string]any{}},
		{"air", map[string]any{"airControlType": "1", "times": "0"}}, {"air", map[string]any{"airControlType": "1", "times": 15}},
		{"window", map[string]any{"controlType": "3"}}, {"window", map[string]any{"controlType": "0", "lfType": "1"}},
		{"seat", map[string]any{}}, {"seat", map[string]any{"mSeatHeating": "4"}}, {"seat", map[string]any{"mSeatHeating": "1", "times": 0}},
		{"front_windshield", map[string]any{"frontWindshieldHeat": "1"}}, {"sunroof", map[string]any{}},
		{"warm_power", map[string]any{"value": "2", "code": "other"}}, {"ota_upgrade_plan", map[string]any{"otaTaskId": "synthetic", "planList": []any{"date"}}},
	}
	for _, row := range cases {
		before := f.base.lists
		if _, e := c.SubmitNTSPCommand(ctx, jetourControlVIN, row.action, row.params, nil); e == nil || len(f.calls) != 0 || f.base.lists != before {
			t.Fatal("invalid catalog parameters caused HTTP", row.action, e)
		}
	}
	if _, e := c.SubmitNTSPCommand(ctx, strings.ToLower(jetourControlVIN), "engine", map[string]any{"controlType": "0"}, nil); e == nil || f.base.lists != 0 {
		t.Fatal("invalid VIN sent catalog request")
	}
}

func TestJetourNTSPCatalogSharesCredentialAndUncertaintyBoundaries(t *testing.T) {
	ctx := context.Background()
	params := map[string]any{"controlType": "0"}
	for _, mode := range []string{"business", "lost", "malformed", "missing-code", "401"} {
		c, f := newJetourNTSPControlFixture(t)
		f.mode = mode
		c.SetNTSPControlCredential("synthetic-ntsp-credential")
		var pending Ticket
		_, e := c.SubmitNTSPCommand(ctx, jetourControlVIN, "engine", params, func(ticket Ticket) error { pending = ticket; return nil })
		if e == nil || len(f.calls) != 1 || f.calls[0].path != "/asc/v1/vc/engineControl" {
			t.Fatal("engine failure retried/fell back", mode, e)
		}
		if mode == "business" {
			var business *BusinessError
			if !errors.As(e, &business) || business.Code != "A08980" || business.ServerMessage != "synthetic refusal" {
				t.Fatal("catalog business refusal changed", e)
			}
		} else if mode == "401" {
			var status *HTTPError
			if !errors.As(e, &status) || status.Status != 401 {
				t.Fatal("catalog 401 lost", e)
			}
		} else {
			var uncertain *CommandUncertainError
			if !errors.As(e, &uncertain) || uncertain.Ticket != pending || pending.Accepted {
				t.Fatal("catalog uncertainty lost original ticket", e)
			}
		}
		if _, e = c.SubmitNTSPCommand(ctx, jetourControlVIN, "voltage", params, nil); e == nil || len(f.calls) != 1 {
			t.Fatal("catalog failure reused single-use credential")
		}
	}
	for _, mode := range []string{"abort", "credential", "session", "expiry"} {
		c, f := newJetourNTSPControlFixture(t)
		c.SetNTSPControlCredential("synthetic-ntsp-credential", 60000)
		_, e := c.SubmitNTSPCommand(ctx, jetourControlVIN, "voltage", params, func(Ticket) error {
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
			}
			return nil
		})
		if e == nil || len(f.calls) != 0 {
			t.Fatal("catalog callback boundary sent control", mode, e)
		}
	}
	c, f := newJetourNTSPControlFixture(t)
	c.SetControlCredential("stsp-only")
	if _, e := c.SubmitNTSPCommand(ctx, jetourControlVIN, "voltage", params, nil); e == nil || len(f.calls) != 0 {
		t.Fatal("catalog used STSP credential")
	}
	c.SetNTSPControlCredential("synthetic-ntsp-credential", 60000)
	for _, platform := range []any{"2", false, 1} {
		f.base.platform = platform
		if _, e := c.SubmitNTSPCommand(ctx, jetourControlVIN, "voltage", params, nil); e == nil || len(f.calls) != 0 {
			t.Fatal("catalog crossed vehicle platform")
		}
	}
	f.base.platform = "0"
	if _, e := c.SubmitNTSPCommand(ctx, "LVVTEST0000000003", "voltage", params, nil); e == nil || len(f.calls) != 0 {
		t.Fatal("catalog used unbound VIN")
	}
}
