package cherysdk

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestTripDateAndSwitchRejectInvalidInputBeforeHTTP(t *testing.T) {
	calls := 0
	client, err := NewClient(Options{HTTP: fakeHTTP(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, errors.New("unexpected request")
	})})
	if err != nil {
		t.Fatal(err)
	}
	for _, date := range []string{"", "2026-2-03", "2026-02-30", "2026-12-12T00:00:00", "not-a-date"} {
		if _, err = client.OneDayTrips(context.Background(), testVIN, date); err == nil {
			t.Fatalf("invalid date accepted: %q", date)
		}
	}
	for _, state := range []int{-1, 2, 100} {
		if _, err = client.SwitchOperate(context.Background(), testVIN, state); err == nil {
			t.Fatal("invalid switch accepted")
		}
	}
	if calls != 0 {
		t.Fatalf("invalid input made %d HTTP requests", calls)
	}
}

func TestTripWriteTransportFailureIsNotRetried(t *testing.T) {
	writes := 0
	client, err := NewClient(Options{HTTP: fakeHTTP(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "car-manage/list") {
			return response(200, `{"status":200,"data":[{"vin":"`+testVIN+`","platform":1}]}`), nil
		}
		if r.URL.Path != "/cheryAppData/vehicleTripRecord/switchOperate" {
			t.Fatal("unexpected route", r.URL.Path)
		}
		writes++
		return nil, errors.New("synthetic response lost")
	})})
	if err != nil {
		t.Fatal(err)
	}
	if err = client.ImportSession(Session{Version: 1, App: map[string]any{"accessToken": "synthetic-app"}, SDK: map[string]any{"sdk_token": "synthetic-sdk", "userId": "synthetic-sdk-user", "dtspUserId": "synthetic-trip-user"}}); err != nil {
		t.Fatal(err)
	}
	if _, err = client.SwitchOperate(context.Background(), testVIN, 1); err == nil {
		t.Fatal("transport error discarded")
	}
	if writes != 1 {
		t.Fatalf("write was attempted %d times", writes)
	}
}

func TestTripWritesRequireListedDTSPVehicleAndCurrentIdentity(t *testing.T) {
	for _, mode := range []string{"foreign-vehicle", "unsupported-platform", "missing-dtsp-identity"} {
		t.Run(mode, func(t *testing.T) {
			sent := 0
			client, err := NewClient(Options{HTTP: fakeHTTP(func(r *http.Request) (*http.Response, error) {
				if strings.Contains(r.URL.Path, "car-manage/list") {
					vin := testVIN
					platform := 1
					if mode == "foreign-vehicle" {
						vin = "LVVTEST0000000001"
					}
					if mode == "unsupported-platform" {
						platform = 0
					}
					if platform == 0 {
						return response(200, `{"status":200,"data":[{"vin":"`+vin+`","platform":0}]}`), nil
					}
					return response(200, `{"status":200,"data":[{"vin":"`+vin+`","platform":1}]}`), nil
				}
				sent++
				return nil, errors.New("unexpected trip request")
			})})
			if err != nil {
				t.Fatal(err)
			}
			sdk := map[string]any{"sdk_token": "synthetic-sdk", "userId": "synthetic-sdk-user", "dtspUserId": "synthetic-trip-user"}
			if mode == "missing-dtsp-identity" {
				delete(sdk, "dtspUserId")
			}
			if err = client.ImportSession(Session{Version: 1, App: map[string]any{"accessToken": "synthetic-app"}, SDK: sdk}); err != nil {
				t.Fatal(err)
			}
			if _, err = client.SwitchOperate(context.Background(), testVIN, 1); err == nil {
				t.Fatal("invalid scope accepted")
			}
			if _, err = client.OneDayTrips(context.Background(), testVIN, "2026-12-12"); err == nil {
				t.Fatal("invalid scope accepted")
			}
			if sent != 0 {
				t.Fatalf("sent %d unauthorized trip requests", sent)
			}
		})
	}
}

func TestTripRecordDayAndSwitchRequests(t *testing.T) {
	calls := []string{}
	client, err := NewClient(Options{HTTP: fakeHTTP(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "car-manage/list") {
			return response(200, `{"status":200,"data":[{"vin":"`+testVIN+`","platform":1}]}`), nil
		}
		raw, _ := io.ReadAll(r.Body)
		var envelope map[string]any
		if e := decode(raw, &envelope); e != nil {
			t.Fatal(e)
		}
		var body map[string]any
		if e := decode([]byte(text(envelope["data"])), &body); e != nil {
			t.Fatal(e)
		}
		if body["vin"] != testVIN || r.Header.Get("userId") != "review-user" {
			t.Fatal("wrong vehicle/account")
		}
		switch r.URL.Path {
		case "/cheryAppData/vehicleTripRecord/oneDay":
			if body["searchDate"] != "2026-12-12" || len(body) != 2 {
				t.Fatal("date payload")
			}
		case "/cheryAppData/vehicleTripRecord/switchOperate":
			if body["userId"] != "review-user" || (text(body["switchState"]) != "0" && text(body["switchState"]) != "1") || len(body) != 3 {
				t.Fatal("switch payload")
			}
		default:
			t.Fatal("unexpected route", r.URL.Path)
		}
		calls = append(calls, r.URL.Path)
		return response(200, `{"resultCode":"200","data":{}}`), nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	if err = client.ImportSession(Session{Version: 1, App: map[string]any{"accessToken": "synthetic-app"}, SDK: map[string]any{"sdk_token": "synthetic-sdk", "userId": "synthetic-sdk-user", "dtspUserId": "review-user"}}); err != nil {
		t.Fatal(err)
	}
	if _, err = client.OneDayTrips(context.Background(), testVIN, "2026-12-12"); err != nil {
		t.Fatal(err)
	}
	for _, state := range []int{0, 1} {
		if _, err = client.SwitchOperate(context.Background(), testVIN, state); err != nil {
			t.Fatal(err)
		}
	}
	if len(calls) != 3 {
		t.Fatalf("got %d trip requests", len(calls))
	}
}
