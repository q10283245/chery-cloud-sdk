package cherysdk

import (
	"context"
	"fmt"
	"time"
)

type TripParams struct {
	searchDate  string // yyyy-MM-dd
	switchState int    // 行程开关 0=关闭 1=开启
}

func (c *Client) tripRecord(ctx context.Context, vin, kind string, params TripParams) (any, error) {
	car, err := c.Vehicle(ctx, vin)
	if err != nil {
		return nil, err
	}
	if text(car["platform"]) != "1" {
		return nil, fmt.Errorf("trip helpers require DTSP platform=1")
	}
	body := map[string]any{"vin": car["vin"]}
	if kind == "switchData" {
		if err = c.ensureSDK(ctx); err != nil {
			return nil, err
		}
		user := text(c.session.SDK["dtspUserId"])
		if user == "" {
			return nil, fmt.Errorf("SDK session has no dtspUserId")
		}
		body["userId"] = user
	} else if kind == "oneDay" {
		if params.searchDate == "" {
			return nil, fmt.Errorf("onDay kind requires searchDate")
		}
		body["searchDate"] = params.searchDate
	} else if kind == "switchOperate" {
		if err = c.ensureSDK(ctx); err != nil {
			return nil, err
		}
		user := text(c.session.SDK["dtspUserId"])
		if user == "" {
			return nil, fmt.Errorf("SDK session has no dtspUserId")
		}
		body["userId"] = user
		body["switchState"] = params.switchState
	}
	return c.dtsp(ctx, "/cheryAppData/vehicleTripRecord/"+kind, body)
}

// TripRecordState reads settings without changing recording or location switches.
func (c *Client) TripRecordState(ctx context.Context, vin string) (any, error) {
	return c.tripRecord(ctx, vin, "switchData", TripParams{})
}
func (c *Client) LastTrip(ctx context.Context, vin string) (any, error) {
	return c.tripRecord(ctx, vin, "lastTime", TripParams{})
}

// LastTripDetail returns raw detail including sensitive coordinate points.
func (c *Client) LastTripDetail(ctx context.Context, vin string) (any, error) {
	return c.tripRecord(ctx, vin, "lastTimeDetailed", TripParams{})
}

// OneDayTrips reads trips for one calendar date in yyyy-MM-dd format.
func (c *Client) OneDayTrips(ctx context.Context, vin, searchDate string) (any, error) {
	date, err := time.Parse("2006-01-02", searchDate)
	if err != nil || date.Format("2006-01-02") != searchDate {
		return nil, fmt.Errorf("searchDate must be a valid yyyy-MM-dd date")
	}
	return c.tripRecord(ctx, vin, "oneDay", TripParams{searchDate: searchDate})
}

// SwitchOperate explicitly changes trip recording: 0 disables it, 1 enables it.
// This is a write operation and is never called by a trip query.
func (c *Client) SwitchOperate(ctx context.Context, vin string, switchState int) (any, error) {
	if switchState != 0 && switchState != 1 {
		return nil, fmt.Errorf("switchState must be 0 or 1")
	}
	return c.tripRecord(ctx, vin, "switchOperate", TripParams{switchState: switchState})
}
