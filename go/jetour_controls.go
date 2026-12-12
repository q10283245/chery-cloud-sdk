package cherysdk

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	jetourSTSPScenes  = "/app-vehicle/v1/appVehicle/getSceneControlTask"
	jetourSTSPControl = "/app-vehicle/v1/appVehicle/remoteControl"
	jetourSTSPResult  = "/app-vehicle/v1/appVehicle/remote/result"
)

func (c *JetourSTSPClient) Scenes(ctx context.Context, vin string) (map[string]any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.bound(ctx, vin); e != nil {
		return nil, e
	}
	value, e := c.request(ctx, jetourSTSPScenes, map[string]any{"userId": c.userID, "vin": vin}, c.key)
	if e == nil && value["vin"] != nil && text(value["vin"]) != vin {
		return nil, fmt.Errorf("Jetour scene VIN mismatch")
	}
	return value, e
}
func (c *JetourSTSPClient) SubmitControl(ctx context.Context, vin, action string, parameters map[string]any, modelCode, pcode string, beforeSubmit func(Ticket) error) (Ticket, error) {
	command, e := stspCommand(action, parameters)
	if e != nil {
		return Ticket{}, e
	}
	return c.SubmitCommand(ctx, vin, action, command, modelCode, pcode, beforeSubmit)
}
func (c *JetourSTSPClient) SubmitFeature(ctx context.Context, vin, feature string, parameters map[string]any, modelCode, pcode string, beforeSubmit func(Ticket) error) (Ticket, error) {
	command, e := STSPFeatureCommand(feature, parameters)
	if e != nil {
		return Ticket{}, e
	}
	return c.SubmitCommand(ctx, vin, feature, command, modelCode, pcode, beforeSubmit)
}
func (c *JetourSTSPClient) SubmitCommand(ctx context.Context, vin, action string, command map[string]any, modelCode, pcode string, beforeSubmit func(Ticket) error) (Ticket, error) {
	normalized, e := validateSTSPCommand(command)
	if e != nil {
		return Ticket{}, e
	}
	if !jetourCredential(modelCode, 128) || len(pcode) > 256 || !jetourCredential(action, 128) {
		return Ticket{}, fmt.Errorf("invalid Jetour control input")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e = c.bound(ctx, vin); e != nil {
		return Ticket{}, e
	}
	ticket := Ticket{VIN: vin, Action: "jetour:" + action, Platform: 2}
	sent := false
	mark := func() error {
		if beforeSubmit != nil {
			if e := beforeSubmit(ticket); e != nil {
				return e
			}
		}
		sent = true
		return nil
	}
	result, e := c.request(ctx, jetourSTSPControl, map[string]any{"userId": c.userID, "vin": vin, "modelCode": modelCode, "pcode": pcode, "command": normalized}, c.key, mark)
	if e != nil {
		if sent {
			if _, business := e.(*BusinessError); !business {
				return Ticket{}, &CommandUncertainError{Ticket: ticket}
			}
		}
		return Ticket{}, e
	}
	seq, ok := result["sendId"].(string)
	if !ok || !jetourCredential(seq, 256) || seq == "0" {
		return Ticket{}, &CommandUncertainError{Ticket: ticket}
	}
	ticket.Seq = seq
	ticket.Accepted = true
	return ticket, nil
}
func (c *JetourSTSPClient) CommandResult(ctx context.Context, ticket Ticket) (Result, error) {
	if ticket.Platform == 0 || strings.HasPrefix(ticket.Action, "jetour-ntsp:") {
		return c.ntspCommandResult(ctx, ticket)
	}
	if ticket.Platform != 2 || !strings.HasPrefix(ticket.Action, "jetour:") || !jetourCredential(ticket.Seq, 256) || ticket.Seq == "0" {
		return Result{}, fmt.Errorf("invalid Jetour ticket")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.bound(ctx, ticket.VIN); e != nil {
		return Result{}, e
	}
	value, e := c.request(ctx, jetourSTSPResult, map[string]any{"userId": c.userID, "vin": ticket.VIN, "sendId": ticket.Seq}, c.key)
	if e != nil {
		return Result{}, e
	}
	if text(value["sendId"]) != ticket.Seq || (value["vin"] != nil && text(value["vin"]) != ticket.VIN) {
		return Result{}, fmt.Errorf("Jetour receipt mismatch")
	}
	if status, ok := value["status"].(string); !ok || status == "" {
		return Result{}, fmt.Errorf("Jetour receipt missing status")
	}
	return parseSTSPResult(value, ticket), nil
}
func (c *JetourSTSPClient) WaitForCommand(ctx context.Context, ticket Ticket, timeout, interval time.Duration) (Result, error) {
	if timeout <= 0 || timeout > 10*time.Minute || interval <= 0 || interval > time.Minute {
		return Result{}, fmt.Errorf("invalid receipt deadline")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		result, e := c.CommandResult(ctx, ticket)
		if e != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return Result{}, &CommandTimeoutError{Ticket: ticket}
			}
			return Result{}, e
		}
		if ctx.Err() != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return Result{}, &CommandTimeoutError{Ticket: ticket}
			}
			return Result{}, ctx.Err()
		}
		if result.Status == "success" || result.Status == "failed" {
			return result, nil
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return Result{}, &CommandTimeoutError{Ticket: ticket}
			}
			return Result{}, ctx.Err()
		case <-timer.C:
		}
	}
}
