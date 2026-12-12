package cherysdk

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const jetourNTSPMaxTTL int64 = 604800000

func jetourNTSPPrintable(value string, max int) bool {
	if len(value) == 0 || len(value) > max {
		return false
	}
	for i := range value {
		if value[i] < 33 || value[i] > 126 {
			return false
		}
	}
	return true
}
func (c *JetourSTSPClient) clearNTSPCredential() {
	c.ntspCredential = ""
	c.ntspCredentialExpires = time.Time{}
	c.ntspCredentialRevision++
}
func (c *JetourSTSPClient) invalidateNTSPOnUnauthorized(err error) {
	var status *HTTPError
	if errors.As(err, &status) && status.Status == 401 {
		for i := range c.key {
			c.key[i] = 0
		}
		c.key = nil
		c.userID = ""
		c.clearNTSPCredential()
	}
}

// SetNTSPControlCredential imports an opaque password-validation token into memory.
// A zero (or omitted) lifetime permits one submission attempt only.
func (c *JetourSTSPClient) SetNTSPControlCredential(value string, expiresInMs ...int64) error {
	if len(expiresInMs) > 1 {
		return fmt.Errorf("invalid Jetour NTSP credential lifetime")
	}
	ttl := int64(0)
	if len(expiresInMs) == 1 {
		ttl = expiresInMs[0]
	}
	if ttl < 0 || ttl > jetourNTSPMaxTTL || (value != "" && !jetourNTSPPrintable(value, 4096)) {
		return fmt.Errorf("invalid Jetour NTSP credential")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setNTSPCredential(value, ttl)
	return nil
}
func (c *JetourSTSPClient) setNTSPCredential(value string, ttl int64) {
	c.clearNTSPCredential()
	c.ntspCredential = value
	if value != "" && ttl > 0 {
		c.ntspCredentialExpires = time.Now().Add(time.Duration(ttl) * time.Millisecond)
	}
}
func (c *JetourSTSPClient) usableNTSPCredential() bool {
	return c.ntspCredential != "" && (c.ntspCredentialExpires.IsZero() || time.Now().Before(c.ntspCredentialExpires))
}
func (c *JetourSTSPClient) boundNTSP(ctx context.Context, vin string) error {
	row, e := c.boundVehicle(ctx, vin)
	if e != nil {
		return e
	}
	platform, e := jetourVehiclePlatform(row)
	if e != nil {
		return e
	}
	if platform != 0 {
		return fmt.Errorf("Jetour NTSP vehicle required")
	}
	return nil
}

func jetourNTSPControlPath(path string) bool {
	for _, candidate := range unverifiedPaths {
		if candidate == path {
			return true
		}
	}
	return false
}
func jetourNTSPTicketAction(action string) bool {
	if action == "unlock" {
		return true
	}
	_, ok := unverifiedPaths[action]
	return ok
}

// ntspRequest shares the state signing/transport path. Only existing catalog
// control routes may carry a control credential and accept A00079.
func (c *JetourSTSPClient) ntspRequest(ctx context.Context, path string, body map[string]any, control bool, beforeSend func() error) (any, error) {
	isControl := jetourNTSPControlPath(path)
	if control != isControl || (!isControl && path != "/asd/v1/rt/data" && path != "/asd/v1/password/getPublicKey" && path != "/asd/v1/password/valid" && path != "/asd/v1/vehicle/control/result") {
		return nil, fmt.Errorf("unsupported Jetour NTSP route")
	}
	profile := c.cfg.JetourNTSP
	if profile == nil {
		return nil, fmt.Errorf("Jetour NTSP profile required")
	}
	u, e := url.Parse(profile.BaseURL)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(profile.BaseURL, "#") || (u.Path != "" && u.Path != "/") || profile.Brand != "jetour" || !jetourCredential(profile.AppSecret, 4096) {
		return nil, fmt.Errorf("invalid Jetour NTSP profile")
	}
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
	headers := map[string]string{"Content-Type": "application/json; charset=utf-8", "userId": c.userID, "Authorization": c.token,
		"x-App-Id": profile.Brand, "x-App-Sys": "Android", "x-App-Sys-Version": "33", "x-Mobile-Model": "CheryVehicleSDK", "nonce": nonce, "timestamp": timestamp, "sign": signature}
	if control {
		headers["x-Rc-Pwd"] = c.ntspCredential
	}
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	if beforeSend != nil {
		if e = beforeSend(); e != nil {
			return nil, e
		}
	}
	response, e := c.http.requestLimit(ctx, "POST", strings.TrimRight(profile.BaseURL, "/")+path, headers, wire, 1024*1024, 200)
	if e != nil {
		c.invalidateNTSPOnUnauthorized(e)
		return nil, e
	}
	code := ""
	switch value := response["code"].(type) {
	case string:
		code = value
	case json.Number:
		if regexp.MustCompile(`^-?[0-9]+$`).MatchString(string(value)) {
			code = string(value)
		}
	}
	if code == "" {
		return nil, fmt.Errorf("invalid Jetour NTSP response business code")
	}
	if code != "000000" && !(control && code == "A00079") {
		message := ""
		for _, field := range []string{"message", "msg", "description"} {
			if candidate, ok := response[field].(string); ok && candidate != "" {
				message = candidate
				break
			}
		}
		return nil, &BusinessError{Code: code, Operation: path, ServerMessage: message}
	}
	return response["body"], nil
}
func jetourNTSPObject(value any, allowEmpty bool) (map[string]any, error) {
	if allowEmpty && (value == nil || value == "") {
		return nil, nil
	}
	if source, ok := value.(string); ok {
		var object map[string]any
		if len(source) > 1024*1024 || decode([]byte(source), &object) != nil || object == nil {
			return nil, fmt.Errorf("invalid Jetour NTSP body object")
		}
		return object, nil
	}
	object, ok := value.(map[string]any)
	if !ok || object == nil {
		return nil, fmt.Errorf("invalid Jetour NTSP body object")
	}
	wire, e := compact(object)
	if e != nil || len(wire) > 1024*1024 {
		return nil, fmt.Errorf("invalid Jetour NTSP body object")
	}
	return object, nil
}
func jetourNTSPTTL(value any) int64 {
	var source string
	switch value := value.(type) {
	case json.Number:
		number, e := strconv.ParseFloat(string(value), 64)
		if e != nil || math.IsNaN(number) || math.IsInf(number, 0) || number <= 0 || number > float64(jetourNTSPMaxTTL) || math.Trunc(number) != number {
			return 0
		}
		return int64(number)
	case string:
		source = value
	default:
		return 0
	}
	if !regexp.MustCompile(`^[0-9]+$`).MatchString(source) {
		return 0
	}
	ttl, e := strconv.ParseInt(source, 10, 64)
	if e != nil || ttl <= 0 || ttl > jetourNTSPMaxTTL {
		return 0
	}
	return ttl
}

// VerifyNTSPControlPassword uses the normal public-key/password-validation flow.
// The returned metadata never exposes the password or the resulting token.
func (c *JetourSTSPClient) VerifyNTSPControlPassword(ctx context.Context, vin, password string) (map[string]any, error) {
	if !jetourNTSPPrintable(password, 64) {
		return nil, fmt.Errorf("invalid Jetour NTSP control password")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ntspSubmitting {
		return nil, fmt.Errorf("Jetour NTSP submission already in progress")
	}
	c.clearNTSPCredential()
	if e := c.boundNTSP(ctx, vin); e != nil {
		return nil, e
	}
	value, e := c.ntspRequest(ctx, "/asd/v1/password/getPublicKey", map[string]any{"channelCode": "jetour"}, false, nil)
	if e != nil {
		return nil, e
	}
	body, e := jetourNTSPObject(value, false)
	if e != nil {
		return nil, e
	}
	source, ok := body["publicKey"].(string)
	if !ok || len(source) > 8192 {
		return nil, fmt.Errorf("invalid Jetour NTSP public key")
	}
	der, e := base64.StdEncoding.Strict().DecodeString(source)
	if e != nil || base64.StdEncoding.EncodeToString(der) != source {
		return nil, fmt.Errorf("invalid Jetour NTSP public key")
	}
	parsed, e := x509.ParsePKIXPublicKey(der)
	if e != nil {
		return nil, fmt.Errorf("invalid Jetour NTSP public key")
	}
	public, ok := parsed.(*rsa.PublicKey)
	if !ok || public.N.BitLen() < 2048 || public.N.BitLen() > 4096 {
		return nil, fmt.Errorf("invalid Jetour NTSP public key")
	}
	cipher, e := rsa.EncryptPKCS1v15(rand.Reader, public, []byte(password))
	if e != nil {
		return nil, fmt.Errorf("Jetour NTSP password encryption failed")
	}
	value, e = c.ntspRequest(ctx, "/asd/v1/password/valid", map[string]any{"tid": c.userID, "channelCode": "jetour", "password": base64.StdEncoding.EncodeToString(cipher), "type": 0}, false, nil)
	if e != nil {
		return nil, e
	}
	body, e = jetourNTSPObject(value, false)
	if e != nil {
		return nil, e
	}
	token, ok := body["jtwToken"].(string)
	if !ok || !jetourNTSPPrintable(token, 4096) {
		return nil, fmt.Errorf("invalid Jetour NTSP validation credential")
	}
	ttl := jetourNTSPTTL(body["expiresIn"])
	c.setNTSPCredential(token, ttl)
	return map[string]any{"cache_expires_in_ms": ttl, "reusable": ttl > 0}, nil
}

func jetourNTSPCommand(action string) (string, map[string]any, error) {
	switch action {
	case "find_car":
		return "/asc/v1/vc/findCar", map[string]any{"controlType": 1}, nil
	case "lock":
		return "/asc/v1/vc/lockControl", map[string]any{"lockType": "0"}, nil
	case "unlock":
		return "/asc/v1/vc/lockControl", map[string]any{"lockType": "1"}, nil
	default:
		return "", nil, fmt.Errorf("unsupported Jetour NTSP control action")
	}
}

// SubmitNTSPControl submits one of the three verified Jetour NTSP actions once.
func (c *JetourSTSPClient) SubmitNTSPControl(ctx context.Context, vin, action string, beforeSubmit func(Ticket) error) (Ticket, error) {
	path, body, e := jetourNTSPCommand(action)
	if e != nil {
		return Ticket{}, e
	}
	return c.submitNTSPPrepared(ctx, vin, action, path, body, beforeSubmit)
}

// SubmitNTSPCommand submits a catalog NTSP action with the same parameter and
// semantic validation as the Chery NTSP adapter. Hardware and account support
// remain server decisions; each command is sent at most once.
func (c *JetourSTSPClient) SubmitNTSPCommand(ctx context.Context, vin, action string, params map[string]any, beforeSubmit func(Ticket) error) (Ticket, error) {
	if !jetourVIN(vin) {
		return Ticket{}, fmt.Errorf("invalid Jetour VIN")
	}
	body, e := prepareControl(action, params)
	if e != nil {
		return Ticket{}, e
	}
	if e = validateRawControl(action, body); e != nil {
		return Ticket{}, e
	}
	return c.submitNTSPPrepared(ctx, vin, action, unverifiedPaths[action], body, beforeSubmit)
}

func (c *JetourSTSPClient) submitNTSPPrepared(ctx context.Context, vin, action, path string, body map[string]any, beforeSubmit func(Ticket) error) (Ticket, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ntspSubmitting {
		return Ticket{}, fmt.Errorf("Jetour NTSP submission already in progress")
	}
	c.ntspSubmitting = true
	defer func() { c.ntspSubmitting = false }()
	if e := c.boundNTSP(ctx, vin); e != nil {
		return Ticket{}, e
	}
	if !c.usableNTSPCredential() {
		return Ticket{}, fmt.Errorf("Jetour NTSP control credential required")
	}
	sequence := time.Now().UnixMilli()
	if sequence <= c.ntspLastSequence {
		sequence = c.ntspLastSequence + 1
	}
	c.ntspLastSequence = sequence
	pending := Ticket{VIN: vin, Seq: vin + "-" + strconv.FormatInt(sequence, 10), Action: "jetour-ntsp:" + action, Platform: 0}
	revision := c.ntspCredentialRevision
	if beforeSubmit != nil {
		e := func() error { c.mu.Unlock(); defer c.mu.Lock(); return beforeSubmit(pending) }()
		if e != nil {
			return Ticket{}, e
		}
	}
	if revision != c.ntspCredentialRevision || !c.usableNTSPCredential() {
		return Ticket{}, fmt.Errorf("Jetour NTSP credential changed before submission")
	}
	body["vin"], body["seq"], body["clientType"] = vin, pending.Seq, 1
	sent := false
	_, e := c.ntspRequest(ctx, path, body, true, func() error {
		if revision != c.ntspCredentialRevision || !c.usableNTSPCredential() {
			return fmt.Errorf("Jetour NTSP credential expired before submission")
		}
		if c.ntspCredentialExpires.IsZero() {
			c.clearNTSPCredential()
		}
		sent = true
		return nil
	})
	if e != nil {
		var business *BusinessError
		var unauthorized *HTTPError
		if errors.As(e, &unauthorized) && unauthorized.Status == 401 {
			return Ticket{}, e
		}
		if sent && !errors.As(e, &business) {
			return Ticket{}, &CommandUncertainError{Ticket: pending}
		}
		return Ticket{}, e
	}
	pending.Accepted = true
	return pending, nil
}

func (c *JetourSTSPClient) ntspCommandResult(ctx context.Context, ticket Ticket) (Result, error) {
	action := strings.TrimPrefix(ticket.Action, "jetour-ntsp:")
	if !jetourNTSPTicketAction(action) || ticket.Action != "jetour-ntsp:"+action || ticket.Platform != 0 || !jetourVIN(ticket.VIN) || len(ticket.Seq) > 64 || !regexp.MustCompile(`^`+regexp.QuoteMeta(ticket.VIN)+`-[0-9]+$`).MatchString(ticket.Seq) {
		return Result{}, fmt.Errorf("invalid Jetour NTSP ticket")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.boundNTSP(ctx, ticket.VIN); e != nil {
		return Result{}, e
	}
	value, e := c.ntspRequest(ctx, "/asd/v1/vehicle/control/result", map[string]any{"vin": ticket.VIN, "seq": ticket.Seq}, false, nil)
	if e != nil {
		return Result{}, e
	}
	body, e := jetourNTSPObject(value, true)
	if e != nil {
		return Result{}, e
	}
	return jetourNTSPResult(body, ticket)
}
func jetourNTSPResult(body map[string]any, ticket Ticket) (Result, error) {
	pending := Result{Status: "pending"}
	content, ok := body["content"].(map[string]any)
	if !ok {
		return pending, nil
	}
	if vin, exists := content["vin"]; exists && vin != ticket.VIN {
		return Result{}, fmt.Errorf("Jetour NTSP receipt VIN mismatch")
	}
	data, hasData := content["data"].(map[string]any)
	if seq, exists := data["seq"]; exists && seq != ticket.Seq {
		return Result{}, fmt.Errorf("Jetour NTSP receipt sequence mismatch")
	}
	if text(content["serviceType"]) == "5A02" || !hasData {
		return pending, nil
	}
	if _, exists := data["seq"]; !exists {
		return pending, nil
	}
	result := Result{Status: "pending", ResultCode: text(data["result"]), ResultTime: text(data["resultTime"])}
	result.Reasons, _ = data["reason"].([]any)
	switch result.ResultCode {
	case "1", "3", "4", "6":
		result.Status = "failed"
	case "5":
		result.Status = "intermediate"
	case "2":
		if text(data["hasAsy"]) == "1" {
			result.Status = "intermediate"
		} else {
			result.Status = "success"
		}
	}
	return result, nil
}
