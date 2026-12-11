package cherysdk

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func jetourTestDecrypt(t *testing.T, data, key, iv []byte) string {
	t.Helper()
	block, e := aes.NewCipher(key)
	if e != nil {
		t.Fatal(e)
	}
	if len(data) == 0 || len(data)%16 != 0 || len(iv) != 16 {
		t.Fatal("malformed ciphertext")
	}
	out := append([]byte{}, data...)
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, out)
	n := int(out[len(out)-1])
	if n < 1 || n > 16 || n > len(out) {
		t.Fatal("bad padding")
	}
	for _, v := range out[len(out)-n:] {
		if int(v) != n {
			t.Fatal("bad padding")
		}
	}
	return string(out[:len(out)-n])
}
func jetourTestOuter(t *testing.T, value string) (string, []byte) {
	t.Helper()
	raw, e := base64.StdEncoding.DecodeString(strings.ReplaceAll(value, "-", "+"))
	if e != nil || len(raw) < 32 {
		t.Fatal("outer cipher", e)
	}
	key, _ := base64.StdEncoding.DecodeString("vVfnp9ozfDQyonMKuqgZUWjtdV+7PtBqtMCwJqz2HKQ=")
	return jetourTestDecrypt(t, raw[16:], key, raw[:16]), raw[:16]
}
func jetourAccountServer(t *testing.T, mode string) (HTTPDoer, *[]string) {
	t.Helper()
	calls := []string{}
	transport := jetourTestDoer(func(r *http.Request) (*http.Response, error) {
		calls = append(calls, r.URL.Path)
		if r.Method != "POST" || r.URL.Host != "uaa-consumer.jetour.com.cn" || r.Header.Get("encryptFlag") != "true" {
			t.Fatal("App request profile")
		}
		for _, name := range []string{"tenantId", "channelCode", "X-BIZ-BRAND"} {
			if r.Header.Get(name) != "" {
				t.Fatal("legacy brand header leaked")
			}
		}
		query, qiv := jetourTestOuter(t, r.URL.Query().Get("encryptParam"))
		if query != "access_token=&terminal=3" {
			t.Fatal("query")
		}
		raw, _ := io.ReadAll(r.Body)
		plain, biv := jetourTestOuter(t, string(raw))
		if string(qiv) == string(biv) {
			t.Fatal("IV reused")
		}
		var body map[string]any
		if json.Unmarshal([]byte(plain), &body) != nil {
			t.Fatal("body JSON")
		}
		if text(body["terminal"]) != "3" {
			t.Fatal("terminal")
		}
		status := 200
		var data any
		switch r.URL.Path {
		case "/api/v1/common/mobile/sms":
			if (body["slideVerifyParam"] != nil && len(body) != 3) || (body["slideVerifyParam"] == nil && len(body) != 2) {
				t.Fatal("SMS fields")
			}
		case "/api/v1/common/secret":
			if body["algorithm"] != "aes" {
				t.Fatal("secret request")
			}
			random := "0123456789abcdef"
			if mode == "bad-material" {
				random = "bad"
			}
			data = map[string]any{"random": random, "iv": "abcdef0123456789"}
			if mode == "rejected" {
				status = 400
				data = nil
			}
			if mode == "lost" {
				return nil, fmt.Errorf("synthetic interruption")
			}
		case "/api/v1/uaa/mobile/mobile-code-login", "/api/v1/uaa/mobile/token/secret":
			if text(body["source"]) != "2" || body["deviceId"] != "stable-app-device" || body["devicePlatform"] != "android" || body["deviceType"] != nil {
				t.Fatal("App identity")
			}
			field, secret := "verificationCode", "001234"
			if strings.HasSuffix(r.URL.Path, "/token/secret") {
				field = "password"
				secret = "test-pass"
				if body["client_id"] != "bigapp" {
					t.Fatal("password client")
				}
			} else if body["isCreatePassword"] != false {
				t.Fatal("SMS flag")
			}
			encrypted, e := base64.StdEncoding.DecodeString(text(body[field]))
			if e != nil {
				t.Fatal(e)
			}
			if jetourTestDecrypt(t, encrypted, []byte("0123456789abcdef"), []byte("abcdef0123456789")) != secret+"|0123456789abcdef" {
				t.Fatal("inner cipher")
			}
			if body["slideVerifyParam"] == nil {
				t.Fatal("manual verification missing")
			}
			data = map[string]any{"accessToken": "access", "externalToken": map[string]any{"sdkToken": "sdk"}}
		default:
			t.Fatal("unexpected route")
		}
		payload, _ := json.Marshal(map[string]any{"status": status, "error": nil, "message": nil, "data": data})
		return response(200, string(payload)), nil
	})
	return transport, &calls
}
func TestJetourAppAccountDefaultEncryptsBothLayers(t *testing.T) {
	transport, calls := jetourAccountServer(t, "")
	account, e := NewJetourAccountClient("stable-app-device", JetourAccountOptions{HTTP: transport})
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	phone := "1" + "3800000000"
	proof := map[string]any{"verified": "manual"}
	if e = account.SendSMS(ctx, phone, nil); e != nil {
		t.Fatal(e)
	}
	if e = account.SendSMS(ctx, phone, proof); e != nil {
		t.Fatal(e)
	}
	session, e := account.LoginSMSWithVerification(ctx, phone, "001234", proof)
	if e != nil || session.SDKToken != "sdk" {
		t.Fatal(e)
	}
	if _, e = account.LoginWithVerification(ctx, phone, "test-pass", proof); e != nil {
		t.Fatal(e)
	}
	if len(*calls) != 6 {
		t.Fatal("unexpected request/retry")
	}
}
func TestJetourAppAccountStopsOnSecretFailure(t *testing.T) {
	for _, mode := range []string{"rejected", "bad-material", "lost"} {
		t.Run(mode, func(t *testing.T) {
			transport, calls := jetourAccountServer(t, mode)
			account, _ := NewJetourAccountClient("stable-app-device", JetourAccountOptions{HTTP: transport})
			_, e := account.LoginSMS(context.Background(), "1"+"3800000000", "001234")
			if e == nil || len(*calls) != 1 {
				t.Fatal("failed secret continued or retried", e)
			}
			if mode == "rejected" {
				var business *BusinessError
				if !errors.As(e, &business) || business.Code != "400" {
					t.Fatal("missing error must preserve status", e)
				}
			}
		})
	}
}
