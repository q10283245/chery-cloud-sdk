package cherysdk

import (
	"encoding/json"
	"reflect"
	"strconv"
)

// JetourVehicleState normalizes an already-decoded Jetour state offline.
// It neither contacts a vehicle service nor validates the source or freshness.
// All source fields remain available except latitude/longitude, which move to lat/lon.
func JetourVehicleState(raw map[string]any) map[string]any {
	out := make(map[string]any, len(raw)+8)
	for key, value := range raw {
		out[key] = value
	}
	if original, exists := raw["doorLock"]; exists {
		out["stspRawDoorLock"] = original
	}
	out["doorLock"] = "0xFFFF"
	if locked, ok := raw["lockParameter"].(bool); ok {
		if locked {
			out["doorLock"] = "0"
		} else {
			out["doorLock"] = "1"
		}
	} else if fort := jetourNumericEnum(raw["fortification"]); fort == "0" || fort == "1" {
		// 非 EV 车况用 fortification（与设防指令同语义：0=锁止，1=解锁）
		out["stspRawFortification"] = raw["fortification"]
		out["doorLock"] = fort
	}
	// 车门字段名以实车 queryVehStatus 响应为准：左前 lfbf / 右前 rhbf / 左后 lfat / 右后 rhat。
	// 旧实现写的 lrbfDoor / rrbfDoor 在响应里不存在，两个后门会恒为未知。
	for source, target := range map[string]string{"lfbfDoor": "frontLeftDoor", "rhbfDoor": "frontRightDoor", "lfatDoor": "backLeftDoor", "rhatDoor": "backRightDoor"} {
		out[target] = "0xFFFF"
		if value, exists := raw[source]; exists {
			if jetourDoorBit(value) {
				out[target] = value
			}
		}
	}
	// 车窗：lfbfWind / rhbfWind / lfatWind / rhatWind，语义与车门一致（0 关闭 / 1 打开）。
	for source, target := range map[string]string{"lfbfWind": "frontLeftWindowState", "rhbfWind": "frontRightWindowState", "lfatWind": "backLeftWindowState", "rhatWind": "backRightWindowState"} {
		out[target] = "0xFFFF"
		if value, exists := raw[source]; exists {
			if jetourDoorBit(value) {
				out[target] = value
			}
		}
	}
	// 车窗总览：0 全关、1 有窗未关；任一未知时不臆测。
	windowKeys := []string{"frontLeftWindowState", "frontRightWindowState", "backLeftWindowState", "backRightWindowState"}
	allClosed, anyOpen := true, false
	for _, key := range windowKeys {
		switch out[key] {
		case "0":
		case "1":
			anyOpen = true
			allClosed = false
		default:
			allClosed = false
		}
	}
	switch {
	case allClosed:
		out["windowStatus"] = "0"
	case anyOpen:
		out["windowStatus"] = "1"
	default:
		out["windowStatus"] = "0xFFFF"
	}
	if value, exists := raw["trunkDoor"]; exists {
		out["stspRawTrunkDoor"] = value
		out["trunkDoor"] = "0xFFFF"
		switch jetourNumericEnum(value) {
		case "0":
			out["trunkDoor"] = "0"
		case "1":
			out["trunkDoor"] = "1"
		case "2":
			out["trunkDoor"] = "0"
		}
	}
	for source, target := range map[string]string{"soc": "electricitySurplus", "electricEnduranceMileage": "electricitymileage", "latitude": "lat", "longitude": "lon"} {
		if value, exists := raw[source]; exists {
			out[target] = value
		}
		if source == "latitude" || source == "longitude" {
			delete(out, source)
		}
	}
	return out
}
func jetourDoorBit(value any) bool {
	enum := jetourNumericEnum(value)
	return enum == "0" || enum == "1"
}
func jetourNumericEnum(value any) string {
	if number, ok := value.(json.Number); ok {
		f, e := strconv.ParseFloat(string(number), 64)
		if e != nil {
			return ""
		}
		value = f
	}
	if value == nil {
		return ""
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.String:
		s := v.String()
		if s == "0" || s == "1" || s == "2" {
			return s
		}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n := v.Int()
		if n >= 0 && n <= 2 {
			return strconv.FormatInt(n, 10)
		}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		n := v.Uint()
		if n <= 2 {
			return strconv.FormatUint(n, 10)
		}
	case reflect.Float32, reflect.Float64:
		f := v.Float()
		if f == 0 {
			return "0"
		}
		if f == 1 {
			return "1"
		}
		if f == 2 {
			return "2"
		}
	}
	return ""
}
