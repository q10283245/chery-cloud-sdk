# 捷途 NTSP 车况读取

v0.17.3 同步公开的捷途 NTSP 车况支持。六端沿用现有 `JetourSTSPClient` 名称和会话构造入口，以兼容已接入的代码；车辆资料为 `platform=0` 时自动读取 NTSP 车况。构造客户端不联网，不需要导出原厂证书或手工更换 SDK 令牌。

## 适配原因

捷途账号车辆列表同时包含不同平台。`platform=0` 车辆可以出现在正常的 `queryBindList` 中，但拿它去调用 STSP 的 `queryVehStatusEV/getVehFuns` 可能得到非 JSON 响应或“车辆不存在”。本次已使用合法账号复现这一差异，并通过独立 NTSP 请求取得对应车辆的 97 个状态字段。

读取流程为：正常捷途登录 → SDK 鉴权 → 当前账号绑定／授权车辆列表 → 按所选车辆的 `platform` 分流。NTSP 使用这次 SDK 鉴权的用户 ID 和原始 SDK token，不加 `Bearer` 前缀，不因令牌不是 JWT 就拒绝。

| 车辆资料 | state / State | 权限、场景、控制、STSP 回执 |
| --- | --- | --- |
| `"0"` 或数值 `0` | 捷途 NTSP | 明确返回不支持 |
| `"2"` 或数值 `2` | 既有捷途 STSP | 既有 STSP 流程 |
| 缺失或 null | 保留旧显式 STSP 集成的兼容行为 | 既有 STSP 流程 |
| 其他值，包括布尔值 | 明确返回不支持 | 明确返回不支持 |

每次读取重新核对当前账号的车辆资料。来源标签不等于全部车控权限；不存在于当前列表的 VIN 不会发起状态查询。

## 六端调用

账号登录和会话恢复方式不变，见[捷途账号与 STSP 接入](jetour-stsp.md)。

| 平台 | 会话构造后的状态调用 | 返回值 |
| --- | --- | --- |
| Python | `client.state(vin)` | 原始状态 dict |
| Go | `client.State(ctx, vin)` | `VehicleState.Values` |
| PHP | `$client->state($vin)` | 原始状态 array |
| Swift | `try await client.state(vin: vin)` | `JSON` |
| Kotlin | `client.state(vin)` | `JSONObject` |
| ArkTS | `await client.state(vin)` | `JsonObject` |

```python
from chery_vehicle_sdk import JetourAccountClient, jetour_client_from_session

account = JetourAccountClient(device_id=stable_device_id)
session = account.login(phone, password_from_user)
client = jetour_client_from_session(session)
cars = client.vehicles()
# 由宿主选择当前账号列表中的车。示例承接已选车辆。
state = client.state(selected_car['vin'])
print(state.get('time'), state.get('doorLock'), state.get('odometer'))
```

页面如同时读取车况与权限，应分别处理不支持的功能，避免权限查询的异常遮盖已经成功的车况。

## 字段和错误

NTSP 状态原样保留，不调用 `normalize_jetour_stsp_state`：该函数按 STSP 的 `lockParameter/lfbfDoor` 等解释数据，会覆盖 NTSP 已有的 `doorLock/frontLeftDoor`。上报时间、在线状态、油量、电量、胎压及未知值均按接口原值返回，中文字段说明见[车况 JSON 对照](vehicle-state-fields-zh.md)。

车况通常是云端快照。成功返回不代表车辆在线，也不代表刚刚刷新；展示时保留接口时间，不用请求时间覆盖。

- HTTP 401：返回鉴权异常，清除派生鉴权状态；本次操作不自动重登、重试或回退 STSP。
- 非成功业务码：保留业务码及 `message → msg → description` 中首个非空字符串。默认异常说明不打印令牌或完整响应。
- 错车 VIN、缺失对象、非 JSON 和超过 1 MiB 的响应：拒绝作为正常车况返回。

## 配置与验证边界

共享 `stsp_defaults.json` 新增 `jetour_ntsp` 对象，包含 `base_url/brand/app_secret`。内置配置已提供；使用自定义 STSP 配置的宿主，若需要读取 NTSP 车辆，须保留这组专用配置。Go 自定义结构为 `JetourSTSPConfig.JetourNTSP *JetourNTSPConfig`；ArkTS 提供 `JetourNTSPConfig`。不把测试服务地址或其他品牌配置混入这条通道。

NTSP 车况路径为 `POST /asd/v1/rt/data`，body 仅包含已授权的 `vin`。六端使用相同合成向量验证签名、平台分流、原始字段、错误及禁止误发控制。独立联网验证已通过 Python 公共会话构造和状态接口；其他端的离线测试、编译结果不能替代实体设备联网验证。

SDK 本次仅开放 NTSP 车况读取，控制、权限和场景仍明确报不支持。单独的实验请求曾取得寻车、解锁和锁车的成功回执及实车反馈；发动机启动取得成功回执和运行状态，关闭被服务端以 A08980「对不起，您无操作权限」拒绝，实车熄火尚未确认，因此不能标为 NTSP 全流程通过。空调、车窗等未继续实测，也不把实验请求作为已发布接口。首次只读验证见 [v0.17.2 记录](release-v0.17.2.md)，合并范围见 [v0.17.3 说明](release-v0.17.3.md)。
