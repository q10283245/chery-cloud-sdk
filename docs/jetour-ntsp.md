# 捷途 NTSP 车况与车控

v0.17.3 同步公开的捷途 NTSP 车况支持。六端沿用现有 `JetourSTSPClient` 名称和会话构造入口，以兼容已接入的代码；车辆资料为 `platform=0` 时自动读取 NTSP 车况。构造客户端不联网，不需要导出原厂证书或手工更换 SDK 令牌。

v0.17.4 提供正常车控密码验证、票据回执和两种调用入口：三项有历史实车反馈的固定控制，以及开放现有 **53个目录动作、47条路径** 的 `submitNTSPCommand`。目录入口包含未实测动作，不因缺少实测记录而拒绝调用；这不代表所有车型具备对应硬件或账号权限。v0.17.3的NTSP只读实现保持历史记录，请升级到v0.17.4使用本页控制入口。

## 适配原因

捷途账号车辆列表同时包含不同平台。`platform=0` 车辆可以出现在正常的 `queryBindList` 中，但拿它去调用 STSP 的 `queryVehStatusEV/getVehFuns` 可能得到非 JSON 响应或“车辆不存在”。本次已使用合法账号复现这一差异，并通过独立 NTSP 请求取得对应车辆的 97 个状态字段。

读取流程为：正常捷途登录 → SDK 鉴权 → 当前账号绑定／授权车辆列表 → 按所选车辆的 `platform` 分流。NTSP 使用这次 SDK 鉴权的用户 ID 和原始 SDK token，不加 `Bearer` 前缀，不因令牌不是 JWT 就拒绝。

| 车辆资料 | state / State | 控制与其他读取 |
| --- | --- | --- |
| `"0"` 或数值 `0` | 捷途 NTSP | 独立 NTSP 固定三项及完整目录车控、原票据回执；权限、场景和 STSP 控制仍不支持 |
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

## 三项固定车控

| 平台 | 正常密码验证 | 提交动作 | 结果 |
| --- | --- | --- | --- |
| Python | `verify_ntsp_control_password(vin, password)` | `submit_ntsp_control(vin, action, before_submit=...)` | `command_result(ticket)` / `wait_for_command(ticket)` |
| Go | `VerifyNTSPControlPassword(ctx, vin, password)` | `SubmitNTSPControl(ctx, vin, action, beforeSubmit)` | `CommandResult(ctx, ticket)` / `WaitForCommand(...)` |
| PHP | `verifyNtspControlPassword($vin, $password)` | `submitNtspControl($vin, $action, $beforeSubmit)` | `commandResult($ticket)` / `waitForCommand(...)` |
| Swift | `verifyNTSPControlPassword(vin:password:)` | `submitNTSPControl(vin:action:beforeSubmit:)` | `commandResult(ticket)` / `waitForCommand(...)` |
| Kotlin | `verifyNTSPControlPassword(vin, password)` | `submitNTSPControl(vin, action, beforeSubmit)` | `commandResult(ticket)` / `waitForCommand(...)` |
| ArkTS | `verifyNTSPControlPassword(vin, password)` | `submitNTSPControl(vin, action, beforeSubmit)` | `commandResult(ticket)` / `waitForCommand(...)` |

这个固定参数入口的 `action` 仍只接受 `find_car`、`lock`、`unlock`，以保持兼容。完整目录使用下节的新方法。两者都不传 `modelCode`，旧 STSP `submitControl/submit_command` 保持 STSP 契约。

```python
# session 沿用上面的正常登录结果；由用户选定当前账号列表内的车。
client = jetour_client_from_session(session)
metadata = client.verify_ntsp_control_password(vin, control_password_from_user)
# 只有用户明确操作时调用；此处示例只提交一次锁车。
ticket = client.submit_ntsp_control(vin, 'lock')
receipt = client.wait_for_command(ticket)
print(receipt.status, receipt.result_code)
```

密码通过原厂 RSA 公钥流程验证，不存入会话或日志；服务器返回的 `jtwToken` 只保留在内存，只在控制 POST 中作为 `x-Rc-Pwd` 发送。STSP 登录响应的 `pwd_token/pcode_token` 不适用于此处。宿主已有正常验证所得令牌时，也可使用六端 `set_ntsp_control_credential / SetNTSPControlCredential / setNtspControlCredential / setNTSPControlCredential`，缓存期参数为毫秒；省略或传 0 只允许提交一次。不要将原始车控密码传给该 setter。

验证返回 `cache_expires_in_ms/reusable`，不返回令牌。按密码验证响应的 `expiresIn` 管理缓存；缺失或无法确认的缓存期只支持下一次提交一次，不假定 30 分钟。超过有效期由宿主显式重新验证。换账号、SDK token 或设备后旧凭证失效；恢复会话不会自动恢复该凭证。签名、列表、车况、密码验证及回执查询均不附带 `x-Rc-Pwd`。

票据为 `platform=0`、`action="jetour-ntsp:..."`，提交前就生成唯一原始 `seq`。回调可保存 pending ticket；回调失败不发送。超时或响应损坏时，`CommandUncertain` 保留该票据，只查询它的回执，不自动重发或发送反向动作。明确业务拒绝保留原码和服务端说明。`accepted=true` 仅代表已受理；匹配成功回执也不替代必要的实车观察，特殊结果 `5` 保留为中间状态。

原始权限接口仍缺已确认的静态车型资料补全路径，不能把列表角色或动作入口当作每辆车全部功能均可用。固定入口字段契约见[三项车控契约](jetour-ntsp-controls-contract.md)。

## 完整目录车控（包含未实测动作）

新方法不要求 `allowUnverified` 开关，但调用方须显式选择动作与参数；构造客户端、读取状态和恢复登录不会触发控制。目录及字段见[完整NTSP控制目录](vehicle-controls.md)，行为见[捷途目录契约](jetour-ntsp-catalog-contract.md)。

| 平台 | 新调用 |
| --- | --- |
| Python | `client.submit_ntsp_command(vin, action, params, before_submit=...)` |
| Go | `client.SubmitNTSPCommand(ctx, vin, action, params, beforeSubmit)` |
| PHP | `$client->submitNtspCommand($vin, $action, $params, $beforeSubmit)` |
| Swift | `try await client.submitNTSPCommand(vin: vin, action: action, params: params, beforeSubmit: ...)` |
| Kotlin | `client.submitNTSPCommand(vin, action, params, beforeSubmit)` |
| ArkTS | `await client.submitNTSPCommand(vin, action, params, beforeSubmit)` |

调用前仍须正常 `verifyNTSPControlPassword` 或设置该次正常验证的 NTSP 凭证。通用目录参数会按字段类型、必填、固定值、互斥分支、时间和枚举校验；不能覆盖VIN、seq或clientType，也不能传自定义URL。车锁、车窗、天窗、尾门、空调、座椅加热/通风、方向盘/除霜、充电/预约、电池、车辆电源及OTA等均可通过已有目录动作调用；缺少硬件、权限或厂商支持时由服务端返回原错误。

```python
# 只在宿主收到使用者明确操作后执行；两个示例是独立操作，不应自动连发。
ticket = client.submit_ntsp_command(vin, 'air', {
    'airControlType': '1', 'airType': '1', 'temperature': '24', 'times': '15'})
receipt = client.wait_for_command(ticket)

# 发动机关闭不默认添加时长，仍可能由服务端拒绝。
ticket = client.submit_ntsp_command(vin, 'engine', {'controlType': '0'})
```

发动机动作 `engine` 与高压电源动作 `voltage` 分别对应 `/asc/v1/vc/engineControl` 和 `/asc/v3/vc/voltage`。SDK不根据纯电/混动/燃油自动互换，也不在一种失败后尝试另一种。电源参数按原目录字符串传入，本车两次原厂请求的0/1按钮方向尚未确认，不在此编造对应关系。

新方法沿用现有正常鉴权、凭证TTL、提交前回调、唯一seq、结果未知票据和原回执查询；不自动唤醒、修改权限、猜参数、重发或补发反向操作。`A08980` 等明确拒绝仍原样返回。未实测只影响验证状态，不作为本地禁止调用的条件。

本轮六端测试、编译结果及实车证据边界见[源码验证记录](jetour-ntsp-controls-validation.md)。

## 字段和错误

NTSP 状态原样保留，不调用 `normalize_jetour_stsp_state`：该函数按 STSP 的 `lockParameter/lfbfDoor` 等解释数据，会覆盖 NTSP 已有的 `doorLock/frontLeftDoor`。上报时间、在线状态、油量、电量、胎压及未知值均按接口原值返回，中文字段说明见[车况 JSON 对照](vehicle-state-fields-zh.md)。

车况通常是云端快照。成功返回不代表车辆在线，也不代表刚刚刷新；展示时保留接口时间，不用请求时间覆盖。

- HTTP 401：返回鉴权异常，清除派生鉴权状态；本次操作不自动重登、重试或回退 STSP。
- 非成功业务码：保留业务码及 `message → msg → description` 中首个非空字符串。默认异常说明不打印令牌或完整响应。
- 错车 VIN、缺失对象、非 JSON 和超过 1 MiB 的响应：拒绝作为正常车况返回。

## 配置与验证边界

共享 `stsp_defaults.json` 新增 `jetour_ntsp` 对象，包含 `base_url/brand/app_secret`。内置配置已提供；使用自定义 STSP 配置的宿主，若需要读取 NTSP 车辆，须保留这组专用配置。Go 自定义结构为 `JetourSTSPConfig.JetourNTSP *JetourNTSPConfig`；ArkTS 提供 `JetourNTSPConfig`。不把测试服务地址或其他品牌配置混入这条通道。

NTSP 车况路径为 `POST /asd/v1/rt/data`，body 仅包含已授权的 `vin`。六端使用相同合成向量验证签名、平台分流、原始字段和三项车控参数及回执，拒绝误发 STSP 控制。独立联网验证已通过 Python 公共会话构造和状态接口；其他端的离线测试、编译结果不能替代实体设备联网验证。

v0.17.3 发布时仅开放 NTSP 车况读取。独立实验取得寻车、解锁和锁车的成功回执及实车反馈；发动机启动取得成功回执和运行状态，关闭曾被服务端以 A08980「对不起，您无操作权限」拒绝，当时未确认实车熄火，不能标为NTSP全流程通过。后续原厂HAR观察到空调、车窗和voltage请求受理，但缺少与最终回执/实车结果的逐条对应。本次按用户要求开放完整目录，未追加实车验收，不能将接口开放写成这些动作已成功。首次只读验证见[v0.17.2记录](release-v0.17.2.md)，公开合并范围见[v0.17.3说明](release-v0.17.3.md)。

后续对照已确认同账号在官方 App 曾成功停机；不能把这条错误直接归为账号缺少权限。凭证缓存、静态车辆资料与停机参数的已知差异及待补样本见[停机拒绝排查](jetour-ntsp-control-diagnosis.md)。
