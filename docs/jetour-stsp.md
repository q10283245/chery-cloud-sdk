# 捷途云端 SDK

v0.17.1 将默认账号登录切换为已验证成功的捷途 App 加密流程；所提供 Java 的签名和 STSP 车况/车控层继续使用。v0.17.0 的 Java 短信登录在本次账号测试中返回业务 400，因此保留为显式兼容模式，不作为默认路径。六端离线回归通过；本次 F26 实车结果见[验证记录](jetour-live-validation-20261211.md)。

v0.17.2 源码新增[捷途 NTSP 车况读取](jetour-ntsp.md)：车辆列表 `platform=0` 时，现有 `state/State` 自动使用 NTSP 通道，保留 NTSP 原始字段；`platform=2` 保持 STSP 流程。v0.17.4源码另提供独立 NTSP 密码验证、固定三项控制，以及完整目录53动作的 `submitNTSPCommand`（含未实测动作）和原票据回执，见[NTSP接入](jetour-ntsp.md)。本页的 `submitControl/submitCommand/submitFeature` 仍只接受 STSP 车辆，现有STSP控制不会因缺实测记录而禁止；NTSP权限和场景尚缺完整实现。

## 使用流程

1. 宿主生成并稳定保存自己的设备 ID，传给 `JetourAccountClient`。不要使用示例固定 UUID，也不要每次请求重新生成。
2. 显式密码登录；或先发一条短信，用户输入验证码后短信登录。默认 App 模式先获取 `common/secret`，将验证码或密码与 random 拼接后进行内层 AES 加密，再加密请求体与查询参数。服务端要求人工验证时，将用户完成验证所得对象传给 `slideVerifyParam`；不自动解题、重发或改走另一模式。
3. 登录返回会话：`version: 1`、`provider: "jetour"`、`device_id`、`access_token`、`sdk_token`，以及服务端提供时的可选 `pwd_token`。由宿主加密保存，不要记录到日志。密码、验证码与派生 AES 材料不包含在会话里。
4. 从会话构造 STSP 客户端；也可继续传入已有 SDK token 与相同设备 ID。App 业务 access token 不能替代 SDK token。
5. 首次查询建立 SDK 会话，合并 `bindDtos`、`grantDtos`。同组重复 VIN 报错；两组同车优先保留绑定行，仅合并来源标记。来源标记不代表某个控制已获授权。
6. 选择当前账号列表内的车辆，读取状态、权限和场景；按本车配置提交控制，再用返回票据查询原回执。

构造与会话恢复本身不联网。token 或设备 ID 更新后清除旧派生会话、车况接口缓存和旧车控令牌；重新登录后应使用完整新会话构造客户端，或显式设置新车控凭证。重复设置同一 token 和设备 ID 不会清除车控凭证。Java 未提供独立刷新令牌接口，过期后由宿主重新登录，不猜测刷新路径。

## 车况接口选择

`state` 默认先查询通用 `queryVehStatus`，没有有效车况值时再查询 `queryVehStatusEV`。只有车型、上传时间、位置或空容器不算有效车况；里程 0、电量 0、布尔锁状态 false 则是有效值。每次调用最多各查询两个接口一次。已选接口会按 VIN 缓存；以后返回空壳时重新检查另一个接口。两边都空时不缓存，返回本次空数据并保留未知状态，不虚构实时数据。

各端可强制选择端点：Python `state(vin, ev=True/False)`、Go `State(ctx, vin, true/false)`、Swift `state(vin: vin, ev: true/false)`、Kotlin `state(vin, true/false)`、PHP `state($vin, true/false)`、ArkTS `state(vin, true/false)`。省略参数使用自动模式；强制选择不会改变自动模式缓存。

回退只用于成功但缺少车况的响应。HTTP、鉴权、业务错误以及响应 VIN 不匹配直接报错，不用另一个端点掩盖错误。响应允许省略 VIN；明确返回的 VIN 必须匹配当前车辆，null 也不是有效 VIN。

## 车控令牌

账号响应的 `pwdToken`、`pcodeToken` 或 `externalToken.pwdToken` 会保存为会话的可选 `pwd_token`，`fromSession` 自动恢复。令牌仅在 STSP 控制提交时通过 `pcode_token` 请求头发送；鉴权、车况和列表查询不携带它。该字段不同于 SDK token，也不能用原始车控密码直接代替。

已有客户端可显式调用 Python `set_control_credential`、Go `SetControlCredential`、其他端 `setControlCredential`。清空时 Python 传 `None` 或空字符串，PHP 传 `null`，其余端传空字符串。更换账号、token 或设备后旧令牌会被清除，需要重新恢复或设置本次登录对应的令牌。

服务端是否提供可用令牌、车辆是否接受某个指令，仍以正常鉴权及原指令回执为准。此处没有新增密码猜测、自动领取钥匙或指令重发。

## 六端 API

| 平台 | 账号客户端 | 会话构造 STSP 客户端 | 查询 |
|---|---|---|---|
| Python | `JetourAccountClient`：`send_sms` / `login` / `login_sms` | `jetour_client_from_session(session, ...)` | `sdk_auth` / `vehicles` / `state` / `permissions` / `scenes` |
| Go | `NewJetourAccountClient`：`SendSMS` / `Login` / `LoginSMS` | `NewJetourSTSPFromSession(session, options)` | `Authenticate` / `Vehicles` / `State` / `Permissions` / `Scenes` |
| PHP | `JetourAccountClient`：`sendSms` / `login` / `loginSms` | `JetourStspClient::fromSession` | `authenticate` / `vehicles` / `state` / `permissions` / `scenes` |
| Swift | `JetourAccountClient`：`sendSMS` / `login` / `loginSMS` | `JetourSTSPClient.fromSession` | `sdkAuth` / `vehicles` / `state` / `permissions` / `scenes` |
| Kotlin | `JetourAccountClient`：`sendSMS` / `login` / `loginSMS` | `JetourSTSPClient.fromSession(config, session)` | `sdkAuth` / `vehicles` / `state` / `permissions` / `scenes` |
| ArkTS | `JetourAccountClient`：`sendSMS` / `login` / `loginSMS` | `JetourSTSPClient.fromSession(config, session)` | `authenticate` / `vehicles` / `state` / `permissions` / `scenes` |

六端都提供 `submit_control / SubmitControl / submitControl`、`submit_feature / SubmitFeature / submitFeature`、`submit_command / SubmitCommand / submitCommand`，分别接收通用操作、扩展功能名和结构化 STSP 命令；随后使用 `command_result / CommandResult / commandResult` 或 `wait_for_command / WaitForCommand / waitForCommand`。

## 控制与结果

- **必须显式提供本车 `modelCode`**，从车辆记录或功能配置中确认；缺失时不套用奇瑞 `KX65EV`。`pcode` 只接收用户已有车控凭证。F26 实测需要正确的六位车控密码；空值返回 **508 / userCode Exception / 车控密码错误**。其他车型仍允许按其实际支持传空值，不将这台车的要求全局套用。密码由宿主显式传入，不保存在 SDK 会话、票据或日志中。
- 通用构造器覆盖门锁、发动机、空调、寻车、车窗、天窗、尾门、座椅加热/通风、方向盘加热及充电等现有映射；扩展构造器沿用 [STSP 功能清单](stsp-features.md)。这是参数映射，车型是否支持须核对权限和实车反馈。
- `submit*` 每次只提交一次，返回 `platform=2`、`action="jetour:..."`、`seq=sendId` 的票据。`accepted=true` 只表示接口已受理。
- 可选 `beforeSubmit` 回调在本地加密准备完成后、控制 POST 前执行，用于宿主保存未决操作；回调抛错则不发控制请求。回调只做本地记录，不重入同一客户端。
- 回执须匹配当前账号车辆、VIN 和原 `sendId`。`CMD_PROCESSING` 为等待；`CMD_SUCCEED` / `CMD_START_SUCCEED` 为服务端成功；其他明确状态为失败并保留 `failedReason`。
- 断网、响应损坏或缺失 `sendId` 会返回带未确认票据的异常。无 `sendId` 时不能查回执，应核对车况或实车；不因未收到回执自动重发控制，也不自动发送相反动作。
- 等待超时不代表车辆执行失败。Python / PHP / Swift 用秒，Go 用 `time.Duration`，Kotlin / ArkTS 用毫秒。等待检查截止时间；车辆权限复核和每次请求另受传输超时限制。

## Python 完整示例

```python
from chery_vehicle_sdk import JetourAccountClient, jetour_client_from_session

account = JetourAccountClient(device_id=stable_device_id)
account.send_sms(phone)  # 用户明确发起；需要时传 slide_verify_param
session = account.login_sms(phone, code_from_user)
# 或 session = account.login(phone, password_from_user)
client = jetour_client_from_session(session)
cars = client.vehicles()
car = cars[0]  # 正式应用应由用户选择
vin = car['vin']
state = client.state(vin)
permissions = client.permissions(vin)
scenes = client.scenes(vin)
# 控制代码只在用户执行这次操作时调用。
ticket = client.submit_control(vin, 'lock', {'lockType': '0'},
                               model_code=verified_model_code, pcode=control_password_from_user)
receipt = client.wait_for_command(ticket)
```

## 其他五端示例

片段承接宿主变量：`deviceId`、`phone`、`code`、本车 `vin/modelCode`；`config` 是已加载的 STSP 配置。

```go
account, err := cherysdk.NewJetourAccountClient(deviceId, cherysdk.JetourAccountOptions{})
if err != nil { return err }
session, err := account.LoginSMS(ctx, phone, code)
if err != nil { return err }
client, err := cherysdk.NewJetourSTSPFromSession(session, cherysdk.JetourSTSPOptions{})
if err != nil { return err }
ticket, err := client.SubmitControl(ctx, vin, "lock", map[string]any{"lockType":"0"}, modelCode, controlPassword, nil)
if err != nil { return err }
receipt, err := client.WaitForCommand(ctx, ticket, 50*time.Second, 3*time.Second)
```

```php
$account = new CheryVehicleSDK\JetourAccountClient($deviceId);
$session = $account->loginSms($phone, $code);
$client = CheryVehicleSDK\JetourStspClient::fromSession($session);
$ticket = $client->submitControl($vin, 'lock', ['lockType'=>'0'], $modelCode, $controlPassword);
$receipt = $client->waitForCommand($ticket);
```

```swift
let account = try JetourAccountClient(deviceId: deviceId)
let session = try await account.loginSMS(phone: phone, code: code)
let client = try JetourSTSPClient.fromSession(session)
let ticket = try await client.submitControl(vin: vin, action: "lock",
    parameters: ["lockType": .string("0")], modelCode: modelCode, pcode: controlPassword)
let receipt = try await client.waitForCommand(ticket)
```

```kotlin
// 同步 API 放在工作线程，勿阻塞主线程。
val session = JetourAccountClient(deviceId).loginSMS(phone, code)
val client = JetourSTSPClient.fromSession(config, session)
val ticket = client.submitControl(vin, "lock", JSONObject().put("lockType", "0"), modelCode, pcode = controlPassword)
val receipt = client.waitForCommand(ticket)
```

```typescript
const session = await new JetourAccountClient(deviceId).loginSMS(phone, code);
const client = JetourSTSPClient.fromSession(config, session);
const ticket = await client.submitControl(vin, 'lock', { 'lockType': '0' }, modelCode, controlPassword);
const receipt = await client.waitForCommand(ticket);
```

## 固定接口

| 功能 | POST 路径 |
|---|---|
| App 登录加密参数 | `https://uaa-consumer.jetour.com.cn/api/v1/common/secret` |
| App 密码登录 | `https://uaa-consumer.jetour.com.cn/api/v1/uaa/mobile/token/secret` |
| Java 兼容密码登录 | `https://uaa-consumer.jetour.com.cn/api/v1/uaa/mobile/token` |
| 短信发送 | `https://uaa-consumer.jetour.com.cn/api/v1/common/mobile/sms` |
| 短信登录 | `https://uaa-consumer.jetour.com.cn/api/v1/uaa/mobile/mobile-code-login` |
| SDK 会话 | `/app-vehicle/v1/appKey/sdkAuth` |
| 本人及分享车辆 | `/app-btkey/v1/btKey/queryBindList` |
| 通用车况 | `/app-vehicle/v2/appVehicle/queryVehStatus` |
| EV 车况 | `/app-vehicle/v2/appVehicle/queryVehStatusEV` |
| 功能权限 | `/app-vehicle/v1/appVehicle/getVehFuns` |
| 场景查询 | `/app-vehicle/v1/appVehicle/getSceneControlTask` |
| 控制提交 | `/app-vehicle/v1/appVehicle/remoteControl` |
| 原命令回执 | `/app-vehicle/v1/appVehicle/remote/result` |

默认 App 模式使用 `encryptFlag: true`、App 元信息头，外层查询明文为 `access_token=&terminal=3`，请求体补 `terminal=3`；两者使用独立随机 IV 做 AES-CBC，编码保留 `/`、`=`，仅将 Base64 的 `+` 替换为 `-`。短信 body 默认只有 mobile，登录使用 source=2 和 App 设备元信息。固定客户端协议常量不属于用户登录凭证，仍不得把用户 token 或密码写入配置。

Java 模式继续使用原头和普通 JSON：短信省略 `tenantId/channelCode/X-BIZ-BRAND`，登录带捷途品牌头、source=20。两种模式不会自动回退。STSP 层继续读取各包 `stsp_defaults.json`，使用独立捷途通道头，不改原奇瑞客户端品牌语义或控制参数枚举。

| 平台 | 显式选择 Java 兼容模式 |
|---|---|
| Python | `JetourAccountClient(device_id=device_id, profile="java")` |
| Go | `JetourAccountOptions{Profile: "java"}` |
| PHP | `new JetourAccountClient($deviceId, $transport, 20, "java")` |
| Swift | `JetourAccountClient(deviceId: deviceId, profile: "java")` |
| Kotlin | `JetourAccountClient(deviceId, transport, 20_000, "java")` |
| ArkTS | `new JetourAccountClient(deviceId, transport, 20000, "java")` |

登录方法也可传人工验证对象：Python 关键字 `slide_verify_param`、Go 的 `LoginSMSWithVerification / LoginWithVerification` 方法传 map、其余端可选 `slideVerifyParam`。Java 登录不支持该对象，传入会在联网前拒绝。账号失败优先保留业务 status；即使服务端 error/message 为 null，也能取得 400 等状态。重复错误文本去重，且不会因失败自动发新短信或重复消费验证码。

STSP 状态保留原字段，补齐锁态、电量、续航、车门与坐标别名。`lockParameter` 只接受布尔值判断锁态，不将不明确的 `unlockStatus` 当作锁态；未知值仍为未知。NTSP 分支保留自己的 `doorLock`、门窗等字段，不经过这组 STSP 重映射。

车辆列表路径里的 `btKey` 仅用于读取账号车辆记录。本云端库不包含数字钥匙签发、注册、配对或蓝牙通信实现。
