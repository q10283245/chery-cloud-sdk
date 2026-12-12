# Apple / Swift 0.17.4

v0.17.4 新增捷途NTSP车控密码验证、完整目录53动作/47路径及原票据回执，包含未实测项，见[捷途NTSP接入与已知问题](../docs/jetour-ntsp.md)。蓝牙钥匙不包含在本公开包中。

新增[捷途 STSP 查询适配](../docs/jetour-stsp.md)，提供当前账号的车辆列表、车况和权限查询。

新增 [STSP平台2车况、权限、常用控制与原始指令实验入口](../docs/stsp.md)，新增控制尚未实车验证。

原生 Swift Package，iOS 15+、watchOS 8+、macOS 12+。URLSession + CommonCrypto，无第三方运行时依赖。

## 集成

Xcode → Add Package Dependencies，输入 `https://github.com/q10283245/chery-cloud-sdk`，选择 `main` 分支，添加 `CheryVehicleSDK`。仓库根目录提供 Package.swift；也可把 `apple/` 作为本地 Package。

```swift
import CheryVehicleSDK
let client = try CheryClient(config: .bundled())
try await client.login(phone: phoneFromUser, password: passwordFromUser)
let cars = try await client.vehicles()
let state = try await client.state(vin: selectedVIN)
let permissions = try await client.permissions(vin: selectedVIN)
```

`CheryClient` 是 actor；重叠的顶层操作返回 `.busy`，调用方应顺序 await。登录、构造、恢复 session 均不会控车。

```swift
// 只在用户明确点击“锁车”后调用。
let ticket = try await client.lock(vin: selectedVIN)
let receipt = try await client.waitForCommand(ticket)
// receipt.status == "success" 才表示对应回执报告成功。
```

其他 API：`refreshAppToken`、`refreshSDKToken`、`query(path:params:vin:)`、`startEngine(minutes:vin:)`、`stopEngine`、`controlWindows(mode:vin:)`、`controlTailgate`、`unlock`、`submitUnverified`、`commandResult`。解锁、熄火、尾门和 raw 控制必须显式 `allowUnverified: true`。`JSON` 类型保留字符串、数字、布尔值；发动机 `times` 为数值，空调 `times` 为字符串。

会话默认只保存在内存。`exportSession()` 含凭证，应用须使用 Keychain 等安全存储；`importSession(_:)` 仅恢复内存，`clearSession()` 仅清除当前实例。SDK 不记录密码，不打印凭证。应用负责清除自己保存的副本。

捕获 `CheryError.uncertain(let ticket)` / `.timeout(let ticket)` 后保存票据，后续 `commandResult(ticket)` 查询，**不要自动再次下发**。业务错误仅包含 code，不包含服务端原始报文。高级调用方可注入 `HTTPTransport`，自定义实现须保持 HTTPS、禁止重定向和禁止命令重试。

```sh
swift test --package-path apple
# 或仓库根目录 swift test
```

本包是云端 NTSP/DTSP SDK，不实现蓝牙钥匙；全平台真车验证情况见 [验证记录](../docs/native-sdks.md)。

## 验证码登录

0.4.0 新增发送登录短信与验证码登录接口，见 [调用流程、方法名与滑块参数说明](../docs/sms-login.md)。短信只在显式调用时发送；验证码保留为字符串，失败保留原会话，不自动重试。

## 全量 NTSP 车控

0.5.0 补齐 53 个车控任务变体、47 条请求路径。新增统一生成的命名控制入口、嵌套计划参数校验与只在内存保存的 opaque 控制凭证，见 [全部动作和调用示例](../docs/vehicle-controls.md)。本轮只扩展车控，不新增社区/商城/签到。

## DTSP 平台适配

0.6.0 新增车辆 `platform=1` 的车况、权限和六类常用车控；原方法自动分流，无需强改平台。受理票据使用服务端 seq，回执按票据 platform 分流。其他 NTSP 动作在 DTSP 上明确拒绝，详见 [DTSP 参数、验证与限制](../docs/dtsp.md)。

## 智云互联

独立 `ZhiyunClient` 支持短信登录、设备验证、车况和车控，不复用奇瑞汽车登录态。详见 [智云文档](../docs/zhiyun.md)；独立源码包内也附有 `ZHIYUN.md`。

## 混动电量（0.7.1）

补齐 `electricitySurplus`、`electricitymileage` 的数值映射；0%有效，未知值为空，原始字段不变。见 [各端调用示例](../docs/vehicle-energy.md)。

## 智云返回规范（0.7.2）

新增规范车况查询、车控回执和业务错误格式；旧原始返回保持兼容。见 [字段、状态和各端调用方式](../docs/zhiyun-responses.md)。

## 权限与车型能力（0.8.0）

新增智云权限972查询、三态权限解析、动力类型与后备箱能力信息；机械后备箱解锁与电动尾门升降分开，未确认硬件保持未知。见 [接入与验证边界](../docs/vehicle-capabilities.md)。

## 控制回执错误说明（0.8.1）

DTSP 回执新增 `message`（Go 为 `Message`），透传服务端 `codeMsg`；结果码和原因列表不变。缺失或非字符串说明返回空字符串，VIN/序号不匹配的回执不会暴露说明。详见 [错误说明](../docs/control-result-messages.md)。

### STSP 实验控制

平台 2 的锁车、解锁、发动机启动/停止、尾门、车窗及空调已提供协议映射，新增映射尚未实车验证。空调温度为 16～32℃；`times` 不映射 STSP 时长。底层请求使用 `command: {code, value, extCmd}` 对象，温度与四窗扩展使用 `extCmd` 指令数组。

`submitSTSPCommand` 必须指定当前账号车辆 VIN，且仅接受平台 2。返回的票据可复用 `commandResult`/`waitForCommand`；提交结果不明确时返回 uncertain，不自动重发。

```swift
let ticket = try await client.submitSTSPCommand(
  vin: vin,
  command: .object(["code": .string("REMOTE_START_UP"), "value": .number(0)]))
let result = try await client.commandResult(ticket)
```

`REMOTE_START_UP` 的值 `0` 是单向整车启动，不能用于关闭车辆；`POWER_ON_OFF` 的值 `1`/`2` 表示上下电。上述操作的真实车辆支持情况需要自行验证。原始指令的 `code` 必填，`value` 为可选 JSON 标量；`extCmd` 必须为指令对象数组，子指令可递归包含 `extCmd` 数组。允许如 `preOutTime` 的额外安全名称标量字段，拒绝覆盖 `userId`、`vin`、`path`；最大深度 8、指令节点 128、单数组 32 项、总 JSON 64 KiB。
### 本地 iOS 宿主集成扩展

本工作区为 `CheryClient` 的初始化增加可选 `beforeSubmit: @Sendable (CommandTicket) throws -> Void`，默认空回调，既有调用不变。回调接收 `accepted=false` 的原始票据，在任何控制 HTTP 请求发出前调用；可用于 Keychain 写前日志。回调抛错会直接终止提交，不发控制。网络响应丢失时 SDK 仍返回同一 seq 的不确定票据；宿主须保留并查询原回执。

DTSP 的 seq 由服务端生成；本地宿主扩展会先回调 platform=1、空 seq 的占位票据，再发送控制。宿主成功受理后持久化真实 seq，失联时保留占位记录且不轮询伪造 seq。

本地 STSP 宿主扩展：SDKauth 完成后、remoteControl 发送前调用 `beforeSubmit`，先保存 platform=2 的空 sendId 占位票据；回调写入失败阻止发送。取得服务端 sendId 后由宿主持久化真实票据。失联时保留占位记录，不伪造回执编号，不自动重发。离线参数编辑器支持平台 2，空调/发动机不要求 NTSP 的时长字段；generic lock 按 lockType 区分锁车与解锁。

### 开发版 STSP 常用控制与能力判断

现有命名控制入口增加 `find_car`、`sunroof`、`charge_start_stop_control`、`steering_wheel_control`，并保留独立 `seat` 控制。参数、类型和限制见[统一映射表](../docs/stsp.md#开发版常用控制)。本版尚未实车验证。能力查询使用 permissions 的原始 STSP funs 结果，纯解析入口与三态语义见[能力视图](../docs/vehicle-capabilities.md#stsp-功能清单与能力视图)；功能列出不等于账号授权、物理硬件或可执行。

新增开发版[26项STSP高级功能](../docs/stsp-features.md)，六端使用相同feature与参数。显式提交复用原STSP鉴权、VIN校验和回执；未进行实车验证。特别注意：charge_limit及关闭预约分支可能切换到即刻充电，charging_flap是充电口盖而非对外放电。

新增开发版[胎压告警与低压电瓶解析](../docs/vehicle-health.md)：四轮压力/温度、协议隔离的告警枚举、三态聚合及可选电瓶字段绑定。当前未确认通用12V云端字段，默认电瓶值保持unknown；不从电压估算百分比，不混用动力电池SOC。原始车况和summary保持不变。


可选无 WebView 验证：见[六端接入及自托管部署](../docs/browserless-captcha.md)。此功能需显式配置；原人工滑块接口继续可用。

## 捷途云端接入（v0.17.1）

新增独立 `JetourAccountClient`，覆盖密码登录、短信发送与短信登录；`JetourSTSPClient`（PHP 为 `JetourStspClient`）可从登录会话构造，提供车辆、车况、权限、场景、控制与执行回执。控制必须显式提供本车 `modelCode`，不会默认套用奇瑞车型。详见[六端接入与调用示例](../docs/jetour-stsp.md)。v0.17.1 默认走 App 加密登录；Java 方式为显式兼容选项。捷途 F26 的实车结果和未确认项目见[验证记录](../docs/jetour-live-validation-20261211.md)。

### v0.17.4 捷途 NTSP 车况

`state/State` 根据当前账号车辆列表的 `platform=0` 自动读取捷途 NTSP 车况，保留原始门锁、门窗等字段。`platform=2` 继续原 STSP 流程。NTSP 权限、场景和车控尚未适配，会明确返回不支持；已有 STSP 车控保持原流程。见[捷途 NTSP 接入与验证边界](../docs/jetour-ntsp.md)。
