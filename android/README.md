# Android / Kotlin 0.17.4

v0.17.4 新增捷途NTSP车控密码验证、完整目录53动作/47路径及原票据回执，包含未实测项，见[捷途NTSP接入与已知问题](../docs/jetour-ntsp.md)。蓝牙钥匙不包含在本公开包中。

新增[捷途 STSP 查询适配](../docs/jetour-stsp.md)，提供当前账号的车辆列表、车况和权限查询。

新增 [STSP平台2车况、权限、常用控制与原始指令实验入口](../docs/stsp.md)，新增控制尚未实车验证。

原生 Android Library，Android 8.0 / API 26+，JDK 17，Kotlin 2.1.20，AGP 8.9.2。无第三方运行时依赖，输出 AAR。

## 构建与接入

安装 Gradle 8.14 和 Android SDK 35，配置 `JAVA_HOME` 与 `ANDROID_HOME`（若设置 ANDROID_SDK_ROOT，必须与之相同）：

```sh
cd android
gradle testReleaseUnitTest assembleRelease
# build/outputs/aar/chery-vehicle-sdk-release.aar
```

可将源码作为 Gradle 子项目 `implementation(project(":chery-sdk"))`，或复制 AAR 到应用的 `libs/` 后 `implementation(files("libs/chery-vehicle-sdk-release.aar"))`。AAR 包含协议配置 assets，Manifest 声明 INTERNET 权限；仅使用 HTTPS。

```kotlin
import io.github.cheryvehiclesdk.*
val client = CheryClient(Config.bundled(context))
// 同步接口：在 Dispatchers.IO / Executor 等后台线程调用，禁止主线程。
client.login(phoneFromUser, passwordFromUser)
val cars = client.vehicles()
val state = client.state(selectedVIN)
val permissions = client.permissions(selectedVIN)
```

```kotlin
// 仅在用户主动要求锁车时下发。
val ticket = client.lock(selectedVIN)
val receipt = client.waitForCommand(ticket)
```

API 与其他版本保持同样语义：`refreshAppToken`、`refreshSDKToken`、`query`、`lock`、`unlock`、`startEngine(minutes,vin)`、`stopEngine`、`controlWindows("open"/"close"/"vent",vin)`、`controlTailgate`、`submitUnverified`、`commandResult`、`waitForCommand`。

解锁、熄火、尾门和 raw 控制必须显式 `allowUnverified=true`。客户端方法串行执行；不要在主线程等待。`JSONObject` 保留协议类型，发动机时长必须正整数，空调时长必须数字字符串。

默认只有内存 session；`exportSession().toJson()` 含 token，交由应用的 Android Keystore 加密存储。`importSession` 做副本恢复，`clearSession` 不会删除应用自行存储的数据。不得日志输出导出的 JSON。

`CheryException.kind == "uncertain"` 或 `"timeout"` 时保留 `ticket`，用 `commandResult` 继续查询，禁止自动重发。可注入 `HTTPTransport` 做离线测试；自定义 HTTP 必须禁止重定向与命令自动重试。

云端 SDK 不实现 BLE 钥匙；[验证边界](../docs/native-sdks.md)。AAR 尚未上传 Maven Central，可用 `gradle publishToMavenLocal` 发布到本机 Maven。

## 验证码登录

0.4.0 新增发送登录短信与验证码登录接口，见 [调用流程、方法名与滑块参数说明](../docs/sms-login.md)。短信只在显式调用时发送；验证码保留为字符串，失败保留原会话，不自动重试。

## 全量 NTSP 车控

0.5.0 补齐 53 个车控任务变体、47 条请求路径。新增统一生成的命名控制入口、嵌套计划参数校验与只在内存保存的 opaque 控制凭证，见 [全部动作和调用示例](../docs/vehicle-controls.md)。本轮只扩展车控，不新增社区/商城/签到。

## DTSP 平台适配

0.6.0 新增车辆 `platform=1` 的车况、权限和六类常用车控；原方法自动分流，无需强改平台。受理票据使用服务端 seq，回执按票据 platform 分流。其他 NTSP 动作在 DTSP 上明确拒绝，详见 [DTSP 参数、验证与限制](../docs/dtsp.md)。

## 智云互联（0.7.0）

新增独立 `ZhiyunClient`，支持短信登录、设备验证、车况与16种车控请求变体。登录态与原奇瑞汽车客户端隔离，控制不自动重试，详情见 [跨端接入和验证范围](../docs/zhiyun.md)。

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

```kotlin
val ticket = client.submitSTSPCommand(vin,
    JSONObject().put("code", "REMOTE_START_UP").put("value", 0))
val result = client.commandResult(ticket)
```

`REMOTE_START_UP` 的值 `0` 是单向整车启动，不能用于关闭车辆；`POWER_ON_OFF` 的值 `1`/`2` 表示上下电。上述操作的真实车辆支持情况需要自行验证。原始指令的 `code` 必填，`value` 为可选 JSON 标量；`extCmd` 必须为指令对象数组，子指令可递归包含 `extCmd` 数组。允许如 `preOutTime` 的额外安全名称标量字段，拒绝覆盖 `userId`、`vin`、`path`；最大深度 8、指令节点 128、单数组 32 项、总 JSON 64 KiB。
### 本仓库应用侧票据保护扩展

`CheryClient` 追加可选参数 `beforeSubmit: ((CommandTicket) -> Unit)?`，兼容已有调用。创建 VIN / seq 后、发送控制 HTTP 前调用；回调收到 `accepted=false` 的原始票据。宿主应同步加密持久化，失败时抛异常以阻止发送。回调不自动重试，回执仍用原 VIN / seq 查询。

### 本地与 iOS 同步修复

Android 本地扩展：DTSP 控制在发送前同样调用 beforeSubmit，空 seq 占位持久化失败就不发送；DTSP 回执 1008 仅在回执接口返回 pending，原有有限等待及禁止重发语义不变。CommandResult 增加可选 message 保留 DTSP codeMsg，reasons 原样保留 codeList。HTTPResponse 可选 headers 用于宿主诊断；NativeHTTPTransport 保留重定向关闭和 POST 固定长度流模式。

刷新令牌接口仅在 HTTP 400 或 HTTP 2xx / 业务 400 且明确失效消息或 OAuth 失效码时转 authentication。其他端点、普通参数 400 和 500 不做此转换。宿主负责清理失效会话，SDK 不删除宿主票据。

### 本项目的 iOS 非组件同步补丁（0.8.1）

宿主继续保留 beforeSubmit 和原票据保护等本地扩展。新增 DTSPWakeupException / DTSPParameterException，用于区分 616 云端唤醒拒绝、DTSP 业务 401 参数错误与 HTTP 401 认证失效；控制提交超时至少 60 秒，空调只继承当前车辆实际返回的 airType。这是本工作区与 iOS 宿主对齐的本地扩展，不声称是上游发行版的新增 API。0.8.1 上游的严格 codeMsg 回执保留逻辑不改写。

### 独立座椅加热与通风

```kotlin
client.controls.seat(JSONObject().put("mSeatHeating", "2"), vin, allowUnverified = true)
client.controls.seat(JSONObject().put("pSeatAiry", "0"), vin, allowUnverified = true)
```

座椅档位使用字符串。前排及第二排为 `0`～`3`，第三排 `thrLeftSeatHeating/Airy`、`thrRightSeatHeating/Airy` 为 `0`～`4`；`0` 表示关闭。至少提供一个座椅字段，空请求或只有 `times` 的请求会拒绝。可选 `times` 必须是正整数。

- NTSP：保留既有 `seatControl` 格式并校验档位。
- DTSP：将 `m/p/bl/bm/brSeatHeating/Airy` 映射到既有 `airState` 座椅加热／通风字段；可选 `times` 映射为 `airTime`。不会补空调开关字段；第三排及未知字段拒绝。
- STSP：加热映射 `SEAT_HEATING` 及五座 `LEFTHEAT/RIGHTHEAT/BACKLEFTHEAT/BACKMIDDLEHEAT/BACKRIGHTHEAT`，单座关闭使用扩展值 `8`；只有五座全部显式为 `0` 时使用父指令 `value=2`、无扩展。前排通风映射 `SEAT_VEN` 和 `LEFTBLOW/RIGHTBLOW`，关闭仍为父指令 `value=1` 加扩展值 `8`。不混发加热与通风，不支持后排通风、第三排或 `times`，这些参数明确拒绝。

这些映射仅经过离线协议测试；是否配备相应座椅功能及实车执行结果仍需验证。

### 开发版 STSP 常用控制与能力判断

现有命名控制入口增加 `find_car`、`sunroof`、`charge_start_stop_control`、`steering_wheel_control`，并保留独立 `seat` 控制。参数、类型和限制见[统一映射表](../docs/stsp.md#开发版常用控制)。本版尚未实车验证。能力查询使用 permissions 的原始 STSP funs 结果，纯解析入口与三态语义见[能力视图](../docs/vehicle-capabilities.md#stsp-功能清单与能力视图)；功能列出不等于账号授权、物理硬件或可执行。

新增开发版[26项STSP高级功能](../docs/stsp-features.md)，六端使用相同feature与参数。显式提交复用原STSP鉴权、VIN校验和回执；未进行实车验证。特别注意：charge_limit及关闭预约分支可能切换到即刻充电，charging_flap是充电口盖而非对外放电。

新增开发版[胎压告警与低压电瓶解析](../docs/vehicle-health.md)：四轮压力/温度、协议隔离的告警枚举、三态聚合及可选电瓶字段绑定。当前未确认通用12V云端字段，默认电瓶值保持unknown；不从电压估算百分比，不混用动力电池SOC。原始车况和summary保持不变。


可选无 WebView 验证：见[六端接入及自托管部署](../docs/browserless-captcha.md)。此功能需显式配置；原人工滑块接口继续可用。

## 捷途云端接入（v0.17.1）

新增独立 `JetourAccountClient`，覆盖密码登录、短信发送与短信登录；`JetourSTSPClient`（PHP 为 `JetourStspClient`）可从登录会话构造，提供车辆、车况、权限、场景、控制与执行回执。控制必须显式提供本车 `modelCode`，不会默认套用奇瑞车型。详见[六端接入与调用示例](../docs/jetour-stsp.md)。v0.17.1 默认走 App 加密登录；Java 方式为显式兼容选项。捷途 F26 的实车结果和未确认项目见[验证记录](../docs/jetour-live-validation-20261211.md)。

### v0.17.4 捷途 NTSP 车况

`state/State` 根据当前账号车辆列表的 `platform=0` 自动读取捷途 NTSP 车况，保留原始门锁、门窗等字段。`platform=2` 继续原 STSP 流程。NTSP 权限、场景和车控尚未适配，会明确返回不支持；已有 STSP 车控保持原流程。见[捷途 NTSP 接入与验证边界](../docs/jetour-ntsp.md)。
