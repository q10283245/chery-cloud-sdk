# HarmonyOS NEXT / ArkTS 0.17.4

v0.17.4 新增捷途NTSP车控密码验证、完整目录53动作/47路径及原票据回执，包含未实测项，见[捷途NTSP接入与已知问题](../docs/jetour-ntsp.md)。蓝牙钥匙不包含在本公开包中。

新增[捷途 STSP 查询适配](../docs/jetour-stsp.md)，提供当前账号的车辆列表、车况和权限查询。

Stage 模型原生 HAR；CryptoArchitectureKit + NetworkKit，不经过个人服务器。

当前最低版本 **HarmonyOS API 23 / 6.1.0**，目标 API 24 / 6.1.1。原因是默认 HTTP 传输使用 API 23 的 `maxRedirects: 0` 禁止鉴权请求重定向，不会在旧系统静默退化。旧版 HarmonyOS 的安卓兼容层可使用安卓库；本包是纯鸿蒙 ArkTS。

## 构建与集成

用 DevEco Studio 打开 `harmony/`，安装匹配 SDK，执行 HAR 构建；或使用 DevEco 自带的 `hvigorw`：

```sh
hvigorw --mode module -p module=chery@default -p product=default -p buildMode=release assembleHar --no-daemon
# chery/build/default/outputs/default/chery.har
```

将 `chery.har` 放到应用 `libs/`，在应用模块 `oh-package.json5` dependencies 添加：

```json
{"@q10283245/chery-vehicle-sdk":"file:./libs/chery.har"}
```

应用 Manifest 需声明 `ohos.permission.INTERNET`。协议配置已包含在 HAR 的 rawfile 资源中：

```typescript
import { CheryClient, Config } from '@q10283245/chery-vehicle-sdk';
import { util } from '@kit.ArkTS';
// context 为调用方 UIAbilityContext，不由 SDK 隐式访问。
const bytes = await context.resourceManager.getRawFileContent('chery_protocol_defaults.json');
const config = Config.fromJson(new util.TextDecoder().decodeWithStream(bytes));
const client = new CheryClient(config);
await client.login(phoneFromUser, passwordFromUser);
const cars = await client.vehicles();
const state = await client.state(selectedVIN);
const permissions = await client.permissions(selectedVIN);
```

所有网络 API 返回 Promise；重叠顶层操作抛 `CheryError.kind == 'busy'`，应顺序 await。其他接口：`refreshAppToken`、`refreshSDKToken`、`query`、`lock`、`unlock`、`startEngine`、`stopEngine`、`controlWindows`、`controlTailgate`、`submitUnverified`、`commandResult`、`waitForCommand`。

解锁、熄火、尾门、raw 控制需显式 `allowUnverified=true`；锁车等操作只能由应用在用户确认后主动调用。`CommandTicket.accepted` 只代表受理，需查询回执。`uncertain` / `timeout` 保留异常上的 ticket，继续查询，禁止自动重发。

默认内存会话。`exportSession().toJson()` 含 token，应用负责使用 HUKS 等设备安全能力保护持久化数据；`clearSession()` 仅清内存。不要打印会话 JSON。无 BLE 认证实现。

## 离线测试

```sh
cd tests
npm install
npm test
```

测试执行转译后的实际 `.ets` 代码，平台加密/HTTP 由 Node 适配器模拟；这是客户端协议契约测试，**不等于鸿蒙原生加密和真机网络验证**。HAR 另经真实 ArkTS 编译器构建。[完整验证边界](../docs/native-sdks.md)。未发布 OHPM 公共包。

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

## STSP 平台 2

`state()` and `permissions()` use independent STSP transport for platform 2. Existing Config loading remains compatible. Missing STSP configuration raises unsupported (stspConfigurationRequired). See command mappings below.

```typescript
import { StspConfig } from '@q10283245/chery-vehicle-sdk';
const stspBytes = await context.resourceManager.getRawFileContent('chery_stsp_defaults.json');
const stsp = StspConfig.fromJson(new util.TextDecoder().decodeWithStream(stspBytes));
const client = new CheryClient(config, undefined, 20000, undefined, stsp);
```

STSP SDKauth 材料仅缓存在当前 client 内存中，绑定 SDK token、stspUserId 和 device_id；不导出至 Session。SDK token 或身份变化后重新认证。状态必须匹配 VIN，位置字段统一为 lat/lon，soc 和 electricEnduranceMileage 增加现有能量字段别名。原生加密使用 RSA2048 PKCS1、AES128 ECB PKCS7；服务端 RSA 响应以公钥原始模幂恢复，并严格校验 PKCS1 type 1 padding。模拟合同测试不证明真机加密提供方的实际运行能力。

STSP 门锁与尾门状态按平台枚举转换为公共字段；未知值为 `0xFFFF`。`acquisitionTime` 毫秒值原样保留，车况可能是历史快照，接口成功不代表车辆刚刚在线。

STSP 控制为有限适配，待用户实车验证：锁车使用 Fortification，空调使用 AutoAirConditioner，固定 modelCode=KX65EV、pcode 为空。空调仅接受 airType=0、airControlType=0/1、temperature 和 times；开启温度映射主副驾。`times` 不映射 STSP，不控制开启时长。座椅、净化等附加参数拒绝。提交返回平台 2 ticket（seq 为 sendId）；必须按该 ticket 查询回执。仅 CMD_SUCCEED/CMD_START_SUCCEED 为成功，CMD_PROCESSING 等待，其余失败并保留 failedReason。提交响应不明确抛 uncertain，不自动重发。

### STSP experimental command expansion

Platform 2 maps lock/unlock, engine start/stop, tailgate open/close, window open/close/vent, and air on/off. All newly mapped operations remain untested on a real vehicle. Existing allowUnverified requirements still apply. Engine/air times do not set STSP duration. No NTSP fallback is used.

```typescript
const ticket = await client.stspCommand(selectedVIN, {
  code: 'BATTERY_BAG_HEAT', value: 1, preOutTime: '08:00'
});
const result = await client.waitForCommand(ticket);
```

`stspCommand(vin, command, modelCode = 'KX65EV', pcode = '')` is explicitly experimental and only accepts a selected platform-2 vehicle. The code is required; value and additional safely named fields must be finite scalar values. extCmd is a bounded recursive object array (depth 4, 32 children per array, 128 total nodes, serialized size 16 KiB). userId/vin/path overrides are rejected. It uses the same platform-2 tickets, sendId matching, failedReason and uncertain handling, without retries.

`REMOTE_START_UP` value 0 means start only. `POWER_ON_OFF` values 1/2 mean power on/off; this is not a general vehicle shutdown command. Arbitrary commands and the new mappings have not been live tested.
## 宿主 App 票据保护扩展

本地集成增加可选的第 4 个构造参数 `beforeSubmit: (ticket: CommandTicket) => void`（同时兼容上游第 4 参数传 StspConfig；使用回调时 STSP 配置放第 5 参数）。宿主在此同步持久化原 VIN / seq；抛错会停止控制请求。默认不传时行为不变。回调在控制发送前执行，此时票据不表示车辆执行成功。宿主必须在响应丢失和重启后保留票据，只查询原回执，不重发控制。

### 独立座椅加热与通风

```typescript
await client.controls().seat({ mSeatHeating: '2' }, vin, true);
await client.controls().seat({ pSeatAiry: '0' }, vin, true);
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
