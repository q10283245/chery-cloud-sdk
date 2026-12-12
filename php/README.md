# 奇瑞车辆 PHP SDK 0.17.4

v0.17.4 新增捷途NTSP车控密码验证、完整目录53动作/47路径及原票据回执，包含未实测项，见[捷途NTSP接入与已知问题](../docs/jetour-ntsp.md)。蓝牙钥匙不包含在本公开包中。

新增[捷途 STSP 查询适配](../docs/jetour-stsp.md)，提供当前账号的车辆列表、车况和权限查询。

新增 [STSP平台2车况、权限、常用控制与原始指令实验入口](../docs/stsp.md)，新增控制尚未实车验证。

独立 PHP 8.1+ 封装，依赖 curl、openssl、json 扩展，无第三方 PHP 库。协议来自 chery-prod.apk，支持 NTSP（platform=0）和 [DTSP 子集（platform=1）](../docs/dtsp.md)。非官方 SDK，服务端协议变化可能需要更新。

## 安装与使用

直接 `require '/absolute/path/chery-php-sdk/autoload.php'`。也可将本目录作为 Composer path repository 引入 `q10283245/chery-vehicle-sdk`，使用 Composer 的 classmap 自动加载。

```php
<?php
require '/absolute/path/chery-php-sdk/autoload.php';
use CheryVehicleSDK\{Client, EncryptedFileStore};

$key = base64_decode(getenv('CHERY_SESSION_KEY'), true);
if ($key === false) { throw new RuntimeException('Invalid key'); }
$store = new EncryptedFileStore(__DIR__.'/private/session.bin', $key);
$client = new Client(store: $store);
if (!$client->restore()) {
    $client->login(getenv('CHERY_PHONE'), getenv('CHERY_PASSWORD'));
}
// null VIN 仅适用于账号下恰有一辆车；多车时明确指定 VIN。
$state = $client->state();
print_r($state->summary());
$permissions = $client->permissions();
```

首次使用生成随机 32 字节密钥，例如 `openssl rand -base64 32`，将其标准 Base64 通过 `CHERY_SESSION_KEY` 传入；密钥单独保存到部署秘密管理设施。恢复会话必须使用相同密钥，密码不会写入缓存。默认无 Store 时仅存内存。

设置 `CHERY_SESSION_FILE`、`CHERY_SESSION_KEY`，可选 `CHERY_VIN` 后运行 `php examples/read.php`，可查询车辆数、车况摘要和能力数量。

## 接口

| 方法 | 功能 |
|---|---|
| login / restore / importSession / clearSession | 登录、恢复、导入、清除会话 |
| refreshAppToken / refreshSdkToken | 两层鉴权令牌刷新 |
| vehicles / vehicle | 列出并选择绑定车辆 |
| state / permissions | 车况、能力列表 |
| queryNtsp | 白名单只读接口，额外参数按接口传入 |
| lock | 锁车提交并返回 CommandTicket |
| commandResult / waitForCommand | 查询该序号回执 |
| unlock / submitUnverified | 未实车验证的控制，需显式开启 |

明确需要锁车时调用 `$ticket = $client->lock($vin)`，再调用 `$result = $client->waitForCommand($ticket, 50, 3)`。`accepted` 只表示受理；只有最终 `$result->succeeded()` 才表示匹配序号的成功回执。

`CommandUncertainException` 表示发送结果未知，其 `ticket` 可用于继续查询；SDK 不会自动重发车控。`CommandTimeoutException` 表示未及时拿到最终回执，实际结果可能未知。回执严格匹配 seq，忽略 5A02 状态消息和异步中间成功。

## 数据和限制

- 原始车况在 `$state->values`；`summary()` 返回常用字段；`json_encode($state)` 和 `toArray()` 默认省略 VIN、lat、lon。`toArray(true)` 可保留位置。
- `dataTime()` 是服务端 time；`fetchedAt` 为本地时间。车况可能为历史缓存。
- 门锁 `0=locked / 1=unlocked`，空调 `0=on / 1=off`。
- 此前 Python 版实际锁车已验证成功；PHP 本轮仅只读联网验证。其他控制与参数需按车辆验证，默认关闭；白名单额外只读接口也不保证该车型有数据。
- 支持 NTSP、DTSP 和 STSP 已适配子集。Client 含可变会话，应串行调用。
- 与 Go 版共用 AES-256-GCM 的 CHERYG1 缓存格式；相同文件和 32 字节密钥可互换。Python 加密文件格式不同，Session JSON 兼容，可用 importSession 迁移。
- 保留默认 TLS 校验。不要记录完整请求头、token、会话或车辆位置。

## 验证

运行 `php tests/run.php`，检查固定跨语言加密与签名向量、加密缓存防篡改、车控不重发、异常 Ticket、回执序号和中间状态。发行包不含真实账号或会话。


## 0.2.0 车控封装更新

```php
$ticket = $client->startEngine(minutes: 15);
// $ticket = $client->controlWindows('open'); // open / close / vent
// $ticket = $client->stopEngine(allowUnverified: true);
// $ticket = $client->controlTailgate('open', allowUnverified: true);
$result = $client->waitForCommand($ticket);
print_r([$result->status, $result->reasons]);
```
`BusinessException::$serverMessage` 保留服务端说明；businessCode、operation 保持兼容。默认异常消息不拼接服务端原始说明，避免自动日志泄漏。PHP 调用端建议声明 strict_types=1，避免 PHP 自动强制转换实参。

参数校验发生在发送网络请求之前。发动机时长须为正整数；Python/PHP 默认 15 分钟，该值已在这辆绑定车辆上实测成功，其他车型允许的时长由车辆决定。

通用原始控制入口继续要求显式开启未验证功能，并增加了已确认的协议规则：

| 操作 | 本地校验 |
|---|---|
| 发动机 | controlType 为字符串 0/1，启动时必须携带整数 times |
| 车窗 | controlType 为字符串 0/1/2，对应关闭/开启/通风 |
| 尾门 | controlType 为字符串 0/1 |
| 空调 | airControlType="1" 时需正整数字符串 times |
| 前挡风加热 | frontWindshieldHeat="1" 时需正整数 times |
| 座椅 | 若携带 times，必须为正整数 |
| 天窗 | 必须带 skylightType、controlType 字符串；开度范围未确认，不猜测 |

以上是已观察规则的子集，不代表完整的服务端 schema。空调、座椅、天窗仍使用显式原始接口，不提供未经确认的默认温度、座椅档位或开度。

状态限制与结果处理：

- 本轮只运行模拟测试，没有发送新的车控。此前实测：发动机 times=15 启动成功；车窗开启被车辆拒绝，result=6，reason code=31，errMsg 为“车辆已启动，无法执行”。车窗接口的正确参数已核对，但开启成功、关闭、通风尚未实车验证。
- 此前版本文档中“仅锁车已验证”的表述以此处最新实测记录为准。熄火、尾门等控制仍未经实车验证，专用方法要求显式开启。
- 不根据可能过期的 engineState 全局禁止所有控制，也不自动熄火、解锁或重发。车型是否允许某动作，以该指令的最终回执为准。
- A00079 只是受理，不能当成执行成功。必须匹配原始 seq，等待 success/failed；失败时保留完整 reasons（code/modelId/errMsg）。业务错误发生在受理阶段时，读取错误码及服务端说明。
- App 中存在通用密码输入和发送节流流程，本 SDK 没有宣称完整复刻这些界面逻辑，也不尝试绕过服务端授权。
- Go/PHP 的加密缓存格式未改变；Python 的缓存格式未改变。升级可继续使用原来的缓存。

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

### 开发版 STSP 常用控制与能力判断

现有命名控制入口增加 `find_car`、`sunroof`、`charge_start_stop_control`、`steering_wheel_control`，并保留独立 `seat` 控制。参数、类型和限制见[统一映射表](../docs/stsp.md#开发版常用控制)。本版尚未实车验证。能力查询使用 permissions 的原始 STSP funs 结果，纯解析入口与三态语义见[能力视图](../docs/vehicle-capabilities.md#stsp-功能清单与能力视图)；功能列出不等于账号授权、物理硬件或可执行。

新增开发版[26项STSP高级功能](../docs/stsp-features.md)，六端使用相同feature与参数。显式提交复用原STSP鉴权、VIN校验和回执；未进行实车验证。特别注意：charge_limit及关闭预约分支可能切换到即刻充电，charging_flap是充电口盖而非对外放电。

新增开发版[胎压告警与低压电瓶解析](../docs/vehicle-health.md)：四轮压力/温度、协议隔离的告警枚举、三态聚合及可选电瓶字段绑定。当前未确认通用12V云端字段，默认电瓶值保持unknown；不从电压估算百分比，不混用动力电池SOC。原始车况和summary保持不变。


可选无 WebView 验证：见[六端接入及自托管部署](../docs/browserless-captcha.md)。此功能需显式配置；原人工滑块接口继续可用。

## 捷途云端接入（v0.17.1）

新增独立 `JetourAccountClient`，覆盖密码登录、短信发送与短信登录；`JetourSTSPClient`（PHP 为 `JetourStspClient`）可从登录会话构造，提供车辆、车况、权限、场景、控制与执行回执。控制必须显式提供本车 `modelCode`，不会默认套用奇瑞车型。详见[六端接入与调用示例](../docs/jetour-stsp.md)。v0.17.1 默认走 App 加密登录；Java 方式为显式兼容选项。捷途 F26 的实车结果和未确认项目见[验证记录](../docs/jetour-live-validation-20261211.md)。

### v0.17.4 捷途 NTSP 车况

`state/State` 根据当前账号车辆列表的 `platform=0` 自动读取捷途 NTSP 车况，保留原始门锁、门窗等字段。`platform=2` 继续原 STSP 流程。NTSP 权限、场景和车控尚未适配，会明确返回不支持；已有 STSP 车控保持原流程。见[捷途 NTSP 接入与验证边界](../docs/jetour-ntsp.md)。
