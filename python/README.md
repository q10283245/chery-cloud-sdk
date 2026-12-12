# Chery Vehicle SDK · Python

v0.17.4 新增捷途NTSP车控密码验证、完整目录53动作/47路径及原票据回执，包含未实测项，见[捷途NTSP接入与已知问题](../docs/jetour-ntsp.md)。蓝牙钥匙不包含在本公开包中。

基于奇瑞 Android App **3.7.4** 实现和本次实车验证整理的独立客户端，支持 **NTSP（platform=0）** 和 [DTSP（platform=1）子集](../docs/dtsp.md)。提供 Python API 和 `chery-sdk` 命令行入口。

安装后不需要 APK、REA、JADX、反编译目录、模拟器或之前的本地网页。支持 Python 3.10+，网络依赖为 requests、cryptography。

## 安装

也可从本目录安装：

```bash
python3 -m pip install .
chery-sdk --help
```

## 快速开始：macOS

```bash
# 手机号交互输入，密码隐藏输入；登录成功缓存 token，不保存密码
chery-sdk login

# 以下命令恢复本工具的钥匙串缓存
chery-sdk vehicles
chery-sdk state
chery-sdk permissions
```

当前有多辆绑定车时，必须通过 `--vin` 明确选择；只有一辆车时可以省略。`vehicles` 默认仅显示 VIN 后四位。`state` 默认不输出 VIN/经纬度，保留车况数据时间。

已有本次校验页面建立的钥匙串缓存，可以迁移一次，避免再次登录：

```bash
chery-sdk import-validation-cache /原校验目录的绝对路径/chery-validation
```

迁移不读取账号密码，不修改或删除旧钥匙串项目。之后独立 SDK 使用自己的钥匙串服务 `local.chery.vehicle.sdk.v1`。

## 锁车与结果查询

以下命令会实际发送**一次锁车请求**：

```bash
chery-sdk lock --wait
```

`accepted=true` 只代表提交已受理。最终 `execution.status=success` 才表示收到了与本次 seq 匹配的成功回执。`failed` 表示失败回执。

CLI 会输出本次 `seq`，它包含车辆 VIN，可用于后续单独查询：

```bash
chery-sdk result --vin 车辆VIN --seq 上次返回的完整seq
```

命令 POST 不自动重发。网络中断时抛 `CommandUncertain`，保留 ticket/seq；等待超过时限抛 `CommandTimeout`。两者都不能推定车辆未执行，可用原 ticket 继续查结果。

## Python API

```python
from chery_vehicle_sdk import CheryClient, MacOSKeychainStore

with CheryClient(store=MacOSKeychainStore()) as client:
    if not client.restore():
        import getpass
        client.login(input("手机号：").strip(), getpass.getpass("密码："))

    cars = client.vehicles()        # 完整车辆元数据，包含本人车辆 VIN
    state = client.state()         # 唯一车辆；也可 state(vin="...")
    print(state.summary())         # 门锁/发动机/空调、油量、里程、数据时间
    print(state.to_dict())         # 原始状态，不含 VIN/位置
    # state.values 是完整响应，state.to_dict(include_location=True) 可显式包含经纬度
```

显式锁车调用：

```python
from chery_vehicle_sdk import CommandUncertain, CommandTimeout

# client 是已登录/恢复的 CheryClient
try:
    ticket = client.lock()                 # 实际提交一次
    result = client.wait_for_command(ticket, timeout=50)
    print(result.status)                  # success 或 failed
except (CommandUncertain, CommandTimeout) as error:
    ticket = error.ticket                 # 不要自动重发 client.lock()
    print(client.command_result(ticket))  # 只查原请求
```

`CommandTicket.vin`、`.seq` 和 `.action` 可由调用方保管，以便跨进程构造 `CommandTicket(vin, seq, action)` 继续查询。其默认 repr 不显示内容。

## API 范围

| API | 用途 | 验证情况 |
|---|---|---|
| `login(phone, password)` | 密码登录并缓存 App 登录态 | 原型已联网验证；封装版通过模拟响应测试 |
| `restore()` / `clear_session()` | 从存储恢复/清除本工具登录态 | 钥匙串跨进程恢复已验证 |
| `refresh_app_token()` | App refresh token 换取新 token | 模拟响应测试；尚未验证真实过期账号 |
| `refresh_sdk_token()` | 通过 BFF 换 SDK token | 原型已联网验证 |
| `vehicles()` / `vehicle(vin=None)` | 本账号绑定车辆及选择 | 封装版只读联网验证 |
| `state(vin=None)` | 云端车况、数据时间和摘要 | 封装版只读联网验证 |
| `permissions(vin=None)` | 车辆能力/菜单查询 | 封装版只读联网验证；菜单不证明全部硬件支持 |
| `lock(vin=None)` | 提交一次锁车 | 同协议原型已实车验证；本次打包不再发送车控 |
| `command_result(ticket)` | 查询精确匹配 seq 的执行回执 | 原型实测＋封装版匹配/失败/中间态测试 |
| `wait_for_command(ticket)` | 轮询到最终结果或超时 | 封装版模拟响应测试 |
| `unlock(..., allow_unverified=True)` | 解锁接口 | 未实车测试，默认拒绝调用 |
| `query_ntsp(path, params, vin=...)` | 允许清单内的只读底层请求 | 除 state/permissions 外参数契约未逐项验证 |
| `submit_unverified(action, params, allow_unverified=True)` | 已恢复的其他命令封装 | 未实车验证，需显式启用并提供协议参数 |

未验证命令支持名：`find_car`、`air`、`window`、`sunroof`、`tailgate`、`engine`、`seat`、`front_windshield`。这些底层方法不代替车型能力/参数校验，不提供猜测的温度、开关等默认值。

STSP自0.10.1提供[车况、功能清单、常用控制与原始实验指令入口](../docs/stsp.md)。整车单向启动、发动机启停和上下电必须区分；不虚构整车关闭映射。蓝牙/数字钥匙、MQTT、授权增删和车控 PIN 管理不在本Python客户端适配范围。DTSP只支持[已列明的车况、权限与控制子集](../docs/dtsp.md)，其他动作明确拒绝。

## 缓存与跨平台

Python API 默认 `MemoryStore`，不会自动持久化。macOS 可显式使用 `MacOSKeychainStore`。手机号、设备标识和令牌一起保存到所选会话存储，账号密码不进入存储。

其他平台可使用带认证加密的会话文件：

```python
import getpass
from chery_vehicle_sdk import CheryClient, EncryptedFileStore
store = EncryptedFileStore("./account.session", getpass.getpass("缓存加密口令："))
client = CheryClient(store=store)
```

CLI 对应：

```bash
chery-sdk --cache-file ./account.session login
chery-sdk --cache-file ./account.session state
```

口令交互输入，缓存使用 Scrypt 派生密钥、Fernet 认证加密及原子替换；不写入明文 token。`clear-cache` 只删除本工具的本地会话，不撤销服务端 token。

包内含 APK 3.7.4 的协议公共参数，**不含你的账号、密码、token、VIN 或车辆快照**。服务端或 App 协议变化时可用 `Config` / `--config` 替换默认配置。

SDK 不输出请求 URL、认证头和业务请求日志；CLI 不输出 token。车况是云端快照，必须查看 `data_time`，不能把接口读取成功等同于实时车端刷新。

## 错误处理

- `AuthenticationError`：无登录态、HTTP/App 401 等。
- `BusinessError`：服务端业务码，不回显认证信息。
- `ProtocolError`：响应格式/VIN不匹配。
- `TransportError`：网络/HTTP失败。
- `CommandUncertain` / `CommandTimeout`：保留原 ticket，不能据此自动重复车控。
- `UnsupportedFeature`：未实现的平台或未显式启用的试验接口。

App 列表读取遇 401 可刷新一次；SDK token 过期时通过 BFF 重新换取。原生业务码失效时可显式调用 `refresh_sdk_token()`，不会为了刷新而自动重发已提交的控制指令。SDK refresh token 会保存，但本版本不声称已实现其独立刷新端点。

一个 client 按同步顺序使用；多个并发工作线程请分别创建 client。

## 测试

```bash
python3 -m unittest discover -s tests -v
```

测试使用虚拟凭据和模拟 HTTP，覆盖 VIN/平台限制、签名封装、命令不重试、请求编号匹配、中间/失败回执、缓存加密和刷新处理。测试不会调用真实车控。


## 0.2.0 车控封装更新

```python
# 显式调用才会发送指令；以下是互相独立的用法示例。
ticket = client.start_engine(minutes=15)
# ticket = client.control_windows("open")  # open / close / vent
# ticket = client.stop_engine(allow_unverified=True)
# ticket = client.control_tailgate("open", allow_unverified=True)
result = client.wait_for_command(ticket)
print(result.status, result.reasons)
```
业务异常的 `server_message` 保留服务端说明；`code`、`operation` 保持兼容。异常默认字符串不含服务端原始说明，避免自动日志泄漏。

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
