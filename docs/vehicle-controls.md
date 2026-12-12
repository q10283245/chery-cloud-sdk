# 车控接口 / 0.5.0

本轮只扩展车辆控制，不新增社区、商城、积分或签到。现有登录、验证码登录、车辆选择、车况与权限查询保持原用途。

基线为已有 Android 3.7.4 NTSP 实现：**53 个控制任务变体、47 条 POST 路径**。六种 SDK 使用同一份独立编写的 [控制协议清单](../protocol/controls.json)，据此生成命名控制入口；原 `submit_unverified` / `SubmitUnverified` / `submitUnverified` 也接受清单中的全部 action。

这表示请求路径、字段名、序列化类型与调用入口已经封装，不表示本车具有全部硬件或这批新增指令已实车成功。本目录描述车辆 `platform=0` 的 NTSP 合约；`platform=1` 使用[独立 DTSP 子集适配](dtsp.md)，STSP、BLE 任务不会套用 NTSP 请求。

捷途v0.17.4源码现在复用同一目录，通过独立 `JetourSTSPClient.submitNTSPCommand`（Python `submit_ntsp_command`、Go `SubmitNTSPCommand`、PHP `submitNtspCommand`）开放53个动作，包含未实测项；正常鉴权、NTSP凭证与原回执继续保留，见[捷途调用方式](jetour-ntsp.md)。下文 `controls` 示例属于奇瑞 CheryClient，不应直接套到捷途旧STSP入口。

## 调用方式

```python
# 只读查看动作和参数；不发送任何车辆请求。
from chery_vehicle_sdk import control_catalog
catalog = control_catalog()
```

用户明确操作后，按相应 action 调用，例如空调：

```python
ticket = client.controls.air(
    {"airType":"0", "airControlType":"1", "temperature":"24", "times":"15"},
    vin=selected_vin, allow_unverified=True,
)
result = client.wait_for_command(ticket)
```

| SDK | 命名控制入口例子 | 清单 |
|---|---|---|
| Python | `client.controls.air(params, vin=vin, allow_unverified=True)` | `control_catalog()` / `chery-sdk controls` |
| Go | `client.Controls().Air(ctx, vin, params, true)` | `cherysdk.ControlCatalog()` |
| PHP | `$client->controls()->air($params, $vin, true)` | `Client::controlCatalog()` |
| Swift | `try await client.controls.air(params, vin:vin, allowUnverified:true)` | `ControlCatalog.definitions` |
| Kotlin | `client.controls.air(params, vin, true)` | `ControlCatalog.all()` |
| ArkTS | `await client.controls().air(params, vin, true)` | `ControlCatalog.all()` |

Python action 用 snake_case，其余客户端方法用 lowerCamelCase（Go 首字母大写）。所有新命名入口都保留原有实验开关，默认不会提交；旧的锁车、发动机启动、车窗等稳定入口保留。每种语言目录的接入方法不变。

## 参数与回执

- 清单中的 `observed_values` 是当前 App 已观察的取值，不冒充服务端封闭全集。仅对有穷序列化映射的输出集和旧便利方法已声明的模式作范围限制。
- 参数使用**线上的 wire 字段**，不是原 App 构造器的 UI 参数。字符串枚举与 JSON 数字严格区分；例如空调 `times` 为字符串，发动机 `times` 为整数。
- 按原序列化器校验字段名、类型、固定字段、分支组合和嵌套数组；未知字段、缺少构造器必填字段、VIN/seq/clientType 覆盖在发网络请求前拒绝。未证实的值域不猜测，仍由服务端判定。
- 兼容原 SDK 的时长检查：发动机启动、空调开启、前挡加热开启必须给正时长，空调用数字字符串，发动机和前挡用整数；座椅若传 `times` 也必须为正整数。
- `vin`、`seq`、`clientType=1` 由 SDK 统一产生。选车检查仍走绑定车辆列表，未指定 VIN 时必须只有一辆；seq 在当前实例内递增。
- 返回票据只表示 `A00079` 受理。继续用 `commandResult` / `waitForCommand` 查询原票据；只有匹配 VIN/seq 的最终回执能确认结果。控制请求从不自动重发；超时或网络中断保留不确定票据。
- 计划时间、时长、时区、支持档位与硬件能力需要遵守车辆服务端契约。不得将静态字段表当作任意车型可执行的承诺。

特别核对的细节：

- 分窗可只传整数 `lfType`/`rfType`/`lbType`/`rbType`，不强制捏造整窗 `controlType`。
- 一键加热/降温若传 `mainSwitch`，只能与 `duration` 同用；其他联动字段属于另一条原生序列化分支。
- `warm_power` 与 `battery_equal` 的 `value`：开启为 `"1"`，关闭为 **`"2"`**。
- 共用 `/sacs/v1/vc/send/command` 的任务会自动填入固定 `code`；调用方不能借此覆盖成另一条协议指令。
- `eagle_eye_find_car` 的字段为 `"eagleEyeCtrlType "`，末尾是 U+0020；这是原映射的确切键名，不自动去空格。该车型是否支持仍未验证。
- 充电计划的 `timeConsuming` 是 wire 分钟数；不再次乘 60。缺省 `cycleData` 按原映射填空整数数组。
- OTA `planList` 是整数时间戳数组，不是日期字符串；空调预约、出行预约分别采用各自对象结构。
- `sunroof.skylightPosition` 是原映射处理后的字符串值，不能把 UI 的位置档位原样当作线值；原构造器曾对传入 percent 做减一。

## 可选控制凭证

底层另有可选 `x-Rc-Pwd`。各库提供 `set_control_credential` / `SetControlCredential` / `setControlCredential`，仅在当前实例内保存并透传已取得的 opaque 值，不写入 token 缓存。恢复/导入会话、重新登录和清除会话时会清空；令牌正常刷新不清空。

SDK **不推测**这个值是明文 PIN、MD5、RSA 密文或 `/valid` 响应字段，也不会自动把输入 PIN 转换成它。服务端需要该凭证的车型，调用方须按其合法流程取得后设置。凭证只附加到 NTSP 请求，不发往 App/BFF；禁止换行字符且不在错误信息中回显。

## 全部已封装动作

字段后 `*` 表示原 mapper 必填；常量由 SDK 自动加入。`object[]` 与嵌套字段的详细结构见协议 JSON 的 `fields.*.items`。

| Action | 功能 | Wire 参数 |
|---|---|---|
| `air` | 空调及座舱联动 | `airType`:string; `airControlType`:string; `temperature`:string; `times`:string; `mSeatHeating`:string; `pSeatHeating`:string; `mSeatAiry`:string; `pSeatAiry`:string; `airPurControlType`:string; `frontDefrosting`:string; `backDefrosting`:string; `blSeatHeating`:string; `brSeatHeating`:string; `blSeatAiry`:string; `brSeatAiry`:string; `bmSeatHeating`:string; `bmSeatAiry`:string; `uvDisinfection`:string; `rapidHeat`:string; `rapidCold`:string; `highTempSterilize`:string; `airClean`:string; `healthCabin`:string; `airVent`:string; `thrLeftSeatHeating`:string; `thrLeftSeatAiry`:string; `thrRightSeatHeating`:string; `thrRightSeatAiry`:string; `airCirculation`:string; `hvacTempSetpoint`:string |
| `air_appointment_control` | 预约空调 | `plan`:array |
| `appointment_travel` | 预约出行 | `mainSwitcher`:string*; `planList`:array |
| `back_lock_control` | 后门锁 | 仅公共字段 |
| `battery_appointment_control` | 电池保温预约 | `controlType`:string*; `startTime`:integer |
| `battery_equal` | 电池均衡 | `code=batteryEqualization`（固定）; `value`:string* |
| `battery_pack_heat` | 电池包加热 | `switchState`:string*; `startTime`:integer |
| `charge_appoint_control` | 预约充电 | `mainSwitch`:integer*; `chargeAppointPlans`:array |
| `charge_depth_control` | 充电深度 | `depth`:string* |
| `charge_start_stop_control` | 充电启停 | `controlType`:string* |
| `charging_flap_control` | 充电口盖 | `controlType`:string* |
| `charging_gun_control` | 充电枪锁 | `lockType`:string* |
| `cooling_control` | 一键降温 | `mainSwitch`:integer; `duration`:integer; `airType`:integer; `airControlType`:integer; `temperature`:string; `mSeatAiry`:string; `pSeatAiry`:string; `blSeatAiry`:string; `brSeatAiry`:string |
| `eagle_eye` | 鹰眼功能 | `controlType`:string* |
| `eagle_eye_find_car` | 鹰眼寻车 | `eagleEyeCtrlType `:integer |
| `engine` | 发动机启停 | `controlType`:string*; `times`:integer |
| `find_car` | 鸣笛闪灯寻车 | `controlType`:integer* |
| `fridge_door` | 冰箱门 | `controlType`:integer* |
| `front_trunk_control` | 前备厢 | 仅公共字段 |
| `front_windshield` | 前挡风玻璃加热 | `frontWindshieldHeat`:string*; `times`:integer |
| `frunk_control` | 电动前备厢 | `controlType`:integer* |
| `glove_box_control` | 手套箱 | `password`:string* |
| `heating_control` | 一键加热 | `mainSwitch`:integer; `duration`:integer; `airType`:integer; `airControlType`:integer; `temperature`:string; `mSeatHeating`:string; `pSeatHeating`:string; `blSeatHeating`:string; `brSeatHeating`:string; `steerWheelHeatSwitch`:string; `frontWindshieldHeat`:string; `backDefrosting`:string |
| `lion_ota` | 座舱OTA | `otaTaskId`:string*; `controlType`:string*; `reqNo`:string; `time`:integer |
| `lock` | 车门锁 | `lockType`:string* |
| `low_beam_control` | 近光灯 | `controlType`:integer* |
| `ota_upgrade` | OTA升级 | `otaTaskId`:string* |
| `ota_upgrade_plan` | 预约OTA升级 | `otaTaskId`:string*; `planList`:array* |
| `pet_mode` | 宠物模式 | `controlType`:integer*; `temperature`:string* |
| `quick_go_home` | 快速回家 | `code=quickGoHome`（固定）; `value=0`（固定） |
| `rear_window_defrosting` | 后窗除霜 | `controlType`:integer*; `times`:integer |
| `receive_visitors` | 迎宾接待 | `code=receiveVisitors`（固定）; `value=0`（固定） |
| `refrigerator_control` | 冰箱 | `controlType`:string; `temperature`:string; `times`:string; `uvDisinfection`:string |
| `seat` | 座椅加热通风 | `times`:integer; `mSeatHeating`:string; `pSeatHeating`:string; `mSeatAiry`:string; `pSeatAiry`:string; `blSeatHeating`:string; `brSeatHeating`:string; `blSeatAiry`:string; `brSeatAiry`:string; `bmSeatHeating`:string; `bmSeatAiry`:string; `thrLeftSeatHeating`:string; `thrLeftSeatAiry`:string; `thrRightSeatHeating`:string; `thrRightSeatAiry`:string |
| `sentinel_booking` | 预约哨兵 | `controlType`:integer*; `executeTime`:string* |
| `sentinel_mode` | 哨兵模式 | `controlType`:integer* |
| `steering_wheel_control` | 方向盘加热 | `controlType`:string*; `level`:integer; `times`:integer |
| `sun_shade_control` | 遮阳帘 | `controlType`:integer* |
| `sunroof` | 天窗 | `skylightType`:string*; `controlType`:string*; `skylightPosition`:string |
| `supply_power_supply` | 补电 | `code=powerSupply`（固定）; `value=0`（固定） |
| `tailgate` | 尾门 | `controlType`:string* |
| `theft_remind` | 防盗提醒 | `theftAlarmSwitch`:string* |
| `vehicle_inspection` | 车辆检测 | 仅公共字段 |
| `vehicle_location` | 车辆定位刷新 | 仅公共字段 |
| `vehicle_standby` | 立即备车 | `type=3`（固定）; `prepareCarSwitch`:string*; `startTime`:string; `airControlType`:integer; `airType`:integer; `temperature`:string; `frontDefrosting`:integer; `backDefrosting`:integer; `mSeatHeating`:integer; `pSeatHeating`:integer; `mSeatAiry`:integer; `pSeatAiry`:integer; `blSeatAiry`:integer; `brSeatAiry`:integer; `blSeatHeating`:integer; `brSeatHeating`:integer; `steeringWheelControlType`:integer; `steeringWheelLevel`:integer; `code`:string; `batteryWarm`:string |
| `vehicle_standby_reservation` | 预约备车 | `type=1`（固定）; `prepareCarSwitch`:string*; `startTime`:string; `airControlType`:integer; `airType`:integer; `temperature`:string; `frontDefrosting`:integer; `backDefrosting`:integer; `mSeatHeating`:integer; `pSeatHeating`:integer; `mSeatAiry`:integer; `pSeatAiry`:integer; `blSeatAiry`:integer; `brSeatAiry`:integer; `blSeatHeating`:integer; `brSeatHeating`:integer; `steeringWheelControlType`:integer; `steeringWheelLevel`:integer; `code`:string; `batteryWarm`:string; `cycle`:array |
| `vehicle_start_control` | 车辆上电启动 | 仅公共字段 |
| `vehicle_temp_start` | 临时启动 | 仅公共字段 |
| `vehicle_udp_awaken` | 唤醒车辆 | `iccid`:string; `sn`:string |
| `voltage` | 高压电源 | `controlType`:string* |
| `warm_power` | 保持温度 | `code=keepWarm`（固定）; `value`:string* |
| `welcome_light_control` | 迎宾灯 | `controlType`:string*; `mode`:string* |
| `window` | 车窗 | `controlType`:string; `lfType`:integer; `rfType`:integer; `lbType`:integer; `rbType`:integer |

## 未映射任务与验证边界

原 SDK 共查到 70 个真正的 CmdTask 类型；以下 17 个没有 NTSP 映射。它们仅作为边界记录，不生成假装可调用的 NTSP 方法。

| 任务 | 原因 |
|---|---|
| `BleContinueRkeAction` | 需要 BLE 传输及已授权钥匙会话 |
| `BleLeftFrontDoor` | 需要 BLE 传输及已授权钥匙会话 |
| `BleRkeAction` | 需要 BLE 传输及已授权钥匙会话 |
| `BleStopRkeAction` | 需要 BLE 传输及已授权钥匙会话 |
| `BleVehicleStatus` | 需要 BLE 传输及已授权钥匙会话 |
| `BleVehicleStatusEnable` | 需要 BLE 传输及已授权钥匙会话 |
| `BleWakeUp` | 需要 BLE 传输及已授权钥匙会话 |
| `CabOverheatProtectionMode` | 不在检查到的 NTSP 路径映射中，需要独立平台适配 |
| `CampingMode` | 不在检查到的 NTSP 路径映射中，需要独立平台适配 |
| `DefenseMode` | 不在检查到的 NTSP 路径映射中，需要独立平台适配 |
| `DoorControl` | 不在检查到的 NTSP 路径映射中，需要独立平台适配 |
| `FenceSet` | 不在检查到的 NTSP 路径映射中，需要独立平台适配 |
| `GreenCabinAir` | 不在检查到的 NTSP 路径映射中，需要独立平台适配 |
| `NapMode` | 不在检查到的 NTSP 路径映射中，需要独立平台适配 |
| `OpenAirState` | 不在检查到的 NTSP 路径映射中，需要独立平台适配 |
| `Power` | 不在检查到的 NTSP 路径映射中，需要独立平台适配 |
| `SceneInstructCtrl` | 不在检查到的 NTSP 路径映射中，需要独立平台适配 |

本轮验证包括：十一组独立 wire 黄金用例（含保温、电池均衡、鹰眼、备车、充电计划、OTA 、空调、发动机、分窗与一键加热）、字段/枚举/嵌套结构拒绝、固定字段防覆盖、可选凭证范围、受理/回执区分和不重发。所有输入、账号和车辆均为合成数据。未执行真实车辆指令。

协议证据来自 `C0173bfg_b` 路径映射、`C0185bfg_n` 控制 body mapper、各预约 item mapper 及原 DEX 对受理码分支的交叉核对；清单记录相对源名和行号，仓库不分发厂商反编译代码。`required` 是序列化器层面的约束，不冒充完整服务端业务规则。

## 维护

只修改 `protocol/controls.json`，再运行 `python3 tools/generate_controls.py`。CI 通过 `--check` 比对六端生成代码、schema 和测试向量，避免某个客户端漏动作或字段漂移。该生成器不进行网络请求。
