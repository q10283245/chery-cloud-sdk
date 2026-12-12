# DTSP 行程记录

新增三个只读查询，当前仅支持奇瑞 DTSP（platform=1）。不自动开启行程或位置记录、不删除记录。车辆必须来自当前登录账号的车辆列表；多车时传入明确 VIN，省略 VIN 只在唯一车辆时可用。服务端拒绝会原样抛出错误，不回退到其他协议或账号。

| 查询 | Python | Go | Swift / PHP / Kotlin / ArkTS |
|---|---|---|---|
| 记录设置 | trip_record_state | TripRecordState | tripRecordState |
| 最近行程摘要 | last_trip | LastTrip | lastTrip |
| 最近行程详情 | last_trip_detail | LastTripDetail | lastTripDetail |

三个 DTSP 路由分别为 `/cheryAppData/vehicleTripRecord/switchData`、`lastTime`、`lastTimeDetailed`。都传 VIN，只有 switchData 的请求体另传当前登录态的 dtspUserId，调用方不能覆盖这个身份。查询均使用现有 DTSP 签名及登录态。

返回服务端原始 JSON，不虚构统一单位或坐标系。空数据保持服务端原值。摘要已观察字段：consumeTime、distance、consumeTimeSum、distanceSum。详情已观察字段：startTime、endTime、distance、mileage、points（lon/lat）。轨迹及起止时间属于敏感数据，调用方应按产品需求保存和展示，库不自动记录响应。

```python
settings = client.trip_record_state(vin)
summary = client.last_trip(vin)
detail = client.last_trip_detail(vin)
points = detail.get('points', []) if isinstance(detail, dict) else []
```

Swift：`try await client.lastTripDetail(vin: selectedVIN)`；Go：`client.LastTripDetail(ctx, selectedVIN)`；PHP：`$client->lastTripDetail($vin)`；Kotlin：`client.lastTripDetail(vin)`；ArkTS：`await client.lastTripDetail(vin)`。各端其他两个方法同表。同步 SDK 请在后台执行网络调用。

本轮已用正常账号和绑定 DTSP 车辆验证三个新 Python 公共方法，详情取得64个坐标点。其余五端用合成响应验证路径、请求体和返回透传；不表示已在所有车型验证。Go 已另补单日查询，见下节；历史分页及智云行程尚未封装，现有 NTSP 底层查询入口保留。

## 行程角色权限

六端 `vehicleProfile`（Python `vehicle_profile`）新增三个三态字段：

| 字段 | 奇瑞权限ID | 原App名称 |
|---|---|---|
| trip_view_authorized | 105 | myTrip，行程入口 |
| trip_management_authorized | 40301 | carManagerTripRecord，车辆管理行程记录 |
| trip_settings_authorized | 40704 | settingTripRecord，记录设置 |

将同一账号、同一VIN的 `permissions(vin)` 结果传给 profile。明确出现且唯一的对应ID返回true；已识别的旧式权限列表（platform=0或207家族明确出现）有效且非空但缺少该ID时返回false；空列表、缺失、重复目标、未确认的列表结构保留null。DTSP使用另一套映射时，不根据缺失ID推断拒绝。智云未验证这些ID的含义，三个字段均返回null。

这些值表示原App角色功能授权，不是记录开关，也不证明有历史数据或本次调用一定成功。switchState、positionSwitchState仍通过tripRecordState读取。不要因为null隐藏所有行程功能；允许只读查询并处理服务器拒绝。

本轮已观察到DTSP车辆行程接口成功、权限接口却返回空列表，因此这类情况三项均为null，不会因查询成功自动改为true。字段没有根据车主/授权账号身份猜值，也不会自动禁止或执行查询。

## 油耗与油量

原始车况已经透传 `averageFuel`（平均油耗）和 `oilSurplus`（剩余油量百分比）。它们不是同一指标，不能互相替代。油耗尚无统一的单独对象或 summary 字段，也没有每次行程耗油量的计算。缺失字段保持缺失，不当成0，不根据累计距离猜测油耗。

Python：`client.state(vin).values.get('averageFuel')`；Swift：`try await client.state(vin: vin)` 返回 JSON 的 averageFuel；Go：`state.Values["averageFuel"]`；PHP：`$state->values['averageFuel'] ?? null`；Kotlin：车况 JSONObject 的 opt("averageFuel")；ArkTS：原始车况对象的 averageFuel。

本轮该 DTSP 车辆实际返回 averageFuel字符串8.6、oilSurplus字符串14。SDK保留原值，本次未验证油耗单位或针对各车型做数值转换。智云仍通过原始 vehicleState 返回字段；既有 normalizeZhiyunState 不新增油耗字段。

## Go 单日查询与记录开关

Go 新增两个显式方法，仅用于当前账号车辆列表内的 DTSP 车辆（platform=1）：

```go
day, err := client.OneDayTrips(ctx, selectedVIN, "2026-12-12")
// 只在用户明确操作时调用：1 开启记录，0 关闭记录。
result, err := client.SwitchOperate(ctx, selectedVIN, 1)
```

`OneDayTrips` 调用 `/cheryAppData/vehicleTripRecord/oneDay`，请求体为所选 VIN 与 `searchDate`。日期必须是有效的 `yyyy-MM-dd`；不完整日期或不存在的日期在联网前报错。

`SwitchOperate` 是主动写操作，调用 `/cheryAppData/vehicleTripRecord/switchOperate`，传入 VIN、当前登录态的 `dtspUserId` 和整数 `switchState`（仅 0/1）。它不是权限查询；只读方法不会隐式调用它，也不会自动开启记录或位置开关。服务端错误原样返回，响应丢失时不自动重发，应先读取 `TripRecordState` 核对状态。

两个方法返回服务端原始 JSON，不推断轨迹单位、坐标系或是否已经保存历史记录。本次通过离线合成 transport 校验正常请求、日期与开关非法输入、身份和单次发送；尚未以真实账号验收这两个新增路由。其他五端未新增同名方法。
