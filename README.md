# Chery Cloud SDK / 奇瑞云端车辆 SDK

面向奇瑞汽车、智云互联、奇瑞 QQ 和捷途 的非官方云端协议 SDK，提供 **Python、Go、PHP、Swift、Kotlin、ArkTS 六端实现**。当前公开版为 **v0.17.4**。

本版新增捷途 NTSP 正常车控密码验证、内存凭证、固定三项控制与完整目录调用：六端覆盖53个动作、47条路径，包含未实测功能。原STSP调用保持兼容。使用方式见[捷途NTSP接入](docs/jetour-ntsp.md)，验证范围与停机A08980、电源语义等已知问题见[v0.17.4说明](docs/release-v0.17.4.md)。

众人拾柴火焰高。欢迎一起补协议、修问题、完善文档。如果这个项目对你有帮助，欢迎点个 **⭐ Star**，让更多有需要的人找到它。

## 公开范围

这里公开登录鉴权、验证码处理、车辆发现、车况查询、权限与车型能力、云端车控及相关协议说明。覆盖 NTSP、DTSP、STSP、智云互联、奇瑞 QQ 和捷途；具体接口、账号角色和车型差异以各协议文档为准。

**蓝牙钥匙不在本仓库公开范围内**：不包含钥匙签发、设备注册、钥匙领取、配对算法、近场认证、蓝牙连接实现、实验 App 或历史材料。云端返回的“是否具备蓝牙钥匙”能力字段仅用于描述车辆配置，不提供钥匙实现。

本仓库采用独立、干净的 Git 历史，不包含私有开发仓库的提交、分支、标签和发布附件，也不包含完整手机／手表 App、原厂软件、反编译产物、个人登录态或实车数据。

## 功能与协议文档

| 功能 | 说明 |
| --- | --- |
| 登录与验证码 | 密码／短信登录、图片验证码、滑块交互及协议适配，见[短信登录](docs/sms-login.md)、[滑块验证码](docs/slider-captcha.md)、[纯协议验证码](docs/browserless-captcha.md) |
| 车辆与权限 | 车辆列表、账号角色、控制权限及车型功能证据，见[权限与车型能力](docs/vehicle-capabilities.md) |
| 车辆状态 | 油量、电量、续航、里程、门窗等原始与规范字段，见[车辆状态 JSON 中文对照](docs/vehicle-state-fields-zh.md) |
| 胎压与电瓶 | 胎压、胎温、告警、12V 电瓶状态，见[车辆健康状态](docs/vehicle-health.md) |
| 云端车控 | 门锁、车窗、空调、发动机、寻车；座椅、天窗、尾门及充电等按协议与车型能力区分，见[控制目录](docs/vehicle-controls.md)、[STSP 常用控制](docs/stsp.md)、[STSP 高级功能](docs/stsp-features.md) |
| 执行回执 | 区分已受理、执行中、成功、失败与结果未知，保留服务端错误说明，见[回执错误说明](docs/control-result-messages.md) |
| 智云互联 | 独立登录态、设备验证、车况、控制和规范返回，见[智云接入](docs/zhiyun.md)、[智云返回规范](docs/zhiyun-responses.md) |
| 奇瑞 QQ | 登录、车主车辆发现、显式 VIN、控制和预约充电，见[QQ 登录](docs/qq-login.md)、[车辆发现](docs/qq-vehicles.md)、[车控](docs/qq-controls.md)、[充电](docs/qq-charging.md) |
| 捷途 | SDK 会话、绑定与分享车辆列表、车况与权限查询，见[捷途 STSP 接入](docs/jetour-stsp.md) |
| 捷途 | STSP既有控制、NTSP车况/密码验证/完整目录53动作及回执，见[NTSP接入](docs/jetour-ntsp.md)、[STSP接入](docs/jetour-stsp.md) |
| 行程与能耗 | DTSP 最近行程、记录设置、油耗字段和混动电量，见[行程与油耗](docs/trip-records.md)、[电量与续航](docs/vehicle-energy.md) |

部分功能只有静态分析或离线测试，尚未完成对应车型实测。函数存在不代表车辆具备该硬件，权限未知也不等于没有权限。服务端接口和风控可能变化，欢迎提交脱敏问题和修复。

## 六端接入

| 目录 | 用途 |
| --- | --- |
| [python](python/) | Python 3.10+ 客户端、CLI、macOS 钥匙串／加密缓存 |
| [go](go/) | Go 客户端、可注入 HTTP transport、加密缓存 |
| [php](php/) | PHP 8.1+，依赖 curl、json、openssl |
| [apple](apple/) | Swift Package，支持 iOS、watchOS、macOS |
| [android](android/) | Kotlin Android Library / AAR |
| [harmony](harmony/) | ArkTS HarmonyOS NEXT / HAR 源码 |
| [services/captcha](services/captcha/) | 可选验证码协议辅助服务与容器示例 |
| [protocol](protocol/) | 共享协议配置、控制目录和合成契约向量 |

```bash
git clone https://github.com/q10283245/chery-cloud-sdk.git
cd chery-cloud-sdk
python3 -m pip install ./python
chery-sdk --help
```

Python 的显式登录和只读查询：

```bash
chery-sdk sms-send
chery-sdk login-sms
chery-sdk vehicles
chery-sdk state
chery-sdk permissions
```

密码登录使用 `chery-sdk login`。多车账号需要明确选择车辆。验证码步骤需要按实际服务端要求完成；示例不会自动发送车控。

Go 模块为 `github.com/q10283245/chery-cloud-sdk/go`，可使用 `go get github.com/q10283245/chery-cloud-sdk/go@v0.17.0`。Swift Package 的产品名保持 `CheryVehicleSDK`。其余端的包名、构建与示例见各自 README 和[原生 SDK 说明](docs/native-sdks.md)。目前以源码分发，不宣称已发布到 PyPI、Packagist、Maven Central 或 OHPM。

## 使用与授权边界

- 本项目与奇瑞官方无隶属关系，只用于本人拥有或已合法获授权的账号和车辆。
- `accepted` 只表示受理，应使用原请求的 ticket／seq 查询最终回执。超时或网络结果不确定时不要盲目重发命令。
- 车况通常是带时间戳的云端快照，接口成功不代表车辆刚刚刷新。
- 发动机、门锁、车窗、空调等控制会真实影响车辆，调用者应按实际环境和车辆能力选择操作。
- MIT 仅覆盖我们有权许可的独立实现和说明，**不授予奇瑞接口、数据、商标或原厂软件的任何权利，也不代表取得奇瑞的商业使用授权**。具体用途是否被服务方允许，需要另行核对其规则和相应授权。

互操作所需的固定协议参数会随源码提供。它们不是个人账号凭据或车辆密钥，不能替代登录和车辆授权。不要在 Issue、PR、截图或日志中公开密码、token、完整 VIN、设备标识、位置、密钥和真实服务端响应，见[隐私与问题反馈](SECURITY.md)。

## 一起完善

我们希望这份 SDK 能帮助大家学习、适配自己的车辆，也希望改进能回到社区。**请不要把原项目或简单改名后的版本包装倒卖，不要把免费源码说成官方收费服务。**

这是社区倡议，不会在 MIT 之外增加商用或再分发限制。Star、PR、文档修正和脱敏的车型验证反馈都很欢迎，任何一项都不是获取功能的条件。

提交问题请说明 SDK 版本、语言、协议、脱敏错误码、预期与实际结果。提交修复请附合成测试，并注明静态分析、离线验证和实车验证各自的范围，详见[贡献说明](CONTRIBUTING.md)。

## 离线验证

```bash
python3 tools/check_release.py
(cd python && python3 -m unittest discover -s tests -v)
(cd go && go test ./... && go vet ./...)
(cd php && php tests/run.php)
swift test
(cd android && gradle testReleaseUnitTest assembleRelease)
(cd harmony/tests && npm ci --ignore-scripts && npm test)
```

测试使用合成数据和模拟 HTTP，不需要真实账号，不执行车辆操作。CI 同样不配置车辆凭据。历史验证及本版结果见[验证记录](docs/validation.md)。

## 自愿赞赏

如果愿意，也可以支持后续协议适配和测试维护。赞赏完全自愿，不解锁功能，不代表购买服务或车型兼容承诺。

<a href="assets/sponsor/wechat.jpg"><img src="assets/sponsor/wechat.jpg" width="230" alt="微信自愿赞赏"></a>
<a href="assets/sponsor/alipay.jpg"><img src="assets/sponsor/alipay.jpg" width="230" alt="支付宝自愿赞赏"></a>

## License

[MIT](LICENSE)。允许使用、修改、分发及商业使用，按许可证保留版权和许可声明。第三方依赖遵守各自许可证；该许可不替代服务方对接口访问和使用的授权。
