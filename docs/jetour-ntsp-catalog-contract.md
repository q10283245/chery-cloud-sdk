# 捷途 NTSP 完整目录调用契约

v0.17.4增加六端 `submit_ntsp_command` / `SubmitNTSPCommand` / `submitNtspCommand` / `submitNTSPCommand`。签名为选定VIN、目录action、params、可选beforeSubmit。Python关键字回调、Go显式ctx与回调，其余依各端惯例。原来仅三项的submitNTSPControl接口、固定参数与调用签名保持兼容，不把STSP submitControl自动改为NTSP。

1. 新入口开放现有 `ControlCatalog` 的53个动作/47条路径，复用同一目录、类型/必填/分支/固定字段及既有NTSP语义校验，不复制猜测参数目录。没有实测不是本地拒绝原因；未知action/URL、VIN/seq/clientType覆盖、非法参数仍在联网前拒绝。不接受任意HTTP路径。
2. 正常选车、SDK鉴权、NTSP密码验证、凭证有效期/单次消费、换会话失效逻辑不变。只接受当前账号列表内platform=0车辆；不能把STSP凭证换成jtwToken。只有真正控制POST附x-Rc-Pwd。
3. 新旧方法共用发送实现和pending ticket。ticket仍为platform=0、action='jetour-ntsp:'+目录action。回执验证接受旧三项以及已知目录action；不能为了查回执要求重建原始控制参数，也不接受未知ticket动作。VIN/seq匹配、A00079仅受理、5为intermediate、超时/丢包不重发、beforeSubmit失败或修改session/credential后不发送均保留。
4. 新入口对每项只发送一次，不自动唤醒、不补车型、不探测参数、不从engine失败改走voltage、不跨账号/协议回退、不自动发反向动作。原始A08980等业务拒绝原样返回。
5. engine表示发动机控制，voltage表示高压/整车电源控制，路径和票据action分别保留，不把电源0/1推断成未确认的开/关按钮。不会由动力类型自动选择一个动作。本轮不发实车控制。

目录来源为既有奇瑞NTSP原生任务序列化，只有部分动作有捷途实车/原厂HAR证据，因此53项表示可调用封装，不是每辆捷途的硬件、账号权限或实测成功清单。原厂捷途HAR已观察voltage、air和window请求获受理，但电源枚举方向/最终回执对应关系尚未确认。发动机停机曾获A08980，应保留错误而非规避。

共享 `jetour_ntsp_vectors.json` 保留原controls三项，新增catalog_controls（53项最小合法合成参数）及catalog_extra_cases（8项发动机/电源/空调/窗/座椅样例），供各端实际mock HTTP测试。不引入个人资料、真实日志、凭证或蓝牙实现。六端测试覆盖所有目录路径、body和普通签名、旧方法回归、凭证隔离、参数拒绝、catalog ticket回执及无重试，验证结果见[源码验证记录](jetour-ntsp-controls-validation.md)。
