# 捷途 NTSP 三项固定车控契约

本页描述原三项固定参数入口，签名和行为保持兼容。v0.17.4源码另外提供[完整目录调用](jetour-ntsp-catalog-contract.md)，开放已有53动作，包括未实测动作。

六端新增独立 `submit_ntsp_control` / `submitNTSPControl` / `SubmitNTSPControl` 入口，不把 NTSP 参数套进原有 STSP `submitControl`。

## 动作与票据

这个固定入口接受以下三种动作，不接收自定义请求体：

| action | POST path | 固定参数 |
| --- | --- | --- |
| `find_car` | `/asc/v1/vc/findCar` | `controlType` 整数 `1` |
| `lock` | `/asc/v1/vc/lockControl` | `lockType` 字符串 `"0"` |
| `unlock` | `/asc/v1/vc/lockControl` | `lockType` 字符串 `"1"` |

公共 body 为 `vin`、整数 `clientType=1`、`seq=VIN-毫秒序号`。同一实例序号单调递增；并发保护与现有客户端一致。当前账号列表确认所选车为 platform=0；不猜 VIN、不切换账号或协议。

控制前显式验证或设置 NTSP 凭证。使用正常 SDK 用户 ID、原始 SDK token 和 Jetour 配置签名；只有控制请求携带 `x-Rc-Pwd`。STSP `pcode_token/pwd_token` 不能充当它。

构造 pending ticket 时已知原始 seq，`action="jetour-ntsp:"+action`、`platform=0`、`accepted=false`。可选 beforeSubmit 回调在提交前收到票据；回调失败不提交，回调期间会话、凭证或有效期变化也不提交。HTTP 200 / `A00079` 或 `000000` 仅作为已受理，返回同一 seq、accepted=true。传输/解析异常在实际发送后为 CommandUncertain，保留原始 pending ticket；不重发。明确业务拒绝保留 code/message，不自动校验密码、切协议或重试。

发动机、空调、车窗等由新的目录入口接收显式参数。停机A08980根因尚未确认，目录入口不会改变正常鉴权或屏蔽服务端拒绝。

## 车控密码与凭证

新增 verifyNTSPControlPassword(vin,password)，只发送正常凭证验证：当前账号 platform=0 车辆校验，POST `/asd/v1/password/getPublicKey` `{channelCode:"jetour"}`，RSA X509 2048..4096 位 PKCS1v1.5 加密 PIN，再 POST `/asd/v1/password/valid` `{tid:当前sdkAuth.userId,channelCode:"jetour",password:Base64密文,type:0}`。密码入参为1..64字节ASCII33..126，不强制六位数字；不保存 PIN，不把 PIN 当 x-Rc-Pwd。

验证响应 `jtwToken` 仅存内存。`expiresIn` 为密码验证响应的缓存毫秒数；正整数或 ASCII 数字字符串、最大 604800000（7 天）可复用，不使用公钥 TTL 或 JWT 未验签时间声明。缺失、非法、非正或超出缓存上限时仅允许下一次提交使用一次，不假定 30 分钟。验证返回 `{cache_expires_in_ms:整数或0,reusable:布尔}`，不返回令牌。

新增 setNTSPControlCredential(value,expiresInMs=0)：供宿主导入正常验证的 opaque token；空字符串清空。非空 value 为ASCII33..126、最多4096字节；缓存期必须是整数0..604800000，0代表只供下一次提交一次使用。正缓存期到期后拒绝提交，无自动续期。凭证不放入 session 导出、不写磁盘、不从 STSP token 自动推导；更换 SDK token 或 deviceId、HTTP401、关闭客户端时清除。同值 update 保留尚有效凭证。

## 原始回执

现有 commandResult / waitForCommand 使用 NTSP ticket 分支，重新核对当前账号 platform=0 车辆；`POST /asd/v1/vehicle/control/result` `{vin,seq}`，不需要或发送车控凭证。票据动作可为这三种或新目录内已知动作，seq须以同VIN和横线开头并以数字结尾（最多64字节），不接受 STSP/未知NTSP票据混用。

body null/空串为 pending；解开 JSON 字符串后须对象。无content或serviceType=5A02为pending；存在不匹配的content.vin/data.seq时拒绝协议错误；缺data/seq为pending。匹配回执 result=2 且 hasAsy!=1 为success，hasAsy=1为intermediate；result1/3/4/6为failed；result5为intermediate（特殊结果不能当实车成功）；其他为pending。保留 result_code/result_time/reasons，未知枚举不猜。

## 验证范围

本轮只做合成 HTTP 测试与编译，不登录真实账号、不发送实车控制。三项动作既有实测见停机排查文档；不将该车的历史反馈泛化为所有车型成功。新增方法和凭证生命周期六端保持一致。该云端实现随v0.17.4公开发布，不包含蓝牙钥匙实现或真实车辆资料。
