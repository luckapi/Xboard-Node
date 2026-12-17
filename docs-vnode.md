# VxxPN 节点接口交接：v1.0.5

XB 与 VxxPN 使用同一架构的同一份 xboard-node、xbctl。现有模块无需升级。
节点不负责倍率、套餐、子入口、可见范围、官方客户端 API 或订阅生成。
以下是已有接口的约定，后面的可选字段不是上线前置条件。

## 安装与身份

- XB 保持 `--mode node` 或 `--mode machine`。只有显式 `--mode vnode` 才注册 VxxPN。
- 发布后：`bash install.sh --mode vnode --panel https://api.example.org --node-id 19 --version v1.0.5`。
  先在安全环境设置一次性环境变量 `VXXPN_ENROLL_CODE`（也兼容 `--token`），用后清除。
  地址是可配置的 HTTPS 源，可含端口，不带路径、查询或凭证。HTTP 仅供回环测试。
- 19 代表主节点 ID，绝不传子入口 ID。同一主节点可在多台 VPS 独立注册。
  保留本机 credentials.env 及 .vnode-* 身份文件以便重装；不得复制到另一台 VPS。
  注册码不是运行时凭证，配置不应包含明文 Token。协议变更后需要重新核对注册的 node_type 和内核。

## 固定接口

| 方法和路径 | 请求及响应 |
| --- | --- |
| POST /api/v2/server/enroll | JSON: node_id、code、token（本机生成的实例凭证）；返回 node_type、kernel。VLESS 用 xray，其他现有 VxxPN 协议用 singbox。 |
| POST /api/v2/server/handshake | 返回 settings.push_interval、pull_interval（秒）、websocket.enabled=false、traffic_batch_dedup=true。 |
| GET /api/v1/server/UniProxy/config | 返回 protocol、server_port、listen_ip、kernel_type、base_config 及各协议原有字段。 |
| GET /api/v1/server/UniProxy/user | 返回 users 数组：id=WHMCS 服务 ID、uuid、speed_limit（Mbps）、device_limit。0 表示不限。ETag/If-None-Match，304 保留快照，空数组清空。 |
| POST /api/v2/server/report | 原有 traffic、traffic_batch_id、alive、online、status、metrics。成功返回 HTTP 200。 |

注册之后只用 Authorization: Bearer 实例凭证。GET 查询参数及 POST JSON 都带主节点 node_id 和 node_type。
每个服务的 traffic 值为 [上传字节增量, 下载字节增量]，不乘倍率。握手声明去重后，失败重试沿用原批次和流量，
新流量另批发送。账本按主节点、实例、批次区分；不同 VPS 流量相加，不能互相覆盖。
无流量时省略 traffic，在线快照仍发送。待确认批次保存在进程内，不承诺断电后精确一次。
现有 NodeApi.php 单次 POST 上限 65536 字节，超限会返回 413；不要把在线快照拆成多次覆盖更新。

## 设备与中转

同一 WHMCS 安装下的所有 VPS 可在服务环境设置同一 VXXPN_DEVICE_REDIS_URL，使用独立 Redis 库。
只为 vnode 启用共享租约；未设置时不提供跨 VPS 的原子准入。Redis 不可达时，已配置的服务启动会失败。
以服务 ID 和归一化来源 IP 计数，非硬件指纹。租约 90 秒、每 25 秒续期；断线不立即删除，以免误删其他 VPS 的连接。
从 vxxpn:devices:<服务ID> 的有效分数（大于 Redis 当前秒）读取跨节点去重数量，不能直接累加各实例 online。
Proxy Protocol 是可选来源声明，不是身份认证。开放直连时不能把自报 IP 当可信凭证；严格限制应在可信入口过滤。

## NW3 兼容契约

已有 WHMCS 只发 networkSettings.morph 即可。后续需要自定义时可在原对象内选填，未改 PHP：

```json
{"protocol":"nw3","kernel_type":"singbox","server_port":36206,"network":"both","tls":1,
 "tls_settings":{"server_name":"node.example.org"},
 "cert_config":{"cert_mode":"self","domain":"node.example.org"},
 "networkSettings":{"morph":true,"cipher":"chacha","grade":"full","udp_mode":"target"}}
```

- network: tcp (TLS)、udp (QUIC)、both (默认)。morph 是布尔值，缺省 true，显式 false 保留。
- cipher: chacha (默认) / aes；grade: full (默认) / core；udp_mode: target (默认) / socket。
  不要求 nw3_version。不要给已有节点自动添加版本：原 v1.0.4 的显式 3.6.1 配置有不同默认值，见 [NW3](docs-nw3.md)。
- 用户 key 为 UUID 去连字符并小写后的 32 个 ASCII 字符，不做 hex 解码。不要用注册凭证作为用户 key。
- 下列仅为模块侧生成订阅的参考，不是节点 API。server/port 是用户入口，sni 是证书名，保持原证书信任策略。

```yaml
type: nowhere
name: NW3
server: entry.example.org
port: 443
key: "aaaaaaaa111122223333444444444444"
net: tcp
sni: node.example.org
morph: true
cipher: chacha
grade: full
udp: false
```

LeFlyCloud 4.5.0 桌面版按 TCP 载体下发，udp 是业务开关而非 udp_mode 字符串。
对仅支持 Socket 的新客户端，旧 target 节点保持 udp:false；双方均支持 socket 时才可开启。
旧 iOS/旧客户端保留原格式及默认组合，无法表达的非默认参数不得静默删掉后下发。
现有 nowhere:// 链接继续沿用客户端原有 net、morph 参数，不能假定所有客户端识别新查询参数。
