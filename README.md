# lab.test 主从权威 DNS（Python / FastAPI / SQLite）

网络管理员批量更新 `lab.test` 仪器地址的最小可用主从权威 DNS：

- **主节点**（`dnslab/master_app.py`）：通过 HTTP API（Swagger UI 在 `/docs`）维护 A 记录全集；
  每次发布（单条增删改或整体批量替换）在**一个 SQLite 事务**内完成记录变更、
  SOA 序列号递增（从 1 开始每次 +1）、并落一份带 SHA-256 校验和的**不可变快照**。
- **从节点**（`dnslab/slave_app.py`）：经 HTTP 从主节点拉取整份快照，校验通过且序列号
  严格更新后才生效；在**同一端口**上以 UDP 和 TCP 回答 `A` / `SOA` 查询，
  对域内不存在的名字回答 `NXDOMAIN`（authority 带本版 SOA），域外查询 `REFUSED`。

## DNS 应答与截断（UDP / TCP）

| 情况 | 行为 |
|---|---|
| 短应答（含普通 A、SOA、否定应答） | UDP 直接返回完整应答 |
| 未声明 EDNS 扩展包长 | UDP 载荷上限按 RFC 1035 的 **512 字节** |
| 应答放不进 UDP 上限 | 返回**有效**的截断报文：同一 ID、回显 question、`TC=1`、answer/authority 为空；绝不发送超长或半截数据报 |
| 客户端随后重试 TCP | 同端口（默认 5353）接受 DNS-over-TCP（2 字节长度前缀），返回**完整** A、SOA、`NXDOMAIN`/NODATA 应答，不截断 |
| 客户端带 EDNS(0) OPT | 按其声明的 UDP 载荷长度应答（下限 512、上限 1232），应答带空 OPT；仍放不下则同样 `TC=1` |

TCP 服务有硬性资源上限，慢连接不会影响 UDP：

- 并发 TCP 连接数上限（`TCP_MAX_CONNECTIONS`，默认 64）：有空槽才 `accept`，
  满员时新连接留在内核 listen backlog（同样有界），不会变成无限多的待处理任务；
- 每次读/写都有空闲超时（`TCP_IDLE_TIMEOUT`，默认 5 秒），单连接总寿命上限
  （`TCP_MAX_CONN_LIFETIME`，默认 30 秒），单连接查询数上限（`TCP_MAX_QUERIES`，默认 50）；
- 只发半条请求、慢读、中途断开的客户端只占用自己的连接槽，到点被回收；
- UDP 与 TCP 是两个独立监听器，UDP 应答同步完成、不等待任何 I/O。

当前 `tcp_active` / `tcp_accepted` 等计数可在从节点 `/status` 的 `dns` 字段查看。

## 一致性保证

| 场景 | 行为 |
|---|---|
| 发布与拉取交错 | 快照是主节点单事务读出的不可变版本；从节点要么整体应用某版本，要么不应用 |
| 并发同步 | 从节点同步串行化；应用前在锁内复查序列号，最终版本一定是见过的最大序列号 |
| 请求与切版交错 | 每条 UDP/TCP 应答只读取一次 `state.zone` 引用，记录与 SOA 恒属同一不可变版本，不会给出一条应答混两个版本 |
| 中途断流 / 数据被改 | 传输中断 → 拉取报错；SHA-256 校验失败 → 拒绝；现役版本不受影响 |
| 迟到旧版 | 序列号 ≤ 现役版本的一律拒绝（`applied: false`），不会覆盖新版 |
| 记录与 SOA 同版 | 每条应答都由同一个不可变 `ZoneData` 对象生成，SOA 序列号与记录同属一版 |
| 主节点失联 | 从节点继续用最后一次成功同步的版本应答；`/sync` 报 502 但不影响应答 |
| 从节点重启 | 启动时从 SQLite 恢复最后成功版本，无需先同步即可应答（TCP 同样可用） |
| 初次同步失败 | 没有任何版本时回答 `SERVFAIL`（不可用），绝不凭空应答 |

快照落库（`asyncio.to_thread`）不在事件循环里执行，大版本应用期间 DNS 仍可应答。

## 运行

### Docker Compose（推荐）

```bash
docker compose up --build
```

- 主节点 API / 文档： http://localhost:8000/docs
- 从节点 API / 文档： http://localhost:8001/docs
- 从节点 DNS（UDP 与 TCP 同端口）：
  ```bash
  dig @127.0.0.1 -p 5353 host1.lab.test A
  dig @127.0.0.1 -p 5353 lab.test SOA
  dig +tcp @127.0.0.1 -p 5353 host1.lab.test A   # 完整应答
  ```

从节点数据在命名卷 `slave-data` 中，`docker compose restart slave` 后仍用最后版本应答。

### 本地（无 Docker）

```bash
pip install -r requirements.txt
MASTER_DB=/tmp/master.db uvicorn dnslab.master_app:app --port 8000 &
SLAVE_DB=/tmp/slave.db MASTER_URL=http://127.0.0.1:8000 DNS_PORT=5353 \
  uvicorn dnslab.slave_app:app --port 8001 &
```

## 使用（均可在 `/docs` 中操作）

```bash
# 批量发布仪器地址（一次事务、一个新序列号）
curl -X POST http://localhost:8000/records/bulk -H 'Content-Type: application/json' -d '{
  "records": [
    {"name": "host1.lab.test", "ip": "10.0.0.1"},
    {"name": "host2.lab.test", "ip": "10.0.0.2", "ttl": 60}
  ]}'

# 单条增改 / 删除
curl -X PUT  http://localhost:8000/records/host3.lab.test -H 'Content-Type: application/json' -d '{"ip": "10.0.0.3"}'
curl -X DELETE http://localhost:8000/records/host2.lab.test

# 查看主节点现役序列号 / 历史版本 / 完整快照
curl http://localhost:8000/zone/serial
curl http://localhost:8000/zone/versions
curl http://localhost:8000/zone/snapshot

# 从节点：发起同步、查看现役序列号与 TCP 计数
curl -X POST http://localhost:8001/sync -H 'Content-Type: application/json' -d '{}'
curl http://localhost:8001/status
```

`POST /sync` 可选参数：`{"serial": N}` 拉取指定历史版本（主节点保留最近
`KEEP_VERSIONS=100` 版，主要用于测试迟到旧版）；`{"url": ...}` 覆盖快照来源。
设 `SYNC_INTERVAL=秒数` 可让从节点周期自动同步（默认 0，仅手动）。

从节点 TCP/资源限制可用环境变量调整：`TCP_MAX_CONNECTIONS`、`TCP_IDLE_TIMEOUT`、
`TCP_MAX_CONN_LIFETIME`、`TCP_MAX_QUERIES`（见上表默认值）。

## 自测

```bash
python tests/selftest.py    # 需要已安装 requirements.txt
# 若依赖装在自定义前缀：
PYTHONPATH=/path/to/site-packages python3 tests/selftest.py
```

脚本拉起真实主从进程，覆盖：

- 初次同步失败报不可用、发布/同步/应答、批量更新原子切换、迟到旧版拒绝；
- 断流与校验和损坏、并发发布+同步交错（序列号单调、最终内容逐条一致）；
- **长名字**：253 字符最长合法名字的 A 应答超过 512 字节 → UDP `TC=1`，
  同端口 TCP 返回完整 A/SOA/NXDOMAIN；短应答 UDP 直接返回；EDNS 客户端按声明长度应答；
  主节点拒绝超长 label / 名字；
- **TCP 断开与滥用**：半条长度前缀、半条消息、慢读、连接数打满、连续 60 次连接、
  流水线请求、停顿后续传；期间 UDP 始终及时应答，连接表会排空；
- **切版交错**：发布与同步风暴中持续用 UDP/TCP 查询，逐条核对每个观测到的
  序列号都与主节点对应不可变快照一致，没有混合版本；
- 主节点失联、从节点重启、新从节点+主失联、`/docs` 可用性与主恢复后的同步。

## 目录

```
dnslab/dnsproto.py    最小 DNS 线格式编解码、EDNS 尺寸、截断与应答逻辑（仅标准库）
dnslab/master_app.py  主节点 FastAPI 应用
dnslab/slave_app.py   从节点 FastAPI 应用 + 同端口 UDP/TCP DNS 服务
tests/selftest.py     端到端自测（UDP + TCP）
Dockerfile / docker-compose.yml
```

## 已知限制

- 仅 `A`/`SOA`/`ANY` 查询；不支持 EDNS 选项（仅用其 UDP 长度）、IXFR/AXFR、DNSSEC、NOTIFY。
  EDNS 版本 > 0 不返回 `BADVERS`，按版本 0 处理。
- UDP 载荷上限 clamp 到 1232 字节；未实现路径 MTU 探测。
- 序列号比较用简单“严格大于”（本系统序列号从 1 单调 +1，未实现 RFC 1982 回绕比较）。
- 快照为全量传输，适合 lab 规模；超大区域需增量机制。
- 主节点 `/debug/snapshot/truncated`、`/debug/snapshot/corrupt` 仅用于故障注入测试，生产应移除。
