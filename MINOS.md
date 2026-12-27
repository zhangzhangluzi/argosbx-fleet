# Minos 专用订阅
每个入口服务器可添加多条线路，每条线路绑定一个 SOCKS5 出口，拥有独立的下载地址、VMess 身份、WS 路径和回环监听端口。客户端只能拿到自己的 VMess 身份。出口认证信息只放在入口机。该功能不加入普通订阅和七地区分享，独立地址不参与跨机接管。
## 导入
在 macOS App Store 版 Clash 中添加 URL 配置，粘贴私有文件中的一整行链接，使用规则模式并继承配置的 DNS。不要在客户端强制打开 Fake-IP。检查配置名称和唯一节点名称一致。切换前先保存当前配置选择。
默认返回完整 Clash YAML，支持 Clash、FlClash 和 Clash Verge 的下载身份。Stash 自动返回独立 YAML，Shadowrocket 自动返回单节点列表，后者需要在客户端自行决定路由和 DNS。同一链接可显式追加 `?format=clash`、`?format=stash` 或 `?format=shadowrocket`。
Clash 使用 redir-host 和经 Minos 组发送的 DoH。LAN 和指定保留网段直连，其他 TCP 请求使用同一出口，包括学术查询和临时上传链接。专用配置影响整个被接管的网络流量。公网 UDP 被拒绝，适合 HTTPS 和 WSS，不支持依赖 UDP 的应用。出口故障不会主动转回 VPS 直连。第三方 SOCKS5 本身不保证静态地址，需向供应商确认。普通 SOCKS5 到上游的认证不加密，只使用可信网络和独立凭据。
## 管理
在维护机的 Fleet 目录执行，依赖 Python、PyYAML 和现有 SSH 清单。入口机依赖 Ubuntu 24.04、systemd、Python 3.12、PyYAML、现有 sing-box、Caddy 8443 证书及支持 SIGUSR1 的 caddy-sub。
```sh
python3 minos.py list --inventory /private/servers.json --server us
python3 minos.py add --inventory /private/servers.json --server us --id us-02 --output ~/Downloads/Minos-US-02.txt
python3 minos.py link --inventory /private/servers.json --server us --id us-02 --output ~/Downloads/Minos-US-02-copy.txt
```
add 在隐藏输入框读取带用户名和密码的 socks5 URI，支持公网 IP 或 proxy.ipdeep.com 和端口，特殊字符使用百分号编码。不要把 URI 放入命令、环境变量或清单。重复 ID 拒绝覆盖。每条线路占用一个进程及独立的回环端口，新增较多线路时检查内存。先检查 Caddy 和 sing-box 配置，再验收下载内容和实际出口。控制命令不验证第三方业务登录。
服务端 `/etc/argosbx-minos/<id>` 保存私有配置，`/etc/caddy-sub/minos` 保存 Caddy 路由和客户配置。Caddy 通过 `argosbx.caddy` 导入私有片段。服务使用内容寻址的 sing-box 副本，升级原程序后需单独评估这类实例。独立链接和私有配置不纳入普通 Fleet 快照，迁移需单独保护。不要把私有文件提交到仓库。
## 撤销
先切回原配置。仅在决定关闭相应线路时执行以下命令，链接和该线路身份将一同失效。命令会停止对应的独立进程。
```sh
python3 minos.py remove --inventory /private/servers.json --server us --id us-02
```
## macOS 商店版校验
测试目录中包含针对 1.0.21 (207) 的独立进程解析检查。框架接口可能随版本改变。以下命令不调用正在运行的 App 或外部控制器。仅校验可信配置。
```sh
F=/Applications/Clash.app/Contents/Frameworks
D=$(mktemp -d)
clang -fobjc-arc tests/validate_minos_store.m -F"$F" -framework Clash -framework Foundation -Wl,-rpath,"$F" -o "$D/verify"
"$D/verify" < /private/profile.yaml
unlink "$D/verify"
rmdir "$D"
```

## 同一台入口机添加多条线路
使用 batch 按顺序输入每条线路的 SOCKS5 URI，输入在终端隐藏。每批支持 1 至 16 条，指定全新的输出文件夹。每个 TXT 文件中仅含该编号的订阅 URL。
```sh
python3 minos.py batch --inventory /private/servers.json --server us --ids t1-61=us-01,t1-46,t1-2 --output ~/Downloads/Minos-T1-new
```
等号右边是已存在的服务器内部编号。示例中 t1-61 复用 us-01，原链接、UUID、进程不变，下载文件改为新显示名。后续单条 link 操作仍使用内部编号 us-01。管理命令会拒绝凭据不一致的复用，以及指向同一内部编号的多次绑定。域名网关使用服务器端 DNS；相同网关下每条线路分别使用自己的账号。实际出口由供应商决定。批次写入前校验，按需一次热加载，再回读各条线路。例行复核还需从外部验证 DNS、业务站点及上传。
## 一个链接聚合多条已上线的线路
使用 collection 为指定成员创建独立的聚合 URL。等号右侧是已有内部编号，左侧是客户端显示编号。命令不读取上游密码，不改变原单条链接或代理进程。
```sh
python3 minos.py collection --inventory /private/servers.json --server us --id t1-all --ids t1-61=us-01,t1-46,t1-11,t1-32,t1-22,t1-19,t1-16,t1-2 --output ~/Downloads/Minos-T1-All.txt
```
Clash 和 Stash 使用一个 Minos 手动选择组，首次导入默认第一条。Shadowrocket 返回同一组节点的 URI 列表。持有链接的人可使用其中全部线路。每次执行请指定未存在的输出文件。成员及顺序相同会取回原地址，成员变化需另建集合。聚合是发布时的快照，不自动收录后续新增节点。
## 仅保留聚合下载
已验证聚合成员后可单独撤销它们的下载地址。该操作保留 WS、UUID、进程和聚合 URL，移除各成员的单独下载令牌和订阅文件。重复执行不会重新生成令牌。link 和 batch 不会恢复已撤销的地址。
```sh
python3 minos.py collection-only --inventory /private/servers.json --server us --id t1-all
```
已导入的节点仍可使用，旧单条订阅无法继续更新。需要手动改为聚合链接。Minos 配置不含去广告策略。Clash 中的公网 UDP 拒绝规则用于限制 TCP 专用线路的传输范围。

## T1 双入口正式版
T1 使用原聚合 URL，主组 Minos 手选编号。每个子组包含美日各三种协议，WS 是 VMess WS TLS，REAL 是 VLESS REALITY Vision，AT 是 AnyTLS。首项为原美国 WS，客户端按活跃度每 1800 秒检查组内节点，容差 150 ms，超时 6000 ms。Stash 主组设置 interval 为 -1，避免递归重复探测。Shadowrocket 收到 URI 列表。上方单条配置及仅 WS 内容仅用于旧版维护，不适用于当前自动组。
### 服务器部署与验收
使用 Fleet 原清单。管理机通过严格校验主机密钥的 SSH 从美国读取已绑定的 8 组上游配置，仅在内存转交目标。每台机器的独立单元 argosbx-t1.service 按认证身份转发。美国 WS 继续走原有专用单元，日本 WS 经原 Caddy 8443 进入回环 19385。两机各新增 IPv4 TCP 2451 和 2452，使用系统 UFW。服务器私有配置位于 /etc/argosbx-t1，权限 0600。服务运行时通过 LoadCredential 使用配置。AnyTLS 证书从 /root/ygkkkca 复制到运行时目录，argosbx-t1-cert.timer 每小时核对更新。独立二进制位于 /usr/local/lib/argosbx-t1，需单独跟进升级。
以下命令用于同一套清单与既有八条线路。setup 仅在首次安装时使用。若源配置与已安装配置不一致，会拒绝覆盖。check 使用独立 Clash 核心核验出口连通和编号隔离，不计时、不筛选，proof 只含地区和配置摘要，有效期一小时。仅在需要时加 --interface 指定测试机物理接口，参数不进入订阅。validator 由上方商店版框架校验源码编译。
```sh
python3 minos_dual.py setup --inventory /private/servers.json
python3 minos_dual.py check --inventory /private/servers.json --kernel /private/clash --interface en0 --proof /private/new-check.json
python3 minos_dual.py prepare --inventory /private/servers.json --proof /private/new-check.json --validator /private/verify
python3 minos_dual.py publish --inventory /private/servers.json --proof /private/new-check.json --validator /private/verify
```
美国机原子交换三种格式，使用原订阅地址做 TLS 回读。回读失败时撤销本次写入。成功后仅保存 live.json 的 active 校验值，并删除临时目录。v1.2.110 不提供已完成发布的手动回退。发布中断后，下一次发布会核对未完成事务，也可单独执行以下命令。
```sh
python3 minos_dual.py recover --inventory /private/servers.json
```
只有当前正文、待清理文件和原链接回读均符合发布记录才会收尾。出现外部修改或服务不可用时保留现场，排除异常后重新执行。不会删除日本接管快照。
更新后原有按名称保存的选择可能重置，首次刷新核对 Minos 组。URL 测试仅衡量探测站点响应，无法保证第三方的后续出口分配。

### T1 国内外共用 DNS 与远控
仅适用于双入口聚合。Clash 继承 YAML，保持规则模式和 redir-host。公网查询通过 Minos 组访问两家 HTTPS DNS。两者均失败时不配置本地备用。Minos、OpenAI、Scholar 及动态上传域名默认走所选编号。入口限定为公网 IPv4，避免入口解析反过来依赖代理。初次下载订阅仍依赖导入前的网络。
localhost、.lan、.local、.home.arpa 与维护包中指定的远控域名使用 system，连接直连。不固定国内 DNS，不引入设备专属域名。系统 DNS 由设备提供，不保证一定是路由器。Apple 客户端可能使用连接前的 DNS。换网后如内网解析失败，应检查生效的 DNS。独立应用自带的加密 DNS 不在本订阅控制范围内。
Clash 中远控进程匹配优先于普通 UDP 拒绝规则，不全局放行 STUN 或 UDP。系统不能识别进程时，域名和局域网规则仍生效，纯 IP 点对点连接可能受限。Stash 仅配域名及局域网直连，公网 DoH 使用 follow-rule。Shadowrocket URI 列表不含 DNS 与分流规则。
可在维护机执行 `python3 tests/verify_minos_dns.py /path/to/mihomo` 用回环 DNS 检查不同内网解析器、故障隔离和近似域名。另用真实入口复查 TLS 和路由。禁止将测试监听、固定网卡、测试解析器写入交付文件。

## T1 新增 8 组独立服务（2026-12-24）
原 LABELS、原 8 个 WS 单元、argosbx-t1、Caddy 和原订阅令牌保持不变。新增 EXTRA 为 T1-1、4、8、9、10、12、14、17，按此顺序追加。美日各自的 argosbx-t1-extra.service 独立承载 TCP 2453 REAL、2454 AT、2455 VMess WS TLS。WS 直接终止 TLS。独立目录 /etc/argosbx-t1-extra、/usr/local/lib/argosbx-t1-extra 和 /run/argosbx-t1-extra。argosbx-t1-extra-cert.timer 负责核对证书。私有身份和配置须单独保护。原美国单条管理命令不管理 EXTRA。
新装时使用 minos_dual.py setup-extra --inventory … 并按提示隐藏输入八个 URI。已安装时仅接受相同配置。双端都安装后，原 check、prepare、publish 流程自动识别 16 组。组数或成员不一致会拒绝。发布前对照预期出口、原 48 路及原设置，要求 16 个不同出口。Clash、Stash 为 1 个手选组及 16 个自动组，Shadowrocket 为 96 条 URI。使用旧版生成器可能覆盖扩容结果，维护时使用此版本。
处理发布事务不会停掉独立服务或撤销已下载的身份。若撤销新增服务，先检查已恢复原快照及当前使用情况，仅处理 extra 单元、独立目录和带 extra 标记的新增端口。不要停用原 T1 或 Caddy。

### T1 论文站目标解析（2026-12-26）
美日两个批次均在 UDP 拒绝之后、私有地址拒绝之前，按本单元的认证名精确匹配 pubmed.ncbi.nlm.nih.gov 与 pmc.ncbi.nlm.nih.gov。目标仍为域名时，使用 gateway-dns 执行 resolve / ipv4_only。SOCKS5 网关解析和目标站解析分别配置。此规则不覆盖整个 ncbi.nlm.nih.gov 后缀，不改客户端 DNS、TLS、选组或出站。共享服务由 minos_dual.py 的 server_config 生成。美国原批次的 8 个独立 WS 单元由 minos.py 的 inbound 生成，T1-61 的认证名为 us-01。
维护时先比对在用凭据副本和磁盘配置，使用在用二进制检查候选。各目标目录里 config.pre-papers-20261226-0056.bak 为本次切换前的原件，含私有数据。若需要回退，先核实当前配置相对于原件只有本轮改变，避免覆盖后续配置；按单元原子恢复 0600 配置，逐个重启并复核服务的运行副本、监听、证书、出口和对照站点。同步回退生成规则后再执行后续重建。订阅快照回滚不会撤销服务器路由规则。
验收应区分连接、TLS、HTTP 状态、正文及任务回执。两站即使 TLS 验证通过仍可能返回验证页。若某个编号预解析后超时，保留原账号，检查该出口到目标站的路径，不启用其他编号或 VPS 直出作为回退。

## S5 原聚合的日本接管
只服务 backend_url 对应主机的 T1-ALL。主备均需 /etc/argosbx-ha/s5.json，权限 0600，主机归 root，备机归 argosbx-ha。字段 url 为完整 HTTPS 原地址（含 8443，无查询串）的 SHA256，files 为 clash、stash、shadowrocket 三项正文的 SHA256，均为小写十六进制。先单独核准原链接和出口，再配置两端。不得把审批文件和原订阅提交到仓库。
日本先升级接收服务。美国用 ha/fleet-ha-s5.service 和 .timer，每三分钟只从本机 TLS 回读聚合，核对磁盘及固定摘要，经现有签名通道发布。手动验收可用 systemctl start fleet-ha-s5.service 和 journalctl -u fleet-ha-s5.service。日本只读本地有效副本，最多 24 小时。探测、DNS 切换及回切沿用 fleet-ha-watch。切换与 DNS 缓存有延迟，原订阅中美国入口也会保留。
自 v1.2.107 起，美国仅在受保护的 live.json、磁盘三份正文和本机 TLS 回读一致时签发新摘要，日本同时封存核准摘要和正文。未配置发布标记时使用原批准摘要。原地址仍固定。主站整机不可达且普通快照过期时，仅允许 S5 合格副本支持其所在域名接管，普通文件仍需通过原校验。不要在生产环境改系统时间或断网演练。撤销时先在美国执行 python3 -B /opt/argosbx-fleet/current/ha_bridge.py revoke-s5，确认回执后撤下美国原链接并停用定时器。日本同地址不可再次激活。美国缺少元数据、地址不符或返回 404/410 时只发送暂停，后续有效新快照解除暂停，失联期间不保证即时撤销。若副本校验失败，先查原因再隔离损坏副本，重新发布，保留 .revoked 和 .hold。恢复备份时先恢复撤销标记，重新核准后同步。回退只需停用专用定时器、移除双端 s5.json、恢复旧维护包并重启日本 fleet-ha-receive。


## 维护和巡检
仅在已配置 S5 及 HA 的主机上运行 python3 -B maintenance107.py apply，回退用 rollback。定时器错开普通同步、S5 和七地区更新，并降低后台任务的资源竞争。运行前确认 relay_health.py 指定的 Mihomo 路径有效。每半小时按协议轮换所有出口的美日路径，每轮同时测四条 CF 路径，完整轮换需要 90 分钟。用 journalctl -u fleet-relay-health 查看失败、重复失败、出口变化、配对和 CF 握手阶段。首次成功建立本地基准，需另与原验收清单比对。探针不切换线路。
先恢复 .hold 和 .revoked 再恢复交付。回退旧维护包前确认三份正文仍匹配两端静态审批，暂停状态未解除时不得切回不识别 .hold 的旧版接收器。
