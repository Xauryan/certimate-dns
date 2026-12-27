# DNSMgr 功能对照与验收

当前分支已同步 Certimate v0.4.42 及发布后 [main 的修复](https://github.com/certimate-go/certimate/commit/b8890032e91bcc69a0bcb62d097d9e3fe43f9e52)（`b8890032`）。本文对照 DNSMgr 固定提交 `24c9e1af7c0950a8d225666fcae5c0748397882a` 和独立 Certimate DNS 的代码。初次核对的 Certimate 提交为 `a67b65af0ec6bbc641f226de66113e952ae34a1b`。该提交开放了三家服务商的 Zone 列表和基础记录管理。当前分支的入口和可复验范围列在首表之后。产品能力快照保留这个提交作为开发起点。逐驱动表给出当前分支的实现。逐条 HTTP 路由、控制器分派、CLI、MCP 动作及数据库表见[入口索引](dnsmgr-entrypoints.zh-CN.md)。[DNSMgr 源码](https://github.com/netcccyun/dnsmgr/tree/24c9e1af7c0950a8d225666fcae5c0748397882a) · [Certimate DNS 源码快照](https://github.com/Xauryan/certimate-dns/tree/a67b65af0ec6bbc641f226de66113e952ae34a1b)

| 上游对象 | 固定版本数量 | 在哪里核对 |
| --- | ---: | --- |
| DNS 管理驱动 | 23 | `app/lib/DnsHelper.php` 的注册项和 `app/lib/dns/*.php` 一一对应 |
| 证书签发渠道 | 8 个可选，9 份驱动文件 | `CertHelper::$cert_config` 和 `app/lib/cert/` 相差未注册的火山引擎文件 |
| 证书部署驱动 | 51 | `DeployHelper::$deploy_config` 和 `app/lib/deploy/`。单个云厂商驱动可含多个产品 |
| 控制器与 HTTP 路由 | 13 个控制器，150 条路由 | `route/app.php` 显式声明，包括独立签名 API 的 10 条路由 |
| MCP | 5 份工具定义，28 个工具，124 个动作 | `app/lib/mcp/tools/` 的具名工具及各自的 `actions` |
| CLI 与数据 | 3 个命令，17 张表 | `config/console.php`、`app/sql/install.sql` |

**状态口径。** “有入口”表示源码已将业务操作接入运行路径。“部分”只覆盖该行写明的子集。“缺项”表示核对的提交没有对应产品入口。“上游未开放”标记固定版本自身的差异。上线、真实服务商写入、签发、部署与消息送达各需自己的验收结果。下文区分业务入口、离线证据、实际提供方验收和现有功能差异。离线验证使用回环服务、合成数据和临时数据库。

## 当前分支的实现与验收

下表按固定上游的控制器及后台服务查找本分支的运行入口。下文「接入前快照」保留了开发起点，便于复查原有能力。完整程序的验收要使用同一次构建的可执行文件和 UI。进程测试命令为 `python3 tests/integration/acceptance.py --binary ./dist/certimate`。[测试步骤与断言](../tests/integration/README.zh-CN.md) · [主程序注册入口](../internal/rest/routes/dns.go)

| DNSMgr 入口 | 本分支的业务入口 | 已覆盖的范围与待验项 |
| --- | --- | --- |
| Domain · 账号、域名、分类、到期 | [账号与域名目录](../internal/dnscatalog/)、[注册日期刷新](../internal/dnscatalog/registration.go) | 从服务商发现、按选择导入或同步域名、启停账号、按分类筛选、批量调整目录信息、按域关联原工作流。自动刷新注册日期时先查 RDAP，缺少可用的安全 RDAP 记录时回退到 WHOIS。域名注册日期与 X.509 有效期分别保存。进程测试覆盖两个账号出现同一服务商 Zone ID 的情况；实际注册局数据和提醒送达需单独验收。 |
| Domain · 记录及服务商扩展 | [服务商工厂](../internal/dnsmanagement/factory.go)、[各驱动类型和 TTL](../pkg/core/dnsmanagement/provider_capabilities.go)、[高级路由](../internal/dnsadvanced/routes.go) | 上游 23 个 DNS 驱动均有 Certimate 注册项。接口按驱动选择记录类型、线路、权重、备注、代理、分组及启停能力。22 家支持至少一种原生记录改名、类型或优先级修改，具体限制见逐驱动说明。回环进程用例覆盖 PowerDNS 的 TXT 增删改查和 MX/TXT 批量计划，其他驱动的协议用例见各实现目录。共享 RRset 的 TTL、备注和权重受服务商粒度限制。HE.net 动态更新记录只读，Technitium 排除根区 `.`，未知类型只读。Spaceship 实现 ALIAS；其上游配置虽列出转发，驱动本身缺少相应原生记录编码。 |
| Domain · 批量、智能解析、导入导出、记录日志 | [批量 API 与逐条结果](../internal/dnsbatch/)、[文件与预览界面](../ui/src/pages/dnsbatch/) | 可选择多个提供方账号下的已授权 Zone，按提供方、账号和 Zone 分别预览与确认。同名 Zone 通过账号区分，文件路由有歧义时要求显式选择。各计划独立返回逐行结果，分别记录服务商操作日志与本地执行历史。文件导入读取 .xls/.xlsx 首表，可导出 .xlsx。原生 `certimate.dns.zone` v1 归档另存类型、分组与来源标识。每个预览计划最多 200 项。不同提供方的记录类型和元数据由各目标能力校验。批量改名、改类型和改优先级使用同一原生替换校验，执行后回读。执行中断时依据持久化摘要复核。 |
| Cloudflare · SaaS 与 Tunnel | [管理 API](../internal/cfmanagement/)、[Cloudflare 管理页](../ui/src/pages/cfmanagement/)、[SDK](../pkg/sdk3rd/cloudflare/) | Custom Hostnames、验证记录、fallback、DCV，以及 Tunnel 的连接信息、公共主机名与路由均有对应源码。删除和回读涉及 Zone、Cloudflare 账号及 Tunnel 三种身份。真实 Cloudflare 套餐、账户权限与边缘生效仍待验。 |
| Dmonitor、Schedule · 容灾与定时变更 | [任务及心跳 API](../internal/dnsautomation/api.go)、[任务执行测试](../internal/dnsautomation/engine_test.go) | 任务保存目标与运行状态，执行前重查账号和 Zone。用例覆盖连续失败及恢复阈值、冷却、租约过期、撤销授权、读回与避免重复写。探测目标须列入管理员配置的 `CERTIMATE_DNS_PROBE_IPS` 并对应在管记录。可用协议为 Ping、HTTP、HTTPS 以及端口 80/443 的 TCP。外部公共探测节点、线路故障、长时间调度及消息送达待环境验收。 |
| Optimizeip · 数据源与优选 | [候选、配额、预览与执行](../internal/dnsoptimize/)、[优选测试](../internal/dnsoptimize/service_test.go) | 选择 CDN、地址族和线路后按预览确认变更，可保存任务和查看历史。用例覆盖候选数据、变更作用域、回读及调度持久化。各源的实时配额、可用地址族和线路效果取决于供应商。 |
| Cert · 签发、续期、验证、下载 | [商业证书订单](../internal/dnscert/)、[DNS-01 执行器](../internal/workflow/engine/executor_bizapply.go)、[证书工作流](../internal/certacme/) | 上游可选商业签发商为阿里云、腾讯云、UCloud；火山引擎在固定上游只有驱动源码。订单、域名验证、材料入库、续期和吊销有独立路径。商业订单只接收与订单完全一致的单一 DNS 身份，按签发商选择密钥算法。控制台可逐项确认批量删除草稿、重新申请以及启用或停用自动续期。旧图和 `providerAccessId` 按原样读取。HTTP 模拟回执、合成证书与数据库事务测试分别覆盖不同阶段；实际申购、签发、清理和吊销需按签发商验收。 |
| Cert · 部署账户、任务与处理 | [部署页面](../ui/src/pages/dnscert/CertificateDeployments.tsx)、[部署调度](../internal/dnsmcp/cert_deploy_schedule.go)、[工作流部署工厂](../internal/certmgmt/deployers/)、[MCP 部署任务](../internal/dnsmcp/cert_deploy.go) | 管理员可从「DNS 解析管理 → 证书部署任务」、证书订单或首页进入，选择订单、目标账号和已发布工作流中的部署节点，查看状态、调整绑定、暂停、重置或确认执行。新建任务默认暂停，启用后可手动执行。自动部署另行显式开启，可选择跟随已启用的续期系列。每次启动保留当时的订单、目标和结果等元数据。AMH、腾讯云 TKE、七牛证书库及网宿 CDN Pro 等实现见下方 51 项驱动对照。真实面板版本、云产品资源绑定和热重载要按子产品核对。 |
| Auth、User · 用户、域名授权、登录与审计 | [成员、工作区、Zone 授权与单域链接](../internal/dnsauth/)、[管理员登录与安全设置](../ui/src/pages/settings/SettingsAdminSecurity.tsx)、[服务端策略](../internal/dnsidentity/admin_login.go) | 跨工作区与单域授权按可见域计数、分页和校验读写。进程用例验证权限撤销对已登录成员生效，且跨账号同名域、已停账号无法产生模拟提供方调用。管理员在「设置 → 账号 → 管理员登录安全」启用图形验证码或登记验证器。图形验证码初始关闭，密码失败按来源累计，已登记的验证器在发放管理员会话前校验一次性动态口令。成员 TOTP、密码、单域链接及会话失效有独立用例。外部身份提供方登录仍待验。 |
| Mcp 与签名 API | [协议入口](../internal/dnsmcp/routes.go)、[工具声明](../internal/dnsmcp/schema.json)、[密钥与角色测试](../internal/dnsmcp/auth_test.go) | 嵌入声明有 28 个工具、124 个动作，协议发现与实际动作执行分别核对。实际工具列表按调用角色、授权动作与 Zone 构建。10 条签名 HTTP 入口中，三类普通读取接受原版签名。六个写入口、证书私钥导出以及域名详情中申请一次性登录链接均须 v2 签名。签名更新和 MCP 记录管理复用原生替换校验，回读确认后返回实际记录 ID。委托密钥管理账号时，只允许探测固定服务商端点。自建 DNS 端点由本地管理员配置。[签名与权限](dnsmgr-interfaces.zh-CN.md) |
| Qqbot、System · 通知与设置 | [QQ/OIDC/登录策略](../internal/dnsidentity/)、[通知渠道与测试](../internal/notify/notifiers/)、[设置](../ui/src/pages/settings/) | SendCloud、阿里云 DirectMail、WxPusher 与原有 Certimate 渠道使用同一套授权管理。QQ 签名回调、绑定、目的地隔离和模拟回执有用例。邮件与各聊天平台的实际收件人、告警及恢复通知需逐事件验收。 |
| Index · 管理员首页与外观 | [DNS 运行概览](../ui/src/pages/dashboard/DNSOverview.tsx)、[聚合接口](../internal/dnsmcp/overview.go)、[外观设置](../ui/src/pages/settings/SettingsAppearance.tsx) | 管理员首页展示域名、定时变更、容灾与主备状态、保存的优选任务及最近任务结果、商业证书订单及到期、部署状态，并链接对应业务入口。概览在查询前校验管理员会话，使用本地状态和调度心跳。「设置 → 外观 → 站点默认主题」可选浅色、暗黑或自动（跟随系统）。登录页和采用站点默认主题的浏览器读取此设置，浏览器可保留独立选择。 |
| Install、System · 安装、更新及维护 | [应用入口](../main.go)、[设置与诊断](../ui/src/pages/settings/)、[数据库迁移](../migrations/) | 首次运行以 PocketBase 初始化，升级时重用原数据库，后台调度跟随主程序。管理员可保存实例 DNS 代理并测试固定目标的连通性。安装、升级和定期任务走原生进程，维护入口见下文运维差异。完整嵌入 UI 的 Linux 候选程序已通过空库启动、旧库升级、权限与记录操作以及重启的四阶段离线验收。[代理设置](../internal/dnsproxysettings/) · [进程验收](../tests/integration/acceptance.py) |
| 从 DNSMgr 迁移 | [迁移命令](../cmd/dnsmgr-migrate/)、[清单、预览与导入](../internal/dnsmigrate/) | [迁移手册](dnsmgr-migration.zh-CN.md)逐项列出 17 张来源表以及落库、暂存、仅计数的区别。本地 MariaDB 11.8.6 使用 schema 1049 和合成数据完成只读导出。按源身份去重并绑定本机授权。管理员可显式确认成员映射和直接 Zone 授权，也可在同一事务登记已核对的别名、暂停任务、证书及部署依赖。历史授权的 `sub` 字段非空时保留待复核。导出排除密码、密钥、证书正文和部署配置。真实历史库的来源数量、对象映射和实际业务状态待核验。 |

以下「接入前快照」中的「缺项」仅描述基线提交 `a67b65a`。其后的逐驱动表已更新至当前实现。

## 接入前快照 · 产品能力

| 能力 | DNSMgr 的操作与数据 | 基线中的 Certimate 路径、状态及待核对行为 |
| --- | --- | --- |
| 多服务商授权 | DNS 账号新增、编辑、验证、删除，显示类型、名称、备注和绑定域名数量 | **部分**。`ui/src/pages/accesses/` 和 `internal/repository/access.go` 管理既有授权。基础 DNS 路由按 access ID 和 provider 取凭据。DNS 专属账号校验、禁用和绑定依赖检查尚需覆盖。 |
| 域名目录 | 从服务商发现域名，按账号导入本地目录、创建远端域名、分页筛选、批量修改备注/通知/删除、分类与别名 | **部分**。`internal/rest/handlers/dns.go` 枚举远端 Zone，各家分页。该提交缺本地选管目录、分类、远端建域和批处理。域名注册日期、到期日期和证书有效期是独立数据。 |
| 基础记录 | 按关键词、主机名、值、类型、线路、状态查询，详情、增删改，支持根域和通配符 | **部分**。三家服务商支持分页、名称查找和创建 A、AAAA、CNAME、TXT。PATCH 修改值和 TTL。记录类型、优先级、线路、状态、标签、备注和代理须按驱动逐项核对。见 `internal/rest/handlers/dns.go`、`pkg/core/dnsmanagement/types.go` 和 `ui/src/pages/dns/DNSManager.tsx`。 |
| DNS 服务商扩展 | 记录备注、启停、URL 转发、ALIAS、MX/SRV/CAA、记录分组、线路、动态最小 TTL、记录日志。阿里云另有权重子域配置，DNSPod 另有域名别名 | **缺项或部分字段可读**。在列表显示代理状态、线路或保留原有设置，仅能证明读取或保留。基线无独立写入口修改分组、权重、域名别名或切换记录状态。 |
| 批量、导入与导出 | 单域/跨域批量新增和编辑值/线路，批量启停、删除、改组和改备注。智能粘贴解析和预览。Excel 导出及 .xls/.xlsx 首表导入、逐行校验与结果 | **部分**。`pkg/sdk3rd/cloudflare/dns.go` 导出整个 Cloudflare Zone 的 BIND 文本。该提交缺三家统一批量服务、Excel 往返、跨域匹配和逐行回执。 |
| 解析检查 | 检测某条解析是否生效，跨域搜索、查询每域可用线路与最小 TTL | **缺项**。有效的上游检测入口是 `Domain::record_check`。`/domain/dnscheck` 虽有路由，固定版本没有同名方法。 |
| 域名到期 | WHOIS 查注册/到期日，失败状态、定期刷新、按距到期天数发送提醒 | **缺项**。`internal/certificate/service.go` 的证书过期管理处理 X.509 有效期。域名日期和通知的上游实现在 `ExpireNoticeService.php` 和 `common.php::getDomainDate`。 |
| Cloudflare for SaaS | Custom Hostnames 列表、增改删、刷新验证、验证记录目标、批量增改删、fallback origin 获取/设置/删除、DCV delegation UUID、默认线路 | **缺项**。基线的 `pkg/sdk3rd/cloudflare/api_customcertificate_*.go` 负责自定义证书的部署。该提交没有 Custom Hostnames 管理入口。 |
| Cloudflare Tunnel | 账号查找、Tunnel 创建/删除/令牌、公共主机名 ingress 与配套 CNAME、CIDR 和 hostname routes | **缺项**。上游 `app/service/CloudflareEnhanceService.php` 分开处理 zone ID 与 account ID，还检查要删除的 CNAME 是否匹配该 Tunnel。 |
| 容灾 | Ping、TCP、HTTP(S) 探测，连续失败和恢复计数、主备值切换、启停解析、条件开启解析、暂停/启用任务、日志和心跳 | **缺项**。基线的工作流 Monitor 节点用于证书监控。DNS 健康探测和记录切换需由任务调度、持久状态、服务商变更和通知共同验证。 |
| 定时切换 | 指定时刻或按天/周/月运行，支持改值、启用、暂停、删除，维护下次执行时间、批量启停/删除 | **缺项**。`internal/scheduler/` 已调度证书工作流。DNS 记录定时操作对应上游 `ScheduleService.php`。 |
| CDN 优选 IP | 定时与手工触发，选择数据源和 CDN，按 IPv4/IPv6、运营商线路与数量同步记录、查看最近状态和许可额度 | **缺项**。上游 `OptimizeService.php` 处理默认/电信/联通/移动线路及增改删。页面列 Cloudflare、CloudFront 和 EdgeOne，WeTest 后端还有 Gcore 分支。不同数据源的地址族和额度能力有差异。 |
| 证书账户、申请和续期 | 账户配置及检查、自动或上传已有证书、SAN/通配符、RSA/ECC、DNS 验证、签发、吊销、续期、订单重置与过程日志 | **部分**。已有 `internal/certacme/`、`internal/workflow/engine/executor_bizapply.go`、`executor_bizupload.go`、工作流记录及下载/吊销 API。DNSMgr 非 ACME 免费证书申购、订单状态/批量重置和外部订单 API 需单列。 |
| 验证委派 | 管理用于证书验证的域名与 CNAME 映射，生成目标、检查委派、自动添加/回收挑战记录 | **部分**。`internal/certacme/client_obtain.go` 可配置是否跟随 CNAME。基线没有 DNSMgr 的本地委派条目管理和检查页面。DNS-01 并发、清理、服务商可见性需各自验证。 |
| 证书下载和部署 | 下载证书链、私钥及 PFX，手工或自动部署、暂停/启用、改绑证书、重试与过程日志 | **部分**。`internal/certificate/service.go` 提供 PEM/PFX 下载，`internal/certmgmt/deployers/` 接入工作流。51 项上游部署驱动及对应范围见下表。订单/任务 ID 和批量操作的数据模型不同。 |
| 通知 | 告警、恢复、签发、部署和域名到期事件。SMTP、SendCloud、阿里云邮件、微信公众号模板、Telegram、QQ、钉钉、飞书、企业微信、自定义 Webhook，含测试发送 | **部分**。`pkg/core/notifier/providers/` 提供 email、telegrambot、dingtalkbot、larkbot、wecombot、webhook 等，`internal/rest/handlers/notifications.go` 提供测试入口。还需逐事件验证收件人、模板和送达。SendCloud/阿里云邮件 API、微信公众号模板、QQ 签名回调与绑定未在该提交接入。 |
| 用户及域名权限 | 管理员、普通用户与单域登录者，用户增改删、停用、分配域名、API 开关/密钥；列表、日志、详情、修改受权限约束 | **缺项**。基线的 `internal/rest/routes/routes.go` 给应用路由注册 `RequireSuperuserAuth`。管理员能够管理该实例。普通用户、域名清单、单域访问及委派凭据缺独立入口。 |
| 登录与安全设置 | 密码、验证码、失败限制、TOTP 生成/绑定/关闭及登录挑战、退出、密码修改、CLI 重置；域名单独快捷登录链接 | **部分**。`ui/src/repository/admin.ts` 和设置页支持管理员密码登录/修改。尚缺 DNSMgr 的图形验证码、按域快捷登录、普通用户 TOTP 流程及其重置。核对每个入口要区分普通用户、域名链接、机器调用和管理员。 |
| 外部 HTTP API | 10 条签名 POST，包含域名列表/详情和登录链接、记录列表/新增/更新/删除/启停/备注/批量、证书订单详情 | **缺兼容层**。基线有应用自己的 REST API。原调用方还依赖用户 API 开关、签名、时间窗口、请求字段、响应及域名权限。能从浏览器调用 REST 不能推导旧 IDC 客户端可用。 |
| MCP | JSON-RPC 初始化、版本协商、通知与批请求、工具枚举、按动作检查权限、控制器调用、来源检查 | **缺项**。参考工具按域名、记录、Cloudflare、任务、证书分组，所有 124 个动作见入口索引。 |
| 管理与运维 | 首页统计、主题、清缓存、密码与登录设置、日志筛选、代理配置与测试、cron 心跳/外部触发、安装和在线更新 | **部分**。Certimate 使用单二进制、嵌入 UI、PocketBase 迁移，有 dashboard、外观、诊断和持久化设置。DNSMgr 的管理日志范围、代理测试、cron 调用、PHP/MySQL 安装及在线更新为独立操作。 |
| 迁移 | DNSMgr 以 17 张表维护授权、域名、用户、记录相关元数据、任务、证书及依赖 | **缺项**。Certimate 原生 PocketBase 升级与从 DNSMgr 导入是两个流程。跨系统迁移需逐项验证原始 ID 关系、授权/密钥处理、重复导入和任务启用状态。 |

## DNS 管理驱动逐项对照

下表的扩展取自 DNSMgr 的每家驱动配置。它列出上游标注的可选项，公用接口还包含验证账号、分页列域、按主机名查记录、详情、增改删、线路、最小 TTL。各驱动会按服务商能力返回数据或报告不支持。Certimate 的 DNS-01 列给出签发时处理 TXT 挑战的独立模块。当前管理列指向服务端实现和离线协议用例。记录编辑器按驱动公布的能力选择类型、TTL 和可改字段，实际账号计划会进一步限制可写字段。[当前管理工厂](../internal/dnsmanagement/factory.go) · [类型及字段](../pkg/core/dnsmanagement/provider_capabilities.go)。[DNSMgr 注册表](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/DnsHelper.php) · [接口定义](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/DnsInterface.php)

| 上游驱动 | 上游登记的可选行为 | Certimate DNS-01 目录 | 当前管理实现与离线证据 |
| --- | --- | --- | --- |
| [阿里云（aliyun）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/dns/aliyun.php) | 独立备注、启停、转发、服务商日志、建域、排序、ALIAS、记录分组、子域名权重管理 | [aliyun](../pkg/core/certifier/challengers/dns01/aliyun/) | [实现](../internal/dnsmanagement/aliyun.go) · [用例](../internal/dnsmanagement/groups_advanced_test.go)。资源组、分组、权重子域和操作日志。 |
| [腾讯云（dnspod）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/dns/dnspod.php) | 独立备注、启停、转发、服务商日志、记录权重、建域、排序、记录分组、域名别名 | [tencentcloud](../pkg/core/certifier/challengers/dns01/tencentcloud/) | [实现](../internal/dnsmanagement/tencent.go) · [用例](../internal/dnsmanagement/groups_advanced_test.go)。线路、权重、记录分组、域名别名和操作日志。 |
| [华为云（huawei）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/dns/huawei.php) | 随记录写备注、启停、记录权重、建域、排序 | [huaweicloud](../pkg/core/certifier/challengers/dns01/huaweicloud/) | [实现](../internal/dnsdrivers/huawei/huawei.go) · [用例](../internal/dnsdrivers/huawei/huawei_test.go)。按记录集操作，独立记录修改保留同组其他值。 |
| [百度云（baidu）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/dns/baidu.php) | 随记录写备注、建域、客户端分页 | [baiducloud](../pkg/core/certifier/challengers/dns01/baiducloud/) | [实现](../internal/dnsdrivers/baidu/baidu.go) · [用例](../internal/dnsdrivers/baidu/baidu_test.go)。游标分页，建域后读回。 |
| [西部数码（west）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/dns/west.php) | 启停 | [westcn](../pkg/core/certifier/challengers/dns01/westcn/) | [实现](../internal/dnsdrivers/west/provider.go) · [用例](../internal/dnsdrivers/west/provider_test.go)。签名表单和记录启停。 |
| [火山引擎（huoshan）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/dns/huoshan.php) | 随记录写备注、启停、记录权重、建域 | [volcengine](../pkg/core/certifier/challengers/dns01/volcengine/) | [实现](../internal/dnsdrivers/huoshan/provider.go) · [用例](../internal/dnsdrivers/huoshan/provider_test.go)。线路、权重、备注、启停与建域。 |
| [京东云（jdcloud）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/dns/jdcloud.php) | 启停、转发、记录权重、建域 | [jdcloud](../pkg/core/certifier/challengers/dns01/jdcloud/) | [实现](../internal/dnsdrivers/jdcloud/provider.go) · [用例](../internal/dnsdrivers/jdcloud/provider_test.go)。域内记录 ID、URL 转发、MX 优先级与建域。 |
| [DNSLA（dnsla）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/dns/dnsla.php) | 启停、转发、记录权重、建域 | [dnsla](../pkg/core/certifier/challengers/dns01/dnsla/) | [实现](../internal/dnsdrivers/dnsla/dnsla.go) · [用例](../internal/dnsdrivers/dnsla/dnsla_test.go)。区域创建、线路、权重与逐区变更。 |
| [青云（qingcloud）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/dns/qingcloud.php) | 启停、记录权重 | [qingcloud](../pkg/core/certifier/challengers/dns01/qingcloud/) | [实现](../internal/dnsdrivers/qingcloud/mutate.go) · [用例](../internal/dnsdrivers/qingcloud/provider_test.go)。线路、权重、建域后读回和空回执处理。 |
| [宝塔域名（bt）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/dns/bt.php) | 随记录写备注、启停、记录权重、建域 | 无专用模块 | [实现](../internal/dnsdrivers/bt/bt.go) · [用例](../internal/dnsdrivers/bt/bt_test.go)。签名、账号 ID、建域和记录操作。 |
| [Cloudflare（cloudflare）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/dns/cloudflare.php) | 随记录写备注、启停、建域、排序 | [cloudflare](../pkg/core/certifier/challengers/dns01/cloudflare/) | [实现](../pkg/sdk3rd/cloudflare/dns.go) · [用例](../pkg/sdk3rd/cloudflare/domain_advanced_test.go)。账号限定、Token/Global API Key、代理、备注、记录启停。 |
| [AWS Route 53（aws）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/dns/aws.php) | 建域、客户端分页 | [aws-route53](../pkg/core/certifier/challengers/dns01/aws-route53/) | [实现](../internal/dnsdrivers/aws/aws.go) · [用例](../internal/dnsdrivers/aws/aws_test.go)。按值更新 RRset，保留其他值，受管路由类型只读。 |
| [NameSilo（namesilo）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/dns/namesilo.php) | 客户端分页 | [namesilo](../pkg/core/certifier/challengers/dns01/namesilo/) | [实现](../internal/dnsdrivers/namesilo/provider.go) · [用例](../internal/dnsdrivers/namesilo/provider_test.go)。更新后采用服务商返回的新 ID。 |
| [HE DNS（henet）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/dns/henet.php) | 客户端分页、ALIAS | 无专用模块 | [实现](../internal/dnsdrivers/henet/provider.go) · [用例](../internal/dnsdrivers/henet/provider_test.go)。面板登录、记录管理，动态更新记录只读。 |
| [Spaceship（spaceship）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/dns/spaceship.php) | 转发、ALIAS | [spaceship](../pkg/core/certifier/challengers/dns01/spaceship/) | [实现](../internal/dnsdrivers/spaceship/provider.go) · [用例](../internal/dnsdrivers/spaceship/provider_test.go)。ALIAS 及同名多值合并，上游声明的 URL 转发缺少写入编码。 |
| [PowerDNS（powerdns）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/dns/powerdns.php) | 随记录写备注、启停、建域、客户端分页、ALIAS | [powerdns](../pkg/core/certifier/challengers/dns01/powerdns/) | [实现](../internal/dnsdrivers/powerdns/powerdns.go) · [用例](../internal/dnsdrivers/powerdns/powerdns_test.go)。RRset 及同组值保护。备注和 TTL 为集合级。 |
| [Technitium（technitium）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/dns/technitium.php) | 随记录写备注、启停、建域、客户端分页 | [technitiumdns](../pkg/core/certifier/challengers/dns01/technitiumdns/) | [实现](../internal/dnsdrivers/technitium/provider.go) · [用例](../internal/dnsdrivers/technitium/provider_test.go)。命名区域、分组内单值修改、备注和启停，根区域除外。 |
| [阿里云ESA（aliyunesa）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/dns/aliyunesa.php) | 随记录写备注 | [aliyun-esa](../pkg/core/certifier/challengers/dns01/aliyun-esa/) | [实现](../internal/dnsdrivers/aliyunesa/aliyunesa.go) · [用例](../internal/dnsdrivers/aliyunesa/aliyunesa_test.go)。NS 接入站点、资源组、代理、备注。多地址记录受限。 |
| [腾讯云EO（tencenteo）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/dns/tencenteo.php) | 启停、记录权重、排序 | [tencentcloud-eo](../pkg/core/certifier/challengers/dns01/tencentcloud-eo/) | [实现](../internal/dnsdrivers/tencenteo/provider.go) · [用例](../internal/dnsdrivers/tencenteo/provider_test.go)。NS 接入、国内或国际端点、启停、线路和权重。 |
| [同系统对接（dnsmgr）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/dns/dnsmgr.php) | 随记录写备注、启停、转发、记录权重 | 无专用模块 | [实现](../internal/dnsdrivers/dnsmgr/dnsmgr.go) · [用例](../internal/dnsdrivers/dnsmgr/dnsmgr_test.go)。访问已配置的对端账号，记录读写受对端接口协议限制。 |
| [GoEdge智能DNS（goedge）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/dns/goedge.php) | 随记录写备注、启停、记录权重、建域 | 无专用模块 | [实现](../internal/dnsdrivers/goedge/records.go) · [用例](../internal/dnsdrivers/goedge/goedge_test.go)。DNS 集群和账户范围、线路、权重与建域。 |
| [dynv6（dynv6）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/dns/dynv6.php) | 注册表未标注可选项 | [dynv6](../pkg/core/certifier/challengers/dns01/dynv6/) | [实现](../internal/dnsdrivers/dynv6/provider.go) · [用例](../internal/dnsdrivers/dynv6/provider_test.go)。域内记录操作，TTL 固定 600。 |
| [Dynadot（dynadot）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/dns/dynadot.php) | 客户端分页、显性与隐性 URL 转发 | [dynadot](../pkg/core/certifier/challengers/dns01/dynadot/) | [实现](../internal/dnsdrivers/dynadot/provider.go) · [写回用例](../internal/dnsdrivers/dynadot/provider_test.go) · [异常用例](../internal/dnsdrivers/dynadot/validation_test.go)。支持 A、AAAA、CNAME、TXT、MX、子域 SRV、REDIRECT_URL 和 FORWARD_URL。 |

Dynadot 管理凭据只需 API3 的 `apiKey`，DNS-01 还需要 REST v2 的 `apiSecret`。未使用 Dynadot DNS 的域名不能通过此驱动切换名称服务器。[API3 的 set_dns2](https://www.dynadot.com/domain/api-commands) 会替换整区记录。新增或在主域与子域之间移动时，目标侧上限为主域 20 条、子域合计 100 条。已有记录超限时仍可读取、原地修改和删除。全区 TTL 设置时最低 300 秒，缺省 3600 秒。记录列表即使筛选为空也返回当前全区 TTL。管理台新增、省略 TTL 的 MCP 新增和临时证书验证记录沿用当前 TTL，显式设置会改变整个区域。

驱动在进程内按域名加锁，写回时保留邮件转发、原有跳转代码和隐性转发标题。普通写入以 API3 回执为准，富编辑最多回读三次，核验目标记录及关联的同名记录。完全重复的记录按出现顺序编号，可逐条编辑或删除。操作后请刷新列表获取剩余副本的 ID。内容变更后需使用返回的新 ID，迁移时不沿用 DNSMgr 的合成记录 ID。优选 IP 仅支持默认线路。MCP 使用 `type=1`，用电信源数据更新默认线路。

原生记录接口在列表返回 `edit`，富编辑通过 `PATCH /api/dns/{provider}/{access}/zones/{zone}/records/{record}` 重新核对授权、记录快照、同名冲突以及写后状态。在签名 API 的 `POST /api/record/update/{id}` 和 MCP 的 `record_manage` 中使用同一套原生替换校验。仅在确认远端状态后返回实际记录 ID。远端回执不明确时返回冲突或待复核状态，调用方可回读最新记录。[路由用例](../internal/rest/handlers/dns_record_edit_test.go) · [公共校验](../pkg/core/dnsmanagement/record_edit_verify.go)

| 原生记录改动范围 | 涉及驱动 |
| --- | --- |
| 改名、改类型及支持类型的优先级 | 阿里云、DNSPod、Cloudflare、华为云、百度云、火山引擎、京东云、DNSLA、青云、宝塔域名、AWS Route 53、HE.net、PowerDNS、腾讯 EdgeOne、GoEdge、Dynadot。华为云的原生替换要求单值 RRset。AWS 与 PowerDNS 按值修改并保留其他成员。火山引擎限制共享 TTL 和加权类型切换，宝塔域名限制无法同时表达优先级和权重的转换。 |
| 改名和优先级 | NameSilo、Technitium、dynv6。 |
| 改类型和优先级 | 西部数码。 |
| 优先级 | 阿里云 ESA 的 MX 记录。名称和类型为服务商不可变字段。 |
| 根据对端能力 | DNSMgr 同系统对接。同分支 V2 通过对端发布的能力、原生记录快照和实际 ID 写入。旧对端仅使用能确认记录 ID 保持稳定的提供方能力。 |
| 常规记录管理 | Spaceship 支持现有 CRUD。服务商的添加及 TTL 更新接口缺少原生记录身份替换能力。 |

Cloudflare 将代理状态放在 `Line`，通过重命名记录模拟暂停。DNSPod 的域名别名和 ALIAS 记录分别操作域名和资源记录。

## 证书签发与部署逐项对照

DNSMgr 注册的 8 个签发渠道中有 5 个属于 ACME。Certimate 在签发客户端选 CA，在另一份注册表中选择 DNS-01 服务商。云证书仓库上传和部署也有自己的注册表。[DNSMgr 渠道注册表](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/CertHelper.php) · [Certimate CA 选择](../internal/certacme/ca.go) · [Certimate EAB](../internal/certacme/eab.go)

[DNSMgr #604](https://github.com/netcccyun/dnsmgr/commit/e10581732cf6df4551dd7d2b8bb89225363ab239) 对应[商业证书算法策略](../internal/dnscert/order.go)及 [MCP 参数处理](../internal/dnsmcp/cert_order_manage.go)。新建订单默认 RSA。MCP 切换密钥类型并省略 `keysize` 时，优先 RSA-3072 或 ECDSA P-384，缺少首选项时采用该系列最大可用长度。仅编辑其他字段时保留原选择。工作流的新 ACME 申请默认 EC384。

| 签发商 | RSA 可选位数 | ECC 可选曲线 | 默认 RSA / ECC |
| --- | --- | --- | --- |
| 阿里云 | 2048、3072、4096 | P-256 | 3072 / P-256 |
| UCloud | 2048、3072 | P-256、P-384 | 3072 / P-384 |
| 腾讯云、火山引擎适配器 | 2048 | P-256 | 2048 / P-256 |

| DNSMgr 签发驱动 | 当前业务入口与限制 |
| --- | --- |
| [letsencrypt](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/cert/letsencrypt.php) | 正式和 staging 目录通过 ACME 工作流选择。 |
| [zerossl](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/cert/zerossl.php) | ACME 工作流支持手填 EAB 或通过 ZeroSSL 官方接口取得 EAB。[EAB 客户端](../internal/certacme/eab.go) |
| [google](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/cert/google.php) | Google Trust Services 正式及测试环境支持手填 EAB，或使用 Google Cloud 项目和服务账号通过 Public CA API 获取一次性 EAB。生成的 ACME 账号按项目、环境和联系邮箱复用。[官方 API 客户端](../internal/certacme/eab_google.go) |
| [litessl](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/cert/litessl.php) | LiteSSL ACME 目录及手填 EAB。 |
| [customacme](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/cert/customacme.php) | 管理员提供目录和可选 EAB，走原生 ACME 工作流。 |
| [tencent](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/cert/tencent.php) | 免费 DV 订单支持申请、DNS 验证、下载与吊销。[订单](../internal/dnscert/tencent.go) · [模拟生命周期](../internal/dnscert/issuer_adapters_test.go) |
| [aliyun](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/cert/aliyun.php) | 从已有额度选择空闲实例，使用联系人和实例提交申请。[订单](../internal/dnscert/aliyun.go) · [实例选择与回执用例](../internal/dnscert/issuer_adapters_test.go) |
| [ucloud](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/cert/ucloud.php) | 免费 DV 订单要求联系人字段，验证 DNS、下载签名存储对象并校验档案。[订单](../internal/dnscert/ucloud.go) · [协议与档案用例](../internal/dnscert/ucloud_test.go) |
| [huoshan](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/cert/huoshan.php) | 固定上游未列入可选渠道。分支保留适配器和离线协议用例，商业订单工厂仅开放前三家。[工厂](../internal/dnscert/order.go) · [适配器](../internal/dnscert/volcengine.go) |

下表按 51 个上游文件逐个定位 Certimate 的部署入口。带「用例」的链接给出本分支新增离线验证；其余行是原生模块的源码映射。云厂商的每种资源、服务版本和证书替换语义仍需单独验收。[DNSMgr 部署配置](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/DeployHelper.php) · [Certimate 部署工厂](../internal/certmgmt/deployers/) · [部署驱动](../pkg/core/deployer/providers/)

| DNSMgr 部署驱动 | Certimate 对应路径（相对 `pkg/core/deployer/providers/`）及差异 |
| --- | --- |
| [宝塔面板（btpanel）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/btpanel.php) | [baotapanel](../pkg/core/deployer/providers/baotapanel/)、[baotapanel-console](../pkg/core/deployer/providers/baotapanel-console/) 覆盖原生站点、反代、面板、Docker 站点和已安装邮局插件的具体域名。Docker 与邮局通过面板签名能力更新。[协议用例](../pkg/core/deployer/providers/baotapanel/managed_sites_test.go) |
| [宝塔Win极速版（btwin）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/btwin.php) | [baotapanelgo](../pkg/core/deployer/providers/baotapanelgo/)、[baotapanelgo-console](../pkg/core/deployer/providers/baotapanelgo-console/) 覆盖站点、面板和显式 IIS 域名绑定，选用 Windows 面板授权。[IIS 域名用例](../pkg/core/deployer/providers/baotapanelgo/iis_domains_test.go) |
| [Kangle用户（kangle）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/kangle.php) | 用户虚拟主机证书、单域名证书。 [实现](../pkg/core/deployer/providers/dnsmgr-panels/kangle.go) · [用例](../pkg/core/deployer/providers/dnsmgr-panels/panels_test.go) |
| [Kangle管理员（kangleadmin）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/kangleadmin.php) | 管理员选择虚拟主机或更新面板证书。 [实现](../pkg/core/deployer/providers/dnsmgr-panels/kangle.go) · [用例](../pkg/core/deployer/providers/dnsmgr-panels/panels_test.go) |
| [雷池WAF（safeline）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/safeline.php) | [safeline](../pkg/core/deployer/providers/safeline/) |
| [堡塔云WAF（btwaf）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/btwaf.php) | [baotawaf](../pkg/core/deployer/providers/baotawaf/)、[baotawaf-console](../pkg/core/deployer/providers/baotawaf-console/) |
| [Cdnfly（cdnfly）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/cdnfly.php) | [cdnfly](../pkg/core/deployer/providers/cdnfly/) |
| [LeCDN（lecdn）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/lecdn.php) | [lecdn](../pkg/core/deployer/providers/lecdn/) |
| [GoEdge（goedge）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/goedge.php) | [goedge](../pkg/core/deployer/providers/goedge/)、[flexcdn](../pkg/core/deployer/providers/flexcdn/) |
| [南墙WAF（uusec）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/uusec.php) | 登录后按明确证书 ID 和名称更新。 [实现](../pkg/core/deployer/providers/dnsmgr-edge/panels.go) · [用例](../pkg/core/deployer/providers/dnsmgr-edge/deployer_test.go) |
| [SamWaf（samwaf）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/samwaf.php) | [samwaf](../pkg/core/deployer/providers/samwaf/)、[samwaf-console](../pkg/core/deployer/providers/samwaf-console/) |
| [1Panel（opanel）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/opanel.php) | [1panel](../pkg/core/deployer/providers/1panel/)、[1panel-console](../pkg/core/deployer/providers/1panel-console/) |
| [MW面板（mwpanel）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/mwpanel.php) | 逐站或控制台证书更新。 [实现](../pkg/core/deployer/providers/dnsmgr-hosts/mwpanel.go) · [用例](../pkg/core/deployer/providers/dnsmgr-hosts/mwpanel_test.go) |
| [AcePanel（acepanel）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/acepanel.php) | [ratpanel](../pkg/core/deployer/providers/ratpanel/)、[ratpanel-console](../pkg/core/deployer/providers/ratpanel-console/)。面板同名，3.x API 版本仍需核对。 |
| [耗子面板（ratpanel）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/ratpanel.php) | [ratpanel](../pkg/core/deployer/providers/ratpanel/)、[ratpanel-console](../pkg/core/deployer/providers/ratpanel-console/) |
| [小皮面板（xp）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/xp.php) | 列出站点并按唯一站点 ID 安装。 [实现](../pkg/core/deployer/providers/dnsmgr-edge/panels.go) · [用例](../pkg/core/deployer/providers/dnsmgr-edge/deployer_test.go) |
| [AMH（amh）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/amh.php) | 通过 AMH 7.3 面板的 HTTPS 密码登录、隔离会话和 CSRF 字段，检查指定环境与站点的导入表单后提交证书。出现额外交互认证、目标不匹配或回执不明确时停止。真实面板版本和对外证书热重载待验。[实现](../pkg/core/deployer/providers/dnsmgr-panels/amh.go) · [用例](../pkg/core/deployer/providers/dnsmgr-panels/amh_test.go) |
| [CloudPanel（cloudpanel）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/cloudpanel.php) | 登录及签发材料导入使用会话和 CSRF；出现额外交互认证时停止。 [实现](../pkg/core/deployer/providers/dnsmgr-panels/cloudpanel.go) · [用例](../pkg/core/deployer/providers/dnsmgr-panels/panels_test.go) |
| [DirectAdmin（directadmin）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/directadmin.php) | 通过证书安装 API 逐域提交。 [实现](../pkg/core/deployer/providers/dnsmgr-panels/api_panels.go) · [用例](../pkg/core/deployer/providers/dnsmgr-panels/panels_test.go) |
| [群晖面板（synology）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/synology.php) | [synologydsm](../pkg/core/deployer/providers/synologydsm/) |
| [Lucky（lucky）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/lucky.php) | 按 SAN 或指定目标匹配，文件映射条目拒绝覆盖。 [实现](../pkg/core/deployer/providers/dnsmgr-edge/panels.go) · [用例](../pkg/core/deployer/providers/dnsmgr-edge/deployer_test.go) |
| [飞牛OS（fnos）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/fnos.php) | 飞牛 OS 使用带主机指纹校验的 SSH 调用管理员预装的无参数证书助手。助手在目标机校验证书和私钥、更新匹配证书、维护数据库及重启服务。真机版本与重载结果待验。[安装及权限](../pkg/core/deployer/providers/dnsmgr-extra/README.md) [实现](../pkg/core/deployer/providers/dnsmgr-extra/fnos.go) · [用例](../pkg/core/deployer/providers/dnsmgr-extra/fnos_test.go) |
| [Nginx Proxy Manager（nginxproxymanager）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/nginxproxymanager.php) | 按指定证书或代理主机绑定更新，包含重载与部分失败用例。 [实现](../pkg/core/deployer/providers/nginxproxymanager/nginxproxymanager.go) · [用例](../pkg/core/deployer/providers/nginxproxymanager/nginxproxymanager_test.go) |
| [Proxmox VE（proxmox）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/proxmox.php) | [proxmoxve](../pkg/core/deployer/providers/proxmoxve/) |
| [K8S（k8s）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/k8s.php) | 写入命名空间内的 TLS Secret，可更新所选 Ingress 的 TLS 绑定。 [实现](../pkg/core/deployer/providers/k8s-secret/ingress.go) · [用例](../pkg/core/deployer/providers/k8s-secret/ingress_test.go) |
| [阿里云（aliyun）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/aliyun.php) | [aliyun-cdn](../pkg/core/deployer/providers/aliyun-cdn/)、[aliyun-esa](../pkg/core/deployer/providers/aliyun-esa/)、[aliyun-clb](../pkg/core/deployer/providers/aliyun-clb/)、[aliyun-oss](../pkg/core/deployer/providers/aliyun-oss/)、[aliyun-waf](../pkg/core/deployer/providers/aliyun-waf/)、[aliyun-fc](../pkg/core/deployer/providers/aliyun-fc/) 上游含 19 个子产品/模式。原生还可定位 DCDN、ESA SaaS、ALB/NLB、API 网关、DDoS、直播、点播、GA、CAS 和 FC 2.0/3.0。[WAF 2.0](../pkg/core/deployer/providers/aliyun-waf/aliyun_waf2.go) 与 WAF 3.0 的云产品接入、CNAME 接入分别核对。 |
| [腾讯云（tencent）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/tencent.php) | [tencentcloud-cdn](../pkg/core/deployer/providers/tencentcloud-cdn/)、[tencentcloud-eo](../pkg/core/deployer/providers/tencentcloud-eo/)、[tencentcloud-clb](../pkg/core/deployer/providers/tencentcloud-clb/)、[tencentcloud-cos](../pkg/core/deployer/providers/tencentcloud-cos/)、[tencentcloud-scf](../pkg/core/deployer/providers/tencentcloud-scf/)、[TKE](../pkg/core/deployer/providers/tencentcloud-tke/)。 上游含 16 种产品/更新模式。TKE 以集群、命名空间和 Secret 标识目标。[SSL 更新](../pkg/core/deployer/providers/tencentcloud-ssl-update/) 支持保留证书 ID 和新建 ID 后替换。[指定资源绑定](../pkg/core/deployer/providers/tencentcloud-ssl-deploy/domain_targets.go) 支持轻量应用服务器实例及云开发 AccessService 环境的指定域名，提交前校验证书覆盖目标，写后核对证书、资源和域名。[协议用例](../pkg/core/deployer/providers/tencentcloud-ssl-deploy/domain_targets_test.go) 各子产品实际回执及生效状态需逐项验收。 |
| [华为云（huawei）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/huawei.php) | [huaweicloud-cdn](../pkg/core/deployer/providers/huaweicloud-cdn/)、[huaweicloud-elb](../pkg/core/deployer/providers/huaweicloud-elb/)、[huaweicloud-waf](../pkg/core/deployer/providers/huaweicloud-waf/) OBS 和仅上传证书分别可定位至 huaweicloud-obs、huaweicloud-scm。 |
| [UCloud（ucloud）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/ucloud.php) | [ucloud-ucdn](../pkg/core/deployer/providers/ucloud-ucdn/) |
| [七牛云（qiniu）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/qiniu.php) | [qiniu-cdn](../pkg/core/deployer/providers/qiniu-cdn/)、[qiniu-kodo](../pkg/core/deployer/providers/qiniu-kodo/) 视频直播另有 [qiniu-pili](../pkg/core/deployer/providers/qiniu-pili/)。[qiniu-sslcert](../pkg/core/deployer/providers/qiniu-sslcert/) 可只上传证书至证书库并返回证书 ID。各产品绑定及真实回执须分别验证。 |
| [多吉云（doge）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/doge.php) | [dogecloud-cdn](../pkg/core/deployer/providers/dogecloud-cdn/) |
| [AxisNow（axisnow）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/axisnow.php) | [axisnow](../pkg/core/deployer/providers/axisnow/) |
| [又拍云（upyun）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/upyun.php) | [upyun-cdn](../pkg/core/deployer/providers/upyun-cdn/) |
| [百度云（baidu）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/baidu.php) | [baiducloud-cdn](../pkg/core/deployer/providers/baiducloud-cdn/)、[baiducloud-blb](../pkg/core/deployer/providers/baiducloud-blb/) 应用型 BLB 及证书上传另有 baiducloud-appblb、baiducloud-cert。 |
| [金山云（ksyun）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/ksyun.php) | [ksyun-cdn](../pkg/core/deployer/providers/ksyun-cdn/) |
| [火山引擎（huoshan）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/huoshan.php) | [volcengine-cdn](../pkg/core/deployer/providers/volcengine-cdn/)、[volcengine-clb](../pkg/core/deployer/providers/volcengine-clb/)、[volcengine-tos](../pkg/core/deployer/providers/volcengine-tos/)、[volcengine-live](../pkg/core/deployer/providers/volcengine-live/)、[volcengine-imagex](../pkg/core/deployer/providers/volcengine-imagex/) 其余模式映射至 volcengine-dcdn、volcengine-alb、volcengine-vod 和 volcengine-certcenter。 |
| [西部数码（west）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/west.php) | 西部数码虚拟主机按目标 FTP 站点安装。 [实现](../pkg/core/deployer/providers/dnsmgr-edge/west.go) · [用例](../pkg/core/deployer/providers/dnsmgr-edge/deployer_test.go) |
| [网宿科技（wangsu）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/wangsu.php) | [wangsu-cdn](../pkg/core/deployer/providers/wangsu-cdn/)、[wangsu-cdnpro](../pkg/core/deployer/providers/wangsu-cdnpro/)、[wangsu-certificate](../pkg/core/deployer/providers/wangsu-certificate/) [CDN Pro 证书版本发布](../pkg/core/deployer/providers/wangsu-cdnpro/certificate.go) 作用于既有证书 ID，并核对生产发布版本。[发布用例](../pkg/core/deployer/providers/wangsu-cdnpro/certificate_test.go) |
| [白山云（baishan）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/baishan.php) | [baishan-cdn](../pkg/core/deployer/providers/baishan-cdn/) |
| [天翼云（ctyun）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/ctyun.php) | [ctcccloud-cdn](../pkg/core/deployer/providers/ctcccloud-cdn/)、[ctcccloud-ao](../pkg/core/deployer/providers/ctcccloud-ao/) 全站加速、函数计算分别可定位至 ctcccloud-icdn、ctcccloud-faas。 |
| [括彩云（kuocai）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/kuocai.php) | 使用登录会话和指定资源更新。 [实现](../pkg/core/deployer/providers/dnsmgr-extra/kuocai.go) · [用例](../pkg/core/deployer/providers/dnsmgr-extra/deployer_test.go) |
| [全栈云（qzyun）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/qzyun.php) | 使用同源控制台的登录及证书操作，按名称或文档 ID 投递并可绑定 CDN 域名。控制台版本需实测。 [实现](../pkg/core/deployer/providers/dnsmgr-extra/qzyun.go) · [用例](../pkg/core/deployer/providers/dnsmgr-extra/qzyun_test.go) |
| [雨云（rainyun）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/rainyun.php) | [rainyun-sslcenter](../pkg/core/deployer/providers/rainyun-sslcenter/)、[rainyun-rcdn](../pkg/core/deployer/providers/rainyun-rcdn/) |
| [uniCloud（unicloud）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/unicloud.php) | [unicloud-webhost](../pkg/core/deployer/providers/unicloud-webhost/) |
| [AWS（aws）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/aws.php) | [aws-cloudfront](../pkg/core/deployer/providers/aws-cloudfront/)、[aws-acm](../pkg/core/deployer/providers/aws-acm/) |
| [Gcore（gcore）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/gcore.php) | [gcore-cdn](../pkg/core/deployer/providers/gcore-cdn/) |
| [Cachefly（cachefly）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/cachefly.php) | [cachefly](../pkg/core/deployer/providers/cachefly/) |
| [SSH服务器（ssh）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/ssh.php) | [ssh](../pkg/core/deployer/providers/ssh/) 提供常规 SSH 交付。[IIS SNI](../pkg/core/deployer/providers/iis/) 通过固定 OpenSSH 子系统使用管理员安装的助手，校验主机指纹和目标授权，更新单个主机名和端口的绑定并回读公开证书指纹。[部署与测试说明](../cmd/certimate-iis-bind/README.md) |
| [FTP服务器（ftp）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/ftp.php) | [ftp](../pkg/core/deployer/providers/ftp/) |
| [S3存储（s3storage）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/s3storage.php) | [s3](../pkg/core/deployer/providers/s3/) |
| [复制到本机（local）](https://github.com/netcccyun/dnsmgr/blob/24c9e1af7c0950a8d225666fcae5c0748397882a/app/lib/deploy/local.php) | [local](../pkg/core/deployer/providers/local/) |

## 运维和协议差异

- Certimate 通过 PocketBase 迁移安装和升级，由主进程调度后台任务。PHP 安装向导、PHP 缓存管理、在线替换应用源码及外部 cron 调用属于 DNSMgr 的运行方式。
- DNSMgr 默认启用图形验证码并以实例锁文件记录登录失败。Certimate DNS 的管理员图形验证码由管理员显式打开，密码失败限制按来源保存。验证器种子使用 `CERTIMATE_DNS_TOTP_KEY` 加密，未设置时使用 PocketBase 配置的加密密钥。服务器操作员可用 `dns-admin-reset totp EMAIL` 移除验证器，或用 `dns-admin-reset password EMAIL` 从标准输入重设密码，两项操作都会撤销会话。`dns-admin-reset unlock` 清除管理员密码失败记录。[恢复命令](../internal/dnsidentity/reset.go)
- 商业证书部署沿用已发布的 Certimate 部署节点。发布图或目标授权变更后需重新确认自动部署。传输结果不明时需核对目标状态并在界面确认后重置。仍显示执行中的任务在启动一小时后才允许重置。重置后需重新启用自动部署。尝试记录只保存执行时的任务、订单、证书与目标标识及结果，管理员在删除任务后仍可按任务 ID 查询历史。[部署状态与记录](../internal/dnsmcp/cert_deploy.go) · [历史查询](../internal/dnsmcp/cert_deploy_admin.go)
- 部署通知使用证书订单配置的通知渠道。每次执行结果至多生成一条本地待发送记录，内容包括订单 ID、部署尝试 ID 和结果。发送失败由通知队列重试，部署执行状态由原尝试记录保留。[通知队列](../internal/dnscert/notification.go)
- Google EAB 经 Public CA API 获取，手填既有 EAB 也可使用。第三方代办和反向代理模式不在此工作流内。面板和远端证书部署使用固定的证书操作、显式目标和相应账号权限。
- 固定版 DNSMgr 的登录、签名 API 和 MCP 均按 `permission.domain` 授权。导入器把历史数据中的非空 `sub` 留在暂存清单供复核，避免推定这类记录可以展开为整个 Zone。明确匹配的成员和直接 Zone 角色可以应用。[迁移手册](dnsmgr-migration.zh-CN.md)
- 搜索、记录集元数据粒度、线路、账号套餐、DNS 发布、ACME 签发和通知送达由各提供方及目标环境决定。逐驱动表中的明确限制是当前代码行为。

## 核验记录

| 证据 | 可复核的范围 |
| --- | --- |
| Go 模块 | 2026-12-28 使用 Go 1.25.14 运行 `go test -mod=readonly ./...`，80 个含测试的包通过。Dynadot 和通用记录编辑器另通过三轮竞态检测。范围包括迁移命令、应用内部包和 SDK 离线用例。[CI 的包选择](../.github/workflows/ci.yml) 接口用例覆盖 v2 签名、nonce、订单导出授权及拒绝委托探测未批准的目标。[接口用例](../internal/dnsmcp/auth_test.go) |
| 浏览器 | 本次通过生产前端构建、10 项 Node 测试及 DNS 账号与商业证书订单的 Chromium 用例。DNS 账号页验证 23 种可选授权及 Dynadot 单密钥提交。订单页验证签发商切换和算法选择。记录变更、跨账号预览、成员权限、接口密钥和证书订单使用合成账号与模拟请求。[账号用例](../tests/browser/dns-accounts.cjs) · [批量用例](../tests/browser/dns-batch.cjs) · [订单用例](../tests/browser/certificate-orders.cjs) |
| DNS 首页 | Go 1.25.14 的合成数据用例覆盖聚合计数、未授权访问、已失效的优选目标和本地只读路径。Chromium 模拟请求覆盖读取失败重试、业务入口跳转和记录服务异常时打开优选历史。[接口用例](../internal/dnsmcp/overview_test.go) · [浏览器用例](../tests/browser/dns-overview.cjs) |
| 管理员登录 | Go 1.26.6 的定向测试及竞态测试覆盖 PocketBase 原生登录、验证码与失败限制、已启用的原生邮件 MFA 后继续校验 TOTP、会话撤销和本地恢复。登录与安全设置的 Chromium 用例使用模拟请求。真实邮件送达需单独验收。[认证用例](../internal/dnsidentity/admin_auth_test.go) · [浏览器用例](../tests/browser/admin-security.cjs) |
| 站点外观 | Go 1.25.14 的离线接口用例覆盖公开读取、匿名和成员写入拒绝、设置校验及重新打开数据库后读取。Chromium 模拟首次访问、管理员保存、成员覆盖和刷新保留，以及系统主题切换。[设置用例](../internal/settings/appearance_test.go) · [浏览器用例](../tests/browser/site-appearance.cjs) |
| 商业证书部署 | Go 离线用例覆盖管理员权限、并发执行互斥、批量操作的事务、自动部署默认关闭、目标变更撤销批准、跟随续期、结果不明时停止和历史保留。通知队列以合成发送器验证执行结果去重。Chromium 模拟请求覆盖分页与筛选、部署目标选择、手工和批量确认、版本冲突、重置及结果日志。[部署用例](../internal/dnsmcp/cert_deploy_admin_test.go) · [通知用例](../internal/dnscert/notification_test.go) · [浏览器用例](../tests/browser/certificate-deployments.cjs) |
| 完整应用进程 | 2026-12-28 使用 v0.4.42 Linux 程序及内嵌 UI 通过四阶段验收。覆盖空库登录、DNS 概览及部署列表的管理员权限、管理员保存并公开读取站点主题、从 v0.4.38 升级并保留凭据和工作流、按域和账号授权的 DNS 记录操作，以及重启后授权与停用持久化。测试使用回环 PowerDNS。[进程验收](../tests/integration/acceptance.py) |
| 构建产物 | 本地验证 Linux 可执行文件，交叉编译 Windows amd64 IIS 助手。标准 GitHub 托管 Ubuntu 26.04 runner 另按 Compose 配方构建镜像，并用临时数据检查镜像入口、首页及健康接口。[PR 检查记录](https://github.com/Xauryan/certimate-dns/pull/1/checks) |
| 真实服务商 | 23 家 DNS 提供方的公网变更、8 个可选渠道的实际签发、51 个上游部署驱动所涉及的远端资源，以及通知送达，均需以各自授权账号和实际结果记录。本次离线核对没有使用真实凭据。 |


- 核对了上游固定提交的注册表、驱动文件、路由与目标方法。150 条路由中的 `/domain/dnscheck` 缺目标方法。`Index::doc` 有方法、无显式路由。`Index::test` 方法体为空。计数保留了这些差异。
- 基础 DNS 管理直接证据来自 [API 处理器](../internal/rest/handlers/dns.go)、[管理页面](../ui/src/pages/dns/DNSManager.tsx)、[Cloudflare HTTP 模拟用例](../pkg/sdk3rd/cloudflare/dns_test.go) 和[浏览器测试源码](../tests/browser/dns-records.cjs)。模拟响应与浏览器拦截能验证请求、表单或结果展示。真实账号的权限、配额、线路行为和公网最终生效需要单独记录。
- 签发与部署的映射依据为注册工厂与供应商实现。每个部署目标的真实验收至少要能确定证书投递到哪个资源、对外实际呈现的证书，以及服务商返回成功后的最终状态。
