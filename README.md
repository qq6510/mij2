# mij2 — 自用 Mihomo 域名规则集自动构建仓库

面向 **Mihomo (Clash.Meta)** 的自动化域名规则聚合、清洗、去重与 `.mrs` 二进制编译仓库。通过 GitHub Actions 每日定时拉取多个上游规则源，经零外部依赖的 Python 引擎完成合法性校验、父子域名深度去重与熔断保护后，同步输出二进制 `.mrs` 与纯文本 `.txt` 规则集。

---

## 核心特性

* **双格式产物同步输出**：同时生成高性能二进制规则集（`*.mrs`，适合路由器低内存环境）与纯文本规则集（`txt/*_Mihomo.txt`，便于审阅与 Git Diff 追踪）。
* **严格 Adblock 整域提取（`Ad` 组）**：
  * 强制锚定 `^` 终止符并采用修饰符白名单，避免把路径规则、`$third-party`、`$domain=` 或 `$badfilter` 误扩大为整站封锁。
  * 完整支持同批次 `$badfilter` 撤销、`$important` 优先级分层以及 `@@||` 白名单（含中段通配符的线性 $O(L)$ 无回溯匹配）自动抵消。
  * 采用 $O(1)$ 哈希查找裁剪冷门国家/地区顶级域（ccTLD），同时豁免 `.co`、`.ly`、`.to`、`.us`、`.uk`、`.de`、`.fr`、`.nl`、`.ws` 等全球高频短链与追踪域。
* **Mihomo 语义保真清洗（`AI` / `zhi` / `Proxy` 组）**：
  * 准确区分 `+.domain`（含主域及全部子域）与 `.domain`（仅子域），并执行父子域名与通配符双向交叉去重。
  * 通过安全单标签白名单放行品牌域（`google`、`goog`、`gle`）与 RFC 6761 内网保留域（`lan`、`local`、`localhost`、`internal` 等），同时严防 `com`、`cn` 等通用顶级域混入。
  * `zhi` 组单独启用全段通配保留策略，兼容 `fake-ip-filter` 中的合法多段通配（如 `+.ntp.*.com`、`+.time.*.apple.com`、`+.stun.*.*`、`+.xbox.*.*.microsoft.com`），并拦截局部通配或过宽通配（如 `www.*`、`*.*`）。
* **高可靠构建与安全门禁**：
  * 每次构建前自动运行零依赖 `unittest` 回归测试与 `bash -n` 静态语法检查。
  * 下载 Mihomo 核心工具时强制校验 GitHub Release 官方 `SHA256` 摘要，防范供应链篡改。
  * 内置二级公共后缀黑名单（如 `com.cn`、`co.uk`、中国省级 `.cn`）与**双条件吞并熔断机制**（高占比或单域超阈值吞并立即以退出码 `2` 中止）。
  * 采用 `/dev/shm` 随机临时目录与**两阶段原子归档**：任一上游源下载失败或规则组异常时中止归档，确保仓库现有规则不被半残覆盖。

---

## 仓库目录结构

```text
.
├── .github/
│   └── workflows/
│       └── auto-update.yml        # GitHub Actions 自动化测试、构建与提交工作流
├── script/
│   ├── build-combined-rules.sh    # 并发拉取、清洗、编译与两阶段原子归档调度脚本
│   ├── domain_utils.py            # 公共校验、公共后缀表、O(N log N) 去重熔断与原子 I/O 模块
│   ├── sort-adblock.py            # Adblock 整域提取、区域 TLD 裁剪与白名单抵消脚本
│   └── sort-clash.py              # Mihomo / Clash 域名规则清洗与通配符策略脚本
├── tests/
│   └── test_rules.py              # 零外部依赖 unittest 自动化回归测试套件
├── txt/
│   ├── Ad_Mihomo.txt              # 广告拦截规则（Mihomo domain 文本格式）
│   ├── AI_Mihomo.txt              # AI 服务规则（Mihomo domain 文本格式）
│   ├── Proxy_Mihomo.txt           # 代理分流规则（Mihomo domain 文本格式）
│   └── zhi_Mihomo.txt             # 直连与本地保留规则（Mihomo domain 文本格式）
├── Ad_Mihomo.mrs                  # 广告拦截规则（Mihomo 二进制格式）
├── AI_Mihomo.mrs                  # AI 服务规则（Mihomo 二进制格式）
├── Proxy_Mihomo.mrs               # 代理分流规则（Mihomo 二进制格式）
├── zhi_Mihomo.mrs                 # 直连与本地保留规则（Mihomo 二进制格式）
└── README.md
