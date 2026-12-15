# 受管单节点入口

Linux 上使用单个服务账户控制单个私有目录、一个固定的 Router 映射和本地模型。使用离线依赖构建 burncloud-local-engine 和 burncloud-managed，把两者放在同一目录。已有的 burncloud-fleet 入口保留。

~~~bash
cargo build --offline --locked --manifest-path src/inference/Cargo.toml --bins
cargo build --offline --locked --manifest-path src/fleet/Cargo.toml --bin burncloud-managed
bash bin/postgres python3 -B bin/managed14.py
~~~

复跑脚本自动建立私有目录、临时 PostgreSQL、回环镜像、Router 和定价进程。catalog.json 固定授权清单、SHA-256、来源、版本、租户、回环镜像、硬件要求和 Router 地址。命令行只接收私有目录、独立批准的目录文件摘要、动作和可选搜索词。生产不得以下载后计算的散列自行授权。上游与管理密钥来自不同的 32 字节私有文件，权限须为 0600。

| 动作 | 效果 |
|---|---|
| search 关键词 | 限本租户搜索，返回候选，不预留 |
| fetch、evict | 核验后复用或删除未占用的制品 |
| deploy、resume | 部署目标或仅恢复同一持久化目标 |
| stop、restore | 撤回并清空期望状态，或复核后退出维护 |

控制过程通过服务专有双向管道与可信协调器通信。offer 需要当前价格版本，publish 要求先完成准确路由映射，再返回同一有效价格版本。所有请求应答都必须返回同一个 seq 和正整数 revision。上架由 Rust 进程通过 /admin/v1/catalog 执行。withdraw 在撤下目录后发出，drain 必须等在途请求结束才可应答。控制器每 5 秒复核，接受 deploy、refresh、stop、maintenance 命令。控制通道不得连接外部客户。控制器重开时必须再次提供管道处理旧代次。定价与发布之间没有分布式事务，测试协调器在切换回环端口时重启网关。控制器异常退出后到接管前，目录可能暂留失效入口。

该入口预设 local-text、local-cpu 和 burncloud-bigram 单一映射，必须独占。模型为 CPU 二元预测，显存处理单独在 Compute 验证。没有验证 GPU、真实外部镜像、跨机回收或大模型运行。
