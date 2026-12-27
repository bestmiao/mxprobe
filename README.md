# MX 探针

Cloudflare 面板 + VPS 探针：每 5 秒上报（Google Cloud 机器自动改为每 60 秒上报一次，省出站流量；其他机器不变） CPU / 内存 / 硬盘 / 速率 / 本月流量 / 运行时间，含三网延迟、丢包与到期时间。

## 安装命令

在 VPS（root）运行，令牌在面板「管理 → 添加服务器」里复制：

```bash
bash <(curl -fsSL --retry 3 https://raw.githubusercontent.com/bestmiao/mxprobe/main/install.sh || curl -fsSL https://cdn.jsdelivr.net/gh/bestmiao/mxprobe@main/install.sh) 令牌
```

接入后在面板改名、设置到期时间。

## 卸载命令

```bash
bash <(curl -fsSL --retry 3 https://raw.githubusercontent.com/bestmiao/mxprobe/main/install.sh || curl -fsSL https://cdn.jsdelivr.net/gh/bestmiao/mxprobe@main/install.sh) uninstall
```

管理模式里每台机器可设流量限制：每月上限、计量方式（双向合计/单向取大/只算上传）、重置日、提醒阈值；流量用完后可选只提醒、限速（重置后自动恢复）或自动关机（关机后需手动开机）。公开界面只显示用量进度。限速/关机需要机器上的探针为新版，保存后重跑一次安装命令更新探针。

旧地址 `https://pb.isme.dpdns.org/install.sh` 仍可使用。
