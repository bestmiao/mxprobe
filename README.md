# MX 探针

Cloudflare 面板 + VPS 探针：每 5 秒上报（Google Cloud 机器自动改为每 60 秒上报一次且关闭三网延迟/丢包/线路探测、只上报，省出站流量；其他机器不变） CPU / 内存 / 硬盘 / 速率 / 本月流量 / 运行时间，含三网延迟、丢包与到期时间。

## 安装命令

在 VPS（root）运行，令牌在面板「管理 → 添加服务器」里复制：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/bestmiao/mxprobe/main/install.sh) 令牌
```

接入后在面板改名、设置到期时间。每台机器「设置」里可单独开关三网延迟/丢包、回程线路、流量统计，并选上报间隔（5 秒/20 秒/1 分钟）；保存后下次上报生效，不用重跑命令（旧探针先重跑一次安装命令更新）。回程线路安装后测一次，之后每月测一次。三网延迟 IPv4 测山西省内 DNS；IPv6 没有公开的山西省内 DNS，测的是运营商全国 anycast 最近节点，数值会比到山西低，仅供参考。

## 卸载命令

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/bestmiao/mxprobe/main/install.sh) uninstall
```

管理模式里每台机器可设流量限制：每月上限、计量方式（双向合计/单向取大/只算上传）、重置日、提醒阈值；流量用完后可选只提醒、限速（重置后自动恢复）或自动关机（关机后需手动开机）。公开界面只显示用量进度。限速/关机需要机器上的探针为新版，保存后重跑一次安装命令更新探针。

旧地址 `https://pb.isme.dpdns.org/install.sh` 仍可使用。

纯 IPv6 机器（主机商搭配共享 IPv4 出站）会自动识别为 IPv6：三网延迟/丢包和回程线路只测 IPv6，不测共享出站的 IPv4；双栈徽标显示「双栈」（点击切换 IPv4/IPv6 延迟），单栈显示 IPv4/IPv6。识别不对时在 `/etc/mxprobe.conf` 加 `IP_STACK=dual`（或 `v4`/`v6only`）后重启探针。更新后需在机器上重跑一次安装命令。
