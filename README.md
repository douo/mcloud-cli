# mcloud-cli (`mcloud`)

中国移动云盘命令行工具，适用于 Linux 服务器和 macOS 终端，支持浏览、搜索、上传、下载、文件及回收站管理和家庭云下载。

## 安装

需要 Rust 工具链（Cargo）：

```bash
git clone https://github.com/douo/mcloud-cli.git
cd mcloud-cli
cargo install --path . --locked
```

或仅编译二进制文件（产出位于 `target/release/mcloud`）：

```bash
cargo build --release
```

## 快速开始

### 1. 登录

支持以下几种登录方式，登录成功后会话默认保存在 `~/.config/mcloud-cli/session.json`（请勿将此文件提交或分享给他人）：

**方式 A：网页 Token 登录（无需安装手机或桌面 App）**

1. 在浏览器打开 `https://yun.139.com` 完成登录。
2. 打开浏览器开发者工具（F12 -> Network），复制任意接口请求头中的 `Authorization` 值（以 `Basic ` 开头）。
3. 在终端执行并粘贴：

```bash
mcloud login token
```

**方式 B：终端扫码登录**

```bash
mcloud login qr
```

**方式 C：短信验证码登录**

```bash
mcloud login sms
```

**方式 D：复用本机已登录桌面客户端会话**

```bash
# 在已登录桌面客户端的机器上导出
mcloud session export -o /tmp/mcloud-session.json

# 复制到目标 Linux 服务器后删除本地临时文件
ssh user@server 'mkdir -p ~/.config/mcloud-cli'
scp /tmp/mcloud-session.json user@server:~/.config/mcloud-cli/session.json
rm /tmp/mcloud-session.json
```

**查看与续期会话**

```bash
mcloud session show
mcloud session refresh
```

### 2. 浏览、搜索与容量查询

路径参数同时支持云盘路径（如 `/docs/a.pdf`）和文件 ID（如 `id:<fileId>`）：

```bash
mcloud quota                     # 查看空间用量
mcloud ls / -l --id              # 列出目录（显示大小、时间与 fileId）
mcloud tree / -L 2               # 树形查看目录
mcloud search "关键词" --id       # 搜索个人云盘文件
mcloud stat /path/to/file.mp4    # 查看文件详情与完整路径
mcloud url /path/to/file.mp4     # 输出直链（可配合 curl/aria2c 使用）
```

### 3. 下载

命令别名为 `dl`、`get`：

```bash
mcloud download /path/to/file.mp4 -o ./downloads/
mcloud download /path/to/file.mp4 -o ./downloads/ -c 8   # 指定并发连接数
mcloud download -r /path/to/folder -o ./downloads/       # 递归下载整个目录
mcloud download /path/to/file.mp4 --dry-run              # 仅预览不下载
```

常用参数：`-c` 并发数、`-o` 输出目录或路径、`--cdn` 优先 CDN 节点、`--no-resume` 禁用断点续传、`--overwrite` 覆盖已存在文件、`--no-verify` 跳过校验。

### 4. 上传

命令别名为 `up`、`put`：

```bash
mcloud upload ./archive.tar.gz /backups/
mcloud upload ./large.iso /backups/ -c 4 --part-mib 100
mcloud upload -r ./local_dir /backups/                   # 上传目录本身（创建 /backups/local_dir）
mcloud upload -r ./local_dir/ /backups/                  # 仅上传目录内容（末尾带 /）
mcloud upload -r ./local_dir /backups/ --dry-run         # 仅预览不上传
```

常用参数：
- `-c <N>`：并发分片数（默认 `3`，设为 `1` 则顺序上传）
- `--part-mib <5..512>`：自定义分片大小（单位 MiB）
- `--rename-mode <refuse|auto-rename|force-rename>`：同名冲突策略（默认 `refuse` 报错；`auto-rename` 同内容复用否则改名；`force-rename` / `-f` 强制改名上传新副本）

### 5. 文件与回收站管理

```bash
mcloud mkdir -p /backups/2026
mcloud rename /backups/2026/old.txt new.txt
mcloud cp /backups/2026/new.txt /backups/
mcloud mv /backups/2026/new.txt /backups/archive/
mcloud rm /backups/new.txt -y                # 移入回收站
mcloud rm /backups/new.txt --permanent -y    # 彻底删除（不可恢复）

mcloud trash list                            # 查看回收站
mcloud trash restore <fileId>                # 还原指定条目
mcloud trash delete <fileId> -y              # 彻底删除回收站中指定条目
mcloud trash clear -y                        # 清空回收站（不可恢复）
```

### 6. 家庭云

```bash
mcloud family list
mcloud family ls <cloudId>
mcloud family download <cloudId> <path> <contentId> -o ./downloads/
```

### 7. 全局参数

```bash
mcloud -s /path/to/session.json ls /   # 指定会话文件（也可设环境变量 MCLOUD_SESSION）
mcloud -4 download /a.bin -o ./        # 强制使用 IPv4（也可设环境变量 MCLOUD_IPV4=1）
mcloud --help                          # 查看全部子命令与参数说明
```

## License

MIT — see [LICENSE](LICENSE).
