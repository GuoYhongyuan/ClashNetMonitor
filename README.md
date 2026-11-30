# Clash Net Monitor

一个面向 Windows 11 的轻量常驻网络状态条。默认显示在任务栏上方：

- 当 Mihomo（Clash Verge Rev 的内核）API 可访问时，显示当前节点、节点延迟和经过 Mihomo 的上传/下载速度；
- 节点模式下，状态条显示代理出口城市；左键打开详情可查看实际节点名称和出口公网 IP；
- 当 API 不可访问时，自动切换为本机网络模式，显示活动物理网卡的总上传/下载速度和公网连通性延迟；
- 不进行下载测速，不保存流量历史，默认仅进行低频健康检查。

## 在另一台电脑上使用

从 [Releases](https://github.com/GuoYhongyuan/ClashNetMonitor/releases/latest) 下载 Windows x64 压缩包，解压后运行 `ClashNetMonitor.exe`。如需监控 Clash，请按下方说明填写本机的控制地址和密钥；如未安装 Clash，仍可使用本机网络模式。

Codex 额度是可选功能。请在本机打开并登录 Codex Desktop；工具使用本机 Codex 的认证状态查询额度，不要求在工具里另填账号或令牌。

## 从源码运行

在仓库目录中使用 Python 3.13：

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe .\main.py
```

最终 `.exe` 启动时会为当前用户注册开机自启动；请先把它放到稳定位置，避免随后移动或删除。

右键状态条可打开设置、暂停或退出；左键点击可显示/隐藏详情。默认显示在目标屏幕右下角、任务栏上方 3 像素；如有副屏，优先使用最右侧副屏。若要手动放进任务栏，请在设置中选“手动定位”，再按住 `Alt` 并用左键拖到自己的空白位置；坐标会保存。设置会保存到：

右键菜单采用 Windows 原生菜单，整行文字（含字间空白）可响应点击；设置窗口保持置顶，重复打开会定位到已有窗口。
按住 Alt 后左键拖动整行文字，松手保存位置。拖动时会捕获鼠标，数据刷新不会把文字拉回旧位置。右键菜单的“恢复默认角落位置”会清除手动坐标，重新使用目标屏幕右下角、任务栏上方的自动位置。
自动定位和手动定位均固定显示条右端：内容变长时向左展开，末尾数字保持原位。手动拖动后保存右端坐标，超出屏幕时自动收回到边缘内。

```text
%LOCALAPPDATA%\ClashNetMonitor\settings.json
```

该文件可能包含本机 Clash API 密钥。其他电脑应各自填写配置；请不要上传该文件或在公开 Issue 中粘贴未经脱敏的日志、IP 地址或密钥。

## 首次配置

默认会探测 `127.0.0.1:9090` 和 `127.0.0.1:9097`。“API 地址或端口”可填 `9097`，也可直接粘贴 Clash Verge 显示的 `127.0.0.1:9097`。如 Clash Verge Rev 的“外部控制”启用了密钥，请在“设置”中填入相同的密钥。控制地址必须保持为 `127.0.0.1`，不要为本工具改为 `0.0.0.0`。

“监控策略组”留空时，程序会优先识别常见的 `GLOBAL`、`PROXY`、`Proxy`、`节点选择` 等策略组；建议填入自己实际使用的主策略组名称，以准确显示节点。

## 流量口径

- **节点模式**：显示 Mihomo `/traffic` 的流量，即经过 Clash/Mihomo 的流量。
- **本机模式**：显示活动物理网卡的总流量；VPN/TUN/虚拟网卡会被排除，避免重复计算。

## 资源策略

- 网卡或 Mihomo 速度：1 秒采样一次；内存占用率：5 秒采样一次；
- 检测到 Codex Desktop 正在运行时：每 60 秒读取一次五小时与每周额度余量；读取进程在取得结果后立即退出，不常驻后台；Codex 关闭后，这两项立即隐藏，且不再向 OpenAI 查询；
- Mihomo API 发现：本机模式每 5 秒一次；
- 节点选择：5 秒一次；节点延迟：20 秒一次；
- 出口 IP 地理定位：节点切换时立即一次，其后每 10 分钟一次；
- 本机公网连通性：15 秒一次；
- 无动画、无浏览器内核；窗口只在文字或颜色发生变化时重绘。故障和恢复记录保存在 `%LOCALAPPDATA%\ClashNetMonitor\monitor.log`，最多保留两份约 32 KB 的日志。
- Codex 进程检测只保留已核验的桌面进程；每秒核对其存活与创建时间，退出后重新用 Windows 原生快照查找，不缓存所有系统进程；每次快照及时释放。
- 透明文字使用单通道覆盖率图生成与原版一致的像素；流量连接、Codex 查询管道和读取线程在停止或重配置后明确释放。

## 任务栏停靠的限制

Windows 11 未提供将第三方文字控件真正嵌入 Explorer 任务栏、或可靠读取“任务栏空白区域”的公开接口。本程序默认把文字置于任务栏上方 3 像素，以避免 Explorer 的特殊合成层；不修改系统文件或注入 Explorer。任务栏内显示应使用手动定位，避免遮挡图标。

## 出口位置数据

程序向 `ipwho.is` 发起低频 HTTPS 查询，并且该请求经本机 Mihomo 混合端口转发，以查询当前代理出口 IP 的大致城市。IP 地理定位是数据库推断，不等同于设备实际位置；定位服务不可用时状态条会显示“出口城市未知”，但节点延迟和流量监测不受影响。

## 打包（可选）

当前目录未强制要求安装打包工具。若要制作单文件 exe，可在独立 Python 环境中安装 PyInstaller 后执行：

```powershell
.\.venv\Scripts\python.exe -m pip install pyinstaller
.\.venv\Scripts\python.exe -m unittest -v test_monitor_recovery
if ($LASTEXITCODE -ne 0) { throw "监控恢复测试未通过" }
.\.venv\Scripts\python.exe -m PyInstaller --noconsole --onefile --exclude-module numpy --name ClashNetMonitor main.py
```

打包前应在目标电脑上验证 API 端口、DPI 缩放和任务栏位置。

## 许可证

本项目源码采用 [MIT 许可证](LICENSE)。第三方依赖及打包运行时组件仍适用各自的许可证。本项目不是 Clash Verge、Mihomo 或 OpenAI 的官方产品。
