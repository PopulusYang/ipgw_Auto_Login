# NEU IPGW 开机自动登录工具

东北大学 IP 控制网关 `ipgw.neu.edu.cn`（深澜 SRun Portal）有线以太网自动登录工具。
以 Windows 服务形式开机自启：检测到是学校有线以太网连接就自动登录；否则直接结束进程。

> 本工具只调用查询/登录相关接口，**代码中不存在任何注销/下线请求**，不会断开当前连接。
> 注意：东北大学目前禁止 `srun_portal` 账号密码直登（会返回“登录失败，请通过统一身份认证进行登录”），
> 因此工具默认走 `pass.neu.edu.cn` 统一身份认证 (tpass/CAS) 登录；配置里的 `password` 填统一身份认证密码。

## 一、认证机制（对 `ipgw.neu.edu.cn` / `pass.neu.edu.cn` 的分析）

### 1. 实际使用的登录方式：统一身份认证 SSO（默认 `login_method: "sso"`）

1. 门户页面 `http://ipgw.neu.edu.cn/srun_portal_sso?ac_id=1` 的脚本请求：
   ```
   GET http://ipgw.neu.edu.cn/v1/srun_portal_sso?ac_id=1
   -> {"code":0,"message":"准备 301 重定向","Redirect":"https://pass.neu.edu.cn/tpass/login?service=http%3A%2F%2Fipgw.neu.edu.cn%2Fsrun_portal_sso"}
   ```
2. `GET` 该统一身份认证登录页（保存 `JSESSIONID` 等 Cookie），页面含隐藏字段 `lt`（登录票据）和 `execution`。
   页面引用的 `/tpass/comm/neu/js/login_neu_new.js` 中固定了 RSA 公钥 `publicKeyStr`（SubjectPublicKeyInfo Base64）。
3. 浏览器 JS `login()` 的逻辑：
   - `rsa = Base64( RSA_PKCS1_v1.5( 账号 + 密码 ) )`（JSEncrypt，2048 位公钥）；
   - `POST https://pass.neu.edu.cn/tpass/login?service=...`，表单字段：
     `un=账号`、`pd=密码`、`rsa=<上述密文>`、`ul=账号长度`、`pl=密码长度`、
     `lt`、`execution`、`_eventId=submit`、`t_un=`、`t_pd=`、`t_c=`。
   - 成功返回 `302 Location: http://ipgw.neu.edu.cn/srun_portal_sso?ticket=ST-...`；
     失败返回 200 登录页并在页面中显示错误信息。
4. 门户回调页 `GET /srun_portal_sso?ticket=ST-...` 加载后，其脚本调用：
   ```
   GET http://ipgw.neu.edu.cn/v1/srun_portal_sso?ticket=ST-...
   -> {"code":0,...} 表示认证成功；若该 IP 已在线则返回 {"code":1,"message":"ip_already_online_error"}
   ```
   门户服务端会用 ticket 向 CAS 校验用户身份并完成该 IP 的上网登录。
5. 最后用只读接口确认在线状态：
   ```
   GET http://ipgw.neu.edu.cn/cgi-bin/rad_user_info?callback=cb
   -> {"error":"ok","user_name":"...","online_ip":"...","billing_name":"...","user_balance":...}
   ```
   未在线时返回 `error: not_online_error`。

### 2. 深澜 Portal 账号密码方式（可选 `login_method: "password"`，当前会被学校策略拒绝）

门户桌面页 `Portal.js` 的原生账号认证流程（保留为备用/参考）：

1. `GET /cgi-bin/get_challenge?callback=cb&username=<账号>&ip=<本机IPv4>` → `challenge`（token）、`client_ip`。
2. 计算（常量 `ac_id=1, n=200, type=1, enc_ver=srun_bx1`）：
   - `hmd5 = HMAC-MD5(key=token, msg=password)`（前端 `md5(password, token)`，blueimp-md5 的 HMAC 模式）
   - `info = "{SRBX1}" + CustomBase64(XXTEA(JSON{username,password,ip,acid,enc_ver}, key=token))`
     （XXTEA 按前端 UTF-16 code unit 打包；自定义 Base64 字母表 `LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA`；`acid` 为字符串 `"1"`）
   - `chksum = SHA1(token+username+token+hmd5+token+ac_id+token+ip+token+n+token+type+token+info)`
3. `GET /cgi-bin/srun_portal?callback=cb&action=login&username=...&password={MD5}<hmd5>&os=...&name=...&double_stack=0&chksum=...&info=...&ac_id=1&ip=...&n=200&type=1`
4. 实测该校返回：`{"error":"登录失败，请通过统一身份认证进行登录",...}`，因此默认使用上面的 SSO 方式。

加密算法实现已用门户前端自带 JS 库生成的测试向量自检（`--selftest`，含中文密码向量）。

## 二、学校以太网连接的判定逻辑

满足以下全部条件才判定为“学校有线以太网连接”，否则直接结束进程：

1. 解析 `ipgw.neu.edu.cn` 的 IPv4 地址，并用 `GetBestInterface` 找到访问门户所走的网络接口；
2. 该接口必须是有线以太网（`Ethernet` 类，排除 WLAN / 虚拟网卡 / 隧道）；
3. 接口状态为 Up，有 IPv4 地址和 IPv4 默认网关；
4. 接口 IPv4 位于校园网地址段（默认 `118.202.0.0/16`、`202.118.0.0/16`，可在配置中修改）；
5. 请求 `/cgi-bin/get_challenge` 成功且返回的 `client_ip` 恰好等于该以太网接口的 IPv4（确认流量确实是这条网线出去的）。

开机时服务可能早于网络就绪启动，因此会每 2 秒重试一次，最多等待 `wait_network_seconds`（默认 90 秒）。
一旦网络可用且判定不是学校以太网，会立即结束，不会等到超时。

## 三、文件说明

| 文件 | 说明 |
| --- | --- |
| `IpgwAutoLogin.exe` | 编译好的程序（.NET Framework 4.x，系统自带，无需安装运行时） |
| `config.json` | 运行配置（**需要填写 password**） |
| `config.example.json` | 配置模板 |
| `src/*.cs` | C# 源码（可审计，无任何 logout 代码） |
| `build.cmd` | 用系统自带 `csc.exe` 重新编译 |
| `install-service.cmd` | 一键注册开机自启服务（自动请求管理员权限） |
| `uninstall-service.cmd` | 一键卸载服务 |
| `logs/ipgw.log` | 运行日志（自动生成） |

## 四、使用方法

### 1. 填写账号密码
编辑 `config.json`：

```json
{
  "username": "20235902",
  "password": "你的统一身份认证密码",
  ...
}
```

配置项说明：

| 配置项 | 默认值 | 说明 |
| --- | --- | --- |
| `username` | （必填） | 学号/上网账号 |
| `password` | （登录必填） | 统一身份认证密码（明文保存在本文件，注意文件权限） |
| `domain` | `""` | 账号后缀，一般留空 |
| `server` | `http://ipgw.neu.edu.cn` | 门户地址 |
| `ac_id` | `"1"` | 门户接入控制 ID |
| `login_method` | `"sso"` | 登录方式：`sso`=统一身份认证（推荐）；`password`=深澜账号密码直登（当前被学校拒绝） |
| `os` / `name` | `Windows 10` / `Windows` | `password` 方式上报的设备信息 |
| `campus_cidrs` | `["118.202.0.0/16","202.118.0.0/16"]` | 校园网地址段 |
| `wait_network_seconds` | `90` | 开机等待网络就绪的最长秒数 |
| `http_timeout_seconds` | `10` | 单次 HTTP 请求超时 |
| `stay_alive_after_login` | `true` | 登录成功后服务保持运行；设为 `false` 则登录完成后服务也退出 |
| `log_file` | `""` | 留空使用 `logs\ipgw.log` |

### 2. 手动测试（安全，不会断网）
```bat
IpgwAutoLogin.exe --selftest     :: 校验加密算法测试向量
IpgwAutoLogin.exe --check        :: 只读检测：当前是不是学校以太网（不登录）
IpgwAutoLogin.exe --dry-run      :: 检测并准备 SSO 登录请求（解析页面/RSA 加密，不提交表单）
IpgwAutoLogin.exe --force-login  :: 诊断用：即使已在线也完整走一次 SSO 登录（不会注销现有连接）
IpgwAutoLogin.exe                :: 完整流程：已在线则跳过登录；未在线才登录
```

### 3. 安装为开机自启服务
双击 `install-service.cmd`（会弹出 UAC 提权），或管理员终端执行：
```bat
IpgwAutoLogin.exe --install
sc start IpgwAutoLogin
```

服务名为 `IpgwAutoLogin`，启动类型为自动（开机启动）。服务行为：

- 开机启动后等待并检测网络；
- 是学校有线以太网：若已在线则直接记录日志；未在线则走统一身份认证自动登录，之后保持驻留（`stay_alive_after_login=true`）；
- 不是学校有线以太网（如 Wi-Fi 上网、其他网络、未插网线超时）：记录日志后立即停止服务并结束进程；
- 登录失败（密码错误等）：记录失败原因后停止服务并结束进程，不会反复重试以免账号被锁。

常用命令：
```bat
sc query IpgwAutoLogin
sc stop IpgwAutoLogin
sc start IpgwAutoLogin
type D:\personal\ipgw\logs\ipgw.log
```

卸载：双击 `uninstall-service.cmd` 或管理员终端执行 `IpgwAutoLogin.exe --uninstall`。

## 五、安全与注意事项

- 全流程没有调用 `/cgi-bin/srun_portal?action=logout`、`/cgi-bin/rad_user_dm`、`/v1/batch-online-drop` 等任何注销接口；
- `config.json` 含明文密码，建议仅在本人账户可读的目录保存（不要上传或分享该文件）；
- RSA 公钥优先从统一身份认证登录页引用的 `login_neu_new.js` 动态提取，提取失败时使用内置公钥；
- 若学校后续调整统一身份认证页面字段或加密方式，可按第一节重新分析并调整 `src/SrunClient.cs`。
