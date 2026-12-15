using System;
using System.Collections.Generic;
using System.Threading;

namespace IpgwAutoLogin
{
    /// <summary>
    /// 核心流程：等待并检测学校以太网 -> 查询在线状态 -> (未在线时) 登录。
    /// 整个流程不会调用任何注销/下线接口。
    /// </summary>
    public class Engine
    {
        private enum ProbeResult
        {
            Ready,
            NotSchool,
            PortalError,
            Timeout,
            Cancelled
        }

        private const string N = "200";
        private const string Type = "1";
        private const string EncVer = "srun_bx1";

        private readonly AppConfig _cfg;
        private readonly SrunClient _client;

        /// <summary>诊断用：即使检测到已在线也强制执行一次登录流程（不会注销）。</summary>
        public bool ForceLogin;

        public Engine(AppConfig cfg)
        {
            _cfg = cfg;
            _client = new SrunClient(cfg);
        }

        /// <summary>只读检测模式：判断当前是否为学校以太网连接，不做登录。</summary>
        public int RunCheck()
        {
            Logger.Info("=== 检测模式（只读探测，不会发送登录请求） ===");
            DetectResult det;
            Dictionary<string, object> ch;
            string reason;
            ProbeResult r = WaitForCampusNetwork(null, out det, out ch, out reason);
            if (r == ProbeResult.Ready)
            {
                Logger.Info("检测结果: 【是】学校以太网连接 —— 接口=" + det.NicName + ", IP=" + det.IPv4
                    + ", 网关=" + det.Gateway + ", MAC=" + det.Mac
                    + ", 门户看到的客户端IP=" + JsonUtil.GetString(ch, "client_ip"));
                return 0;
            }
            if (r == ProbeResult.NotSchool || r == ProbeResult.PortalError)
            {
                Logger.Info("检测结果: 【否】不是学校以太网连接 —— " + reason);
                return 2;
            }
            Logger.Info("检测结果: 【未检测到】学校以太网连接 —— " + reason);
            return 1;
        }

        /// <summary>
        /// 执行一次完整流程。
        /// 返回值：0 成功（已登录或原本在线）；2 非学校以太网；1 其他失败。
        /// keepAlive：成功且配置要求时，服务进程应继续保持运行。
        /// </summary>
        public int RunOnce(bool dryRun, WaitHandle stopEvent, out bool keepAlive)
        {
            keepAlive = false;
            Logger.Info("=== 启动 IPGW 自动登录流程 ===");
            Logger.Info("配置: 账号=" + _cfg.FullUsername + ", 门户=" + _cfg.server + ", ac_id=" + _cfg.ac_id
                + ", 登录方式=" + _cfg.login_method
                + ", 校园网段=[" + _cfg.CidrText() + "], 等待网络=" + _cfg.wait_network_seconds + "s"
                + (dryRun ? ", 模式=dry-run" : ""));

            DetectResult det;
            Dictionary<string, object> ch;
            string reason;
            ProbeResult pr = WaitForCampusNetwork(stopEvent, out det, out ch, out reason);
            if (pr == ProbeResult.Cancelled)
            {
                Logger.Info("收到停止信号，流程取消");
                return 1;
            }
            if (pr == ProbeResult.NotSchool || pr == ProbeResult.PortalError)
            {
                Logger.Info("不是学校以太网连接，流程结束");
                return 2;
            }
            if (pr == ProbeResult.Timeout)
            {
                Logger.Error("未能检测到学校以太网连接，流程结束");
                return 1;
            }

            string ip = det.IPv4.ToString();
            string username = _cfg.FullUsername;
            Logger.Info("确认当前为东北大学校园有线以太网连接: 接口=" + det.NicName + ", IP=" + ip);

            if (dryRun)
            {
                return DryRun(username, ip);
            }

            // 1. 只读查询在线状态，避免重复登录
            bool online = false;
            try
            {
                Dictionary<string, object> info = _client.GetUserInfo();
                string error = JsonUtil.GetString(info, "error");
                if (error == "ok")
                {
                    online = true;
                    Logger.Info("当前已在线: 账号=" + JsonUtil.GetString(info, "user_name")
                        + ", IP=" + JsonUtil.GetString(info, "online_ip")
                        + ", 计费=" + JsonUtil.GetString(info, "billing_name")
                        + ", 余额=" + JsonUtil.GetString(info, "user_balance"));
                }
                else if (error == "not_online_error")
                {
                    Logger.Info("当前未在线 (not_online_error)，准备登录");
                }
                else
                {
                    Logger.Warn("查询在线状态返回异常，仍继续尝试登录: " + JsonUtil.Describe(info));
                }
            }
            catch (Exception ex)
            {
                Logger.Warn("查询在线状态失败，仍继续尝试登录: " + ex.Message);
            }

            if (online && !ForceLogin)
            {
                Logger.Info("当前已在线，无需登录（不会发送任何注销请求）");
                keepAlive = _cfg.stay_alive_after_login;
                return 0;
            }
            if (online && ForceLogin)
            {
                Logger.Info("强制登录模式：忽略已在线状态，执行一次登录流程用于验证（不会注销现有连接）");
            }

            // 2. 登录
            if (string.IsNullOrEmpty(_cfg.password))
            {
                Logger.Error("配置中的 password 为空，无法自动登录。请在 " + _cfg.SourcePath + " 中填写统一身份认证密码");
                return 1;
            }

            if (_cfg.login_method == "password")
            {
                return LoginWithSrunPassword(username, ip, out keepAlive);
            }
            return LoginWithSso(username, out keepAlive);
        }

        /// <summary>通过 pass.neu.edu.cn 统一身份认证 (CAS/tpass) 登录。</summary>
        private int LoginWithSso(string username, out bool keepAlive)
        {
            keepAlive = false;
            Logger.Info("开始统一身份认证 (SSO) 登录: 账号=" + username);
            try
            {
                string message;
                bool ok = _client.SsoLogin(username, _cfg.password, out message);
                if (ok)
                {
                    Logger.Info("统一身份认证流程完成: " + message);
                }
                else
                {
                    Logger.Error("统一身份认证登录失败: " + message);
                    return 1;
                }

                // 等待并只读确认在线状态（最多约 8 秒）
                for (int i = 0; i < 8; i++)
                {
                    Thread.Sleep(1000);
                    try
                    {
                        Dictionary<string, object> info = _client.GetUserInfo();
                        if (JsonUtil.GetString(info, "error") == "ok")
                        {
                            Logger.Info("在线状态确认成功: 账号=" + JsonUtil.GetString(info, "user_name")
                                + ", IP=" + JsonUtil.GetString(info, "online_ip")
                                + ", 计费=" + JsonUtil.GetString(info, "billing_name"));
                            keepAlive = _cfg.stay_alive_after_login;
                            return 0;
                        }
                        if (i == 7) Logger.Error("登录后仍未在线: " + JsonUtil.Describe(info));
                    }
                    catch (Exception ex)
                    {
                        if (i == 7) Logger.Error("登录后确认在线状态失败: " + ex.Message);
                    }
                }
                return 1;
            }
            catch (Exception ex)
            {
                Logger.Error("统一身份认证请求异常: " + ex.Message);
                return 1;
            }
        }

        /// <summary>深澜 Portal 账号密码直登（备用方式；东北大学当前策略要求走统一身份认证）。</summary>
        private int LoginWithSrunPassword(string username, string ip, out bool keepAlive)
        {
            keepAlive = false;
            Logger.Info("开始 Portal 账号密码登录: 账号=" + username + ", IP=" + ip);
            try
            {
                Dictionary<string, object> tokenResp = _client.GetChallenge(username, ip);
                string token = JsonUtil.GetString(tokenResp, "challenge");
                if (string.IsNullOrEmpty(token))
                {
                    Logger.Error("获取 challenge 失败: " + JsonUtil.Describe(tokenResp));
                    return 1;
                }

                string hmd5 = SrunCrypto.HmacMd5Hex(token, _cfg.password);
                string infoField = SrunCrypto.EncodeUserInfo(username, _cfg.password, ip, _cfg.ac_id, EncVer, token);
                string chksum = SrunCrypto.Sha1Hex(
                    token + username + token + hmd5 + token + _cfg.ac_id + token + ip + token + N + token + Type + token + infoField);

                Dictionary<string, object> resp = _client.Login(
                    username, ip, "{MD5}" + hmd5, _cfg.os, _cfg.name, "0", chksum, infoField, _cfg.ac_id, N, Type);

                string error = JsonUtil.GetString(resp, "error");
                string sucMsg = JsonUtil.GetString(resp, "suc_msg");
                string errorMsg = JsonUtil.GetString(resp, "error_msg");

                if (error == "ok")
                {
                    Logger.Info("登录成功: " + JsonUtil.Describe(resp));
                }
                else if (IsAlreadyOnline(error) || IsAlreadyOnline(sucMsg) || IsAlreadyOnline(errorMsg))
                {
                    Logger.Info("服务器提示该 IP 已在线 (ip_already_online_error): " + JsonUtil.Describe(resp));
                }
                else
                {
                    Logger.Error("登录失败: " + JsonUtil.Describe(resp));
                    return 1;
                }

                Thread.Sleep(1000);
                try
                {
                    Dictionary<string, object> info = _client.GetUserInfo();
                    if (JsonUtil.GetString(info, "error") == "ok")
                    {
                        Logger.Info("在线状态确认成功: 账号=" + JsonUtil.GetString(info, "user_name")
                            + ", IP=" + JsonUtil.GetString(info, "online_ip")
                            + ", 计费=" + JsonUtil.GetString(info, "billing_name"));
                    }
                    else
                    {
                        Logger.Warn("登录后查询在线状态未确认在线: " + JsonUtil.Describe(info));
                    }
                }
                catch (Exception ex)
                {
                    Logger.Warn("登录后确认在线状态失败（忽略）: " + ex.Message);
                }

                keepAlive = _cfg.stay_alive_after_login;
                return 0;
            }
            catch (Exception ex)
            {
                Logger.Error("登录请求异常: " + ex.Message);
                return 1;
            }
        }

        private int DryRun(string username, string ip)
        {
            Logger.Info("dry-run 模式: 仅准备/生成登录请求，不发送登录请求");
            try
            {
                if (_cfg.login_method == "password")
                {
                    Dictionary<string, object> tokenResp = _client.GetChallenge(username, ip);
                    string token = JsonUtil.GetString(tokenResp, "challenge");
                    if (string.IsNullOrEmpty(token))
                    {
                        Logger.Error("获取 challenge 失败: " + JsonUtil.Describe(tokenResp));
                        return 1;
                    }
                    string hmd5 = SrunCrypto.HmacMd5Hex(token, _cfg.password);
                    string info = SrunCrypto.EncodeUserInfo(username, _cfg.password, ip, _cfg.ac_id, EncVer, token);
                    string chksum = SrunCrypto.Sha1Hex(
                        token + username + token + hmd5 + token + _cfg.ac_id + token + ip + token + N + token + Type + token + info);
                    Logger.Info("token=" + token);
                    Logger.Info("action=login&username=" + username + "&password={MD5}" + hmd5
                        + "&os=" + _cfg.os + "&name=" + _cfg.name + "&double_stack=0&ac_id=" + _cfg.ac_id
                        + "&ip=" + ip + "&n=" + N + "&type=" + Type);
                    Logger.Info("chksum=" + chksum);
                    Logger.Info("info=" + info);
                    return 0;
                }

                SsoPrepareInfo prep = _client.SsoPrepare(username, _cfg.password);
                Logger.Info("统一身份认证登录地址: " + prep.LoginUrl);
                Logger.Info("表单提交地址: " + prep.PostUrl);
                Logger.Info("lt=" + prep.Lt + ", execution=" + prep.Execution + ", 公钥来源=" + prep.PublicKeySource);
                Logger.Info("RSA(账号+密码) 已生成，Base64 长度=" + prep.RsaPreview.Length + "（未提交表单）");
                return 0;
            }
            catch (Exception ex)
            {
                Logger.Error("dry-run 失败: " + ex.Message);
                return 1;
            }
        }

        private static bool IsAlreadyOnline(string s)
        {
            return s == "ip_already_online_error";
        }

        /// <summary>
        /// 在超时时间内反复检测，直到确认是学校以太网连接，或确定不是，或超时。
        /// </summary>
        private ProbeResult WaitForCampusNetwork(WaitHandle stopEvent, out DetectResult detected,
            out Dictionary<string, object> challenge, out string failReason)
        {
            detected = null;
            challenge = null;
            failReason = "";

            DateTime deadline = DateTime.Now.AddSeconds(_cfg.wait_network_seconds);
            string lastLogged = "";
            string lastStatus = "网络尚未就绪";

            while (true)
            {
                DetectResult det = NetworkDetector.Inspect(_cfg);
                if (det.Status == DetectStatus.NotSchool)
                {
                    Logger.Warn("判定为【非学校以太网连接】: " + det.Message);
                    failReason = det.Message;
                    return ProbeResult.NotSchool;
                }

                if (det.Status == DetectStatus.Candidate)
                {
                    if (det.Message != lastLogged)
                    {
                        Logger.Info(det.Message);
                        lastLogged = det.Message;
                    }
                    lastStatus = "门户探测失败";
                    try
                    {
                        Dictionary<string, object> ch = _client.GetChallenge(_cfg.FullUsername, det.IPv4.ToString());
                        string error = JsonUtil.GetString(ch, "error");
                        if (error != "ok")
                        {
                            failReason = "获取门户 challenge 失败: " + JsonUtil.Describe(ch);
                            Logger.Error(failReason);
                            return ProbeResult.PortalError;
                        }
                        string clientIp = JsonUtil.GetString(ch, "client_ip");
                        if (clientIp != det.IPv4.ToString())
                        {
                            failReason = "门户看到的客户端 IP (" + clientIp + ") 与以太网 IP (" + det.IPv4 + ") 不一致";
                            Logger.Warn("判定为【非学校以太网连接】: " + failReason);
                            return ProbeResult.NotSchool;
                        }
                        detected = det;
                        challenge = ch;
                        Logger.Info("门户探测成功: client_ip=" + clientIp + ", 服务端=" + JsonUtil.GetString(ch, "srun_ver"));
                        return ProbeResult.Ready;
                    }
                    catch (Exception ex)
                    {
                        lastStatus = "门户探测失败: " + ex.Message;
                    }
                }
                else
                {
                    lastStatus = det.Message;
                }

                if (lastStatus != lastLogged)
                {
                    Logger.Info("等待校园以太网就绪: " + lastStatus);
                    lastLogged = lastStatus;
                }

                if (DateTime.Now >= deadline)
                {
                    failReason = "等待超时（" + _cfg.wait_network_seconds + " 秒）: " + lastStatus;
                    Logger.Error("未检测到学校以太网连接，结束进程 —— " + failReason);
                    return ProbeResult.Timeout;
                }

                if (stopEvent != null)
                {
                    if (stopEvent.WaitOne(2000)) return ProbeResult.Cancelled;
                }
                else
                {
                    Thread.Sleep(2000);
                }
            }
        }
    }
}
