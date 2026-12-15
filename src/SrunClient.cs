using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace IpgwAutoLogin
{
    public static class JsonUtil
    {
        public static string GetString(Dictionary<string, object> dict, string key)
        {
            object v;
            if (dict == null || !dict.TryGetValue(key, out v) || v == null) return "";
            return Convert.ToString(v, CultureInfo.InvariantCulture);
        }

        public static string Describe(Dictionary<string, object> dict)
        {
            if (dict == null) return "(null)";
            try
            {
                JavaScriptSerializer ser = new JavaScriptSerializer();
                string s = ser.Serialize(dict);
                if (s.Length > 800) s = s.Substring(0, 800) + "...";
                return s;
            }
            catch
            {
                return "(无法序列化)";
            }
        }
    }

    public class SsoPrepareInfo
    {
        public string LoginUrl;
        public string PostUrl;
        public string Lt;
        public string Execution;
        public string PublicKeySource;
        public string RsaPreview;
    }

    /// <summary>
    /// 深澜门户 + 东北大学统一身份认证 (pass.neu.edu.cn/tpass) HTTP 客户端。
    /// 只实现只读查询与登录，故意不包含任何注销/下线接口。
    /// </summary>
    public class SrunClient
    {
        // 门户登录页 login_neu_new.js 中的内置 RSA 公钥（仅在页面脚本获取不到时兜底）
        private const string DefaultTpassPublicKey =
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnjA28DLKXZzxbKmo9/1WkVLf1mr+wtLXLXt6sC4WiBCtsbzF5ewm7ARZeAdS3iZtqlYPn6IcUoOw42H8nAK/tfFcIb6dZ1K0atn0U39oWCGPzYuKtLJeMuNZiDXVuAXtojrckOjLW9B3gUnaNGLuIx0fYe66l0o9WjU2cGLNZQfiIxs2h00z1EA9IdSnVxiVQWSD+lsP3JZXh2TT287la4Y4603SQNKTK/QvXfcmccwTEd1IW6HwGxD6QrkInBiHisKWxmveN7UDSaQRZ/J97G0YC32pD38WT53izXeK0p/kU/X37VP555um1wVWFvPIuc9I7gMP1+hq5a+X6c++tQIDAQAB";

        private class HttpResult
        {
            public int StatusCode;
            public string Body = "";
            public string Location = "";
        }

        private readonly AppConfig _cfg;
        private readonly CookieContainer _cookies = new CookieContainer();

        public SrunClient(AppConfig cfg)
        {
            _cfg = cfg;
        }

        // ==================== 深澜 Portal 账号密码方式（备用，目前学校策略要求走 SSO） ====================

        public Dictionary<string, object> GetChallenge(string username, string ip)
        {
            List<KeyValuePair<string, string>> q = new List<KeyValuePair<string, string>>();
            q.Add(new KeyValuePair<string, string>("username", username));
            q.Add(new KeyValuePair<string, string>("ip", ip));
            return CallJsonp("/cgi-bin/get_challenge", q);
        }

        public Dictionary<string, object> GetUserInfo()
        {
            return CallJsonp("/cgi-bin/rad_user_info", new List<KeyValuePair<string, string>>());
        }

        public Dictionary<string, object> Login(string username, string ip, string passwordField, string os, string name,
            string doubleStack, string chksum, string info, string acId, string n, string type)
        {
            List<KeyValuePair<string, string>> q = new List<KeyValuePair<string, string>>();
            q.Add(new KeyValuePair<string, string>("action", "login"));
            q.Add(new KeyValuePair<string, string>("username", username));
            q.Add(new KeyValuePair<string, string>("password", passwordField));
            q.Add(new KeyValuePair<string, string>("os", os));
            q.Add(new KeyValuePair<string, string>("name", name));
            q.Add(new KeyValuePair<string, string>("double_stack", doubleStack));
            q.Add(new KeyValuePair<string, string>("chksum", chksum));
            q.Add(new KeyValuePair<string, string>("info", info));
            q.Add(new KeyValuePair<string, string>("ac_id", acId));
            q.Add(new KeyValuePair<string, string>("ip", ip));
            q.Add(new KeyValuePair<string, string>("n", n));
            q.Add(new KeyValuePair<string, string>("type", type));
            return CallJsonp("/cgi-bin/srun_portal", q);
        }

        private Dictionary<string, object> CallJsonp(string path, List<KeyValuePair<string, string>> query)
        {
            StringBuilder sb = new StringBuilder();
            sb.Append(_cfg.server.TrimEnd('/'));
            sb.Append(path);
            sb.Append("?callback=cb");
            foreach (KeyValuePair<string, string> kv in query)
            {
                sb.Append('&');
                sb.Append(Uri.EscapeDataString(kv.Key));
                sb.Append('=');
                sb.Append(Uri.EscapeDataString(kv.Value ?? ""));
            }
            HttpResult r = Request(sb.ToString(), "GET", null, null, null);
            if (r.StatusCode != 200)
                throw new InvalidDataException("门户接口 " + path + " 返回 HTTP " + r.StatusCode);
            return ParseJsonp(r.Body);
        }

        private static Dictionary<string, object> ParseJsonp(string text)
        {
            if (string.IsNullOrEmpty(text)) throw new InvalidDataException("门户返回空响应");
            int start = text.IndexOf('{');
            int end = text.LastIndexOf('}');
            if (start < 0 || end <= start)
            {
                string snippet = text.Length > 200 ? text.Substring(0, 200) : text;
                throw new InvalidDataException("门户响应不是有效的 JSON/JSONP: " + snippet);
            }
            string json = text.Substring(start, end - start + 1);
            JavaScriptSerializer ser = new JavaScriptSerializer();
            Dictionary<string, object> dict = ser.Deserialize<Dictionary<string, object>>(json);
            if (dict == null) throw new InvalidDataException("门户响应 JSON 解析为空");
            return dict;
        }

        // ==================== 统一身份认证 (pass.neu.edu.cn/tpass) SSO 登录 ====================

        /// <summary>
        /// 只读准备：获取 CAS 登录页、解析隐藏字段、获取 RSA 公钥并计算 RSA(账号+密码)，但不提交登录表单。
        /// </summary>
        public SsoPrepareInfo SsoPrepare(string username, string password)
        {
            // 1. 询问门户统一身份认证登录地址
            string ssoApiUrl = _cfg.server.TrimEnd('/') + "/v1/srun_portal_sso?ac_id=" + Uri.EscapeDataString(_cfg.ac_id);
            HttpResult r = Request(ssoApiUrl, "GET", null, null, null);
            if (r.StatusCode != 200) throw new InvalidDataException("请求 /v1/srun_portal_sso 失败: HTTP " + r.StatusCode);
            Dictionary<string, object> j = ParseJsonp(r.Body);
            string loginUrl = JsonUtil.GetString(j, "Redirect");
            if (string.IsNullOrEmpty(loginUrl))
                throw new InvalidOperationException("门户未返回统一身份认证登录地址: " + JsonUtil.Describe(j));

            // 2. 打开统一身份认证登录页，解析表单与 lt/execution
            HttpResult page = Request(loginUrl, "GET", null, null, null);
            if (page.StatusCode != 200)
                throw new InvalidDataException("获取统一身份认证登录页失败: HTTP " + page.StatusCode);
            string html = page.Body;
            string lt = ExtractInputValue(html, "lt");
            string execution = ExtractInputValue(html, "execution");
            if (string.IsNullOrEmpty(lt) || string.IsNullOrEmpty(execution))
                throw new InvalidDataException("无法从统一身份认证登录页解析 lt/execution（页面结构可能已变化）");

            string action = ExtractLoginFormAction(html);
            string postUrl = string.IsNullOrEmpty(action)
                ? loginUrl
                : new Uri(new Uri(loginUrl), WebUtility.HtmlDecode(action)).ToString();

            // 3. 从登录页引用的 login_neu_new.js 中提取 RSA 公钥（失败则用内置公钥）
            string pubKey = null;
            string source = "";
            string jsSrc = ExtractLoginJsSrc(html);
            if (!string.IsNullOrEmpty(jsSrc))
            {
                try
                {
                    string jsUrl = new Uri(new Uri(loginUrl), jsSrc).ToString();
                    HttpResult js = Request(jsUrl, "GET", null, null, loginUrl);
                    if (js.StatusCode == 200)
                    {
                        Match m = Regex.Match(js.Body, "publicKeyStr\\s*=\\s*[\"']([^\"']+)[\"']");
                        if (m.Success)
                        {
                            pubKey = m.Groups[1].Value;
                            source = "页面脚本 " + jsUrl;
                        }
                    }
                }
                catch (Exception ex)
                {
                    Logger.Warn("获取统一身份认证登录脚本失败，将使用内置公钥: " + ex.Message);
                }
            }
            if (string.IsNullOrEmpty(pubKey))
            {
                pubKey = DefaultTpassPublicKey;
                source = "内置公钥";
            }

            string rsaB64 = RsaEncryptPkcs1(Convert.FromBase64String(pubKey), username + password);
            SsoPrepareInfo info = new SsoPrepareInfo();
            info.LoginUrl = loginUrl;
            info.PostUrl = postUrl;
            info.Lt = lt;
            info.Execution = execution;
            info.PublicKeySource = source;
            info.RsaPreview = rsaB64;
            return info;
        }

        /// <summary>
        /// 完整统一身份认证登录：提交表单 -> CAS 返回 ticket -> 门户用 ticket 完成上网认证。
        /// 返回 true 表示 ticket 校验成功或账号已在线；最终是否在线由调用方用 rad_user_info 确认。
        /// </summary>
        public bool SsoLogin(string username, string password, out string message)
        {
            message = "";
            SsoPrepareInfo prep = SsoPrepare(username, password);

            StringBuilder form = new StringBuilder();
            AppendForm(form, "un", username);
            AppendForm(form, "pd", password);
            AppendForm(form, "rsa", prep.RsaPreview);
            AppendForm(form, "ul", username.Length.ToString(CultureInfo.InvariantCulture));
            AppendForm(form, "pl", password.Length.ToString(CultureInfo.InvariantCulture));
            AppendForm(form, "lt", prep.Lt);
            AppendForm(form, "execution", prep.Execution);
            AppendForm(form, "_eventId", "submit");
            AppendForm(form, "t_un", "");
            AppendForm(form, "t_pd", "");
            AppendForm(form, "t_c", "");

            HttpResult resp = Request(prep.PostUrl, "POST", form.ToString(),
                "application/x-www-form-urlencoded", prep.LoginUrl);

            string postHost = new Uri(prep.PostUrl).Host;
            string portalHost = new Uri(_cfg.server).Host;
            string currentUrl = prep.PostUrl;
            string ticket = ExtractQueryParam(currentUrl, "ticket");
            string lastSnippet = "";

            for (int hop = 0; hop < 8; hop++)
            {
                if (resp.StatusCode < 300 || resp.StatusCode >= 400 || string.IsNullOrEmpty(resp.Location))
                    break;
                string next = new Uri(new Uri(currentUrl), resp.Location).ToString();
                string host = new Uri(next).Host;
                string tk = ExtractQueryParam(next, "ticket");
                if (!string.IsNullOrEmpty(tk)) ticket = tk;

                if (string.Equals(host, portalHost, StringComparison.OrdinalIgnoreCase))
                {
                    // 门户 SSO 回调页（浏览器会加载它，然后由页面脚本调用 /v1/srun_portal_sso?ticket=...）
                    HttpResult cb = Request(next, "GET", null, null, prep.LoginUrl);
                    currentUrl = next;
                    if (cb.StatusCode >= 300 && cb.StatusCode < 400 && !string.IsNullOrEmpty(cb.Location))
                    {
                        resp = cb;
                        continue;
                    }
                    resp = cb;
                    break;
                }

                // pass.neu.edu.cn 上的后续跳转（如 CAS 已登录时直接签发 ticket）
                HttpResult hopResp = Request(next, "GET", null, null, string.Equals(host, postHost, StringComparison.OrdinalIgnoreCase) ? prep.LoginUrl : null);
                currentUrl = next;
                resp = hopResp;
                if (!string.IsNullOrEmpty(tk)) ticket = tk;
            }

            if (string.IsNullOrEmpty(ticket))
            {
                if (resp.StatusCode == 200)
                {
                    string err = ExtractLoginError(resp.Body);
                    lastSnippet = resp.Body.Length > 300 ? resp.Body.Substring(0, 300) : resp.Body;
                    message = string.IsNullOrEmpty(err)
                        ? "统一身份认证未返回 ticket（可能账号或密码错误）"
                        : "统一身份认证失败: " + err;
                }
                else
                {
                    message = "统一身份认证返回异常 HTTP " + resp.StatusCode;
                }
                if (!string.IsNullOrEmpty(lastSnippet))
                    message += " [响应片段: " + Regex.Replace(lastSnippet, "\\s+", " ") + "]";
                return false;
            }

            // 用 ticket 让门户完成上网登录（该接口服务端会向 CAS 校验 ticket 并执行上网认证）
            string apiUrl = _cfg.server.TrimEnd('/') + "/v1/srun_portal_sso?ticket=" + Uri.EscapeDataString(ticket);
            HttpResult vr = Request(apiUrl, "GET", null, null, null);
            if (vr.StatusCode != 200)
            {
                message = "门户校验 ticket 失败: HTTP " + vr.StatusCode;
                return false;
            }
            Dictionary<string, object> vj = ParseJsonp(vr.Body);
            string code = JsonUtil.GetString(vj, "code");
            string msg = JsonUtil.GetString(vj, "message");
            message = "ticket=" + MaskSecret(ticket) + ", 门户响应 code=" + code + ", message=" + msg;
            if (code == "0") return true;
            if (msg == "ip_already_online_error") return true; // 已在线，最终由 rad_user_info 确认
            return false;
        }

        // ==================== HTTP 基础 ====================

        private HttpResult Request(string url, string method, string body, string contentType, string referer)
        {
            int timeoutMs = _cfg.http_timeout_seconds * 1000;
            HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
            req.Method = method;
            req.Proxy = null; // 绕过系统代理，确保走真实路由
            req.Timeout = timeoutMs;
            req.ReadWriteTimeout = timeoutMs;
            req.KeepAlive = false;
            req.AllowAutoRedirect = false;
            req.CookieContainer = _cookies;
            req.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
            req.Accept = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";
            if (!string.IsNullOrEmpty(referer)) req.Referer = referer;
            if (body != null)
            {
                req.ContentType = contentType ?? "application/x-www-form-urlencoded";
                byte[] bytes = Encoding.UTF8.GetBytes(body);
                req.ContentLength = bytes.Length;
                using (Stream s = req.GetRequestStream())
                {
                    s.Write(bytes, 0, bytes.Length);
                }
            }

            try
            {
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    return ReadResponse(resp);
                }
            }
            catch (WebException ex)
            {
                HttpWebResponse resp = ex.Response as HttpWebResponse;
                if (resp != null)
                {
                    using (resp)
                    {
                        return ReadResponse(resp);
                    }
                }
                throw;
            }
        }

        private static HttpResult ReadResponse(HttpWebResponse resp)
        {
            HttpResult r = new HttpResult();
            r.StatusCode = (int)resp.StatusCode;
            r.Location = resp.Headers["Location"] ?? "";
            using (Stream stream = resp.GetResponseStream())
            {
                if (stream != null)
                {
                    using (StreamReader reader = new StreamReader(stream, Encoding.UTF8))
                    {
                        r.Body = reader.ReadToEnd();
                    }
                }
            }
            return r;
        }

        private static void AppendForm(StringBuilder sb, string key, string value)
        {
            if (sb.Length > 0) sb.Append('&');
            sb.Append(Uri.EscapeDataString(key));
            sb.Append('=');
            sb.Append(Uri.EscapeDataString(value ?? ""));
        }

        // ==================== 页面解析 / RSA ====================

        private static string ExtractInputValue(string html, string idOrName)
        {
            foreach (Match m in Regex.Matches(html, "<input\\b[^>]*>", RegexOptions.IgnoreCase))
            {
                string tag = m.Value;
                if (AttrEquals(tag, "id", idOrName) || AttrEquals(tag, "name", idOrName))
                {
                    string val = ExtractAttr(tag, "value");
                    if (val != null) return WebUtility.HtmlDecode(val);
                }
            }
            return null;
        }

        private static bool AttrEquals(string tag, string attr, string expected)
        {
            string val = ExtractAttr(tag, attr);
            return val != null && string.Equals(WebUtility.HtmlDecode(val), expected, StringComparison.OrdinalIgnoreCase);
        }

        private static string ExtractAttr(string tag, string attr)
        {
            Match m = Regex.Match(tag, "\\b" + attr + "\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)')", RegexOptions.IgnoreCase);
            if (!m.Success) return null;
            return m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value;
        }

        private static string ExtractLoginFormAction(string html)
        {
            Match fm = Regex.Match(html, "<form\\b[^>]*\\bid\\s*=\\s*[\"']loginForm[\"'][^>]*>", RegexOptions.IgnoreCase);
            if (!fm.Success) return null;
            return ExtractAttr(fm.Value, "action");
        }

        private static string ExtractLoginJsSrc(string html)
        {
            Match m = Regex.Match(html, "<script\\b[^>]*\\bsrc\\s*=\\s*[\"']([^\"']*login_neu_new\\.js[^\"']*)[\"']", RegexOptions.IgnoreCase);
            return m.Success ? WebUtility.HtmlDecode(m.Groups[1].Value) : null;
        }

        private static string ExtractLoginError(string html)
        {
            string[] patterns = new string[]
            {
                "<[^>]*id\\s*=\\s*[\"']errormsghide[\"'][^>]*>([^<]*)<",
                "<[^>]*id\\s*=\\s*[\"']errormsg[\"'][^>]*>([^<]*)<",
                "<[^>]*class\\s*=\\s*[\"'][^\"']*errorMsgStyle[^\"']*[\"'][^>]*>([^<]*)<"
            };
            foreach (string p in patterns)
            {
                Match m = Regex.Match(html, p, RegexOptions.IgnoreCase);
                if (m.Success)
                {
                    string text = WebUtility.HtmlDecode(m.Groups[1].Value).Trim();
                    text = Regex.Replace(text, "\\s+", " ");
                    if (text.Length > 0) return text;
                }
            }
            return "";
        }

        private static string ExtractQueryParam(string url, string name)
        {
            Match m = Regex.Match(url, "[?&]" + Regex.Escape(name) + "=([^&#]*)");
            if (!m.Success) return "";
            try
            {
                return Uri.UnescapeDataString(m.Groups[1].Value);
            }
            catch
            {
                return m.Groups[1].Value;
            }
        }

        private static string MaskSecret(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            if (s.Length <= 14) return "***";
            return s.Substring(0, 14) + "...";
        }

        /// <summary>用 SubjectPublicKeyInfo (Base64) 公钥做 RSA PKCS#1 v1.5 加密，输出 Base64（与 JSEncrypt 一致）。</summary>
        public static string RsaEncryptPkcs1(byte[] spkiDer, string plainText)
        {
            int pos = 0;
            byte[] outer = ReadDerTlv(spkiDer, ref pos, 0x30);
            int p2 = 0;
            ReadDerTlv(outer, ref p2, 0x30); // AlgorithmIdentifier
            byte[] bitString = ReadDerTlv(outer, ref p2, 0x03); // subjectPublicKey BIT STRING
            if (bitString.Length < 2) throw new InvalidDataException("RSA 公钥格式无效");
            int p3 = 1; // 跳过 unused bits 字节
            byte[] rsaSeq = ReadDerTlv(bitString, ref p3, 0x30);
            int p4 = 0;
            byte[] modulus = TrimLeadingZeros(ReadDerTlv(rsaSeq, ref p4, 0x02));
            byte[] exponent = TrimLeadingZeros(ReadDerTlv(rsaSeq, ref p4, 0x02));
            using (RSACryptoServiceProvider rsa = new RSACryptoServiceProvider())
            {
                RSAParameters p = new RSAParameters();
                p.Modulus = modulus;
                p.Exponent = exponent;
                rsa.ImportParameters(p);
                byte[] encrypted = rsa.Encrypt(Encoding.UTF8.GetBytes(plainText), false);
                return Convert.ToBase64String(encrypted);
            }
        }

        private static byte[] ReadDerTlv(byte[] data, ref int pos, byte expectedTag)
        {
            if (pos >= data.Length || data[pos] != expectedTag)
                throw new InvalidDataException("RSA 公钥 DER 解析失败（期望 tag 0x" + expectedTag.ToString("X2") + "）");
            pos++;
            if (pos >= data.Length) throw new InvalidDataException("RSA 公钥 DER 解析失败（长度缺失）");
            int len = data[pos++];
            if ((len & 0x80) != 0)
            {
                int n = len & 0x7F;
                if (n == 0 || n > 4 || pos + n > data.Length) throw new InvalidDataException("RSA 公钥 DER 解析失败（长度无效）");
                len = 0;
                for (int i = 0; i < n; i++) len = (len << 8) | data[pos++];
            }
            if (len < 0 || pos + len > data.Length) throw new InvalidDataException("RSA 公钥 DER 解析失败（长度越界）");
            byte[] content = new byte[len];
            Array.Copy(data, pos, content, 0, len);
            pos += len;
            return content;
        }

        private static byte[] TrimLeadingZeros(byte[] data)
        {
            int i = 0;
            while (i < data.Length - 1 && data[i] == 0) i++;
            if (i == 0) return data;
            byte[] result = new byte[data.Length - i];
            Array.Copy(data, i, result, 0, result.Length);
            return result;
        }
    }
}
