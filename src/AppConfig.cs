using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Web.Script.Serialization;

namespace IpgwAutoLogin
{
    /// <summary>
    /// config.json 配置。所有字段均可缺省（除 username / password 需要用户填写）。
    /// </summary>
    public class AppConfig
    {
        public string SourcePath;

        public string username = "";
        public string password = "";
        public string domain = "";
        public string server = "http://ipgw.neu.edu.cn";
        public string ac_id = "1";
        public string login_method = "sso";
        public string os = "Windows 10";
        public string name = "Windows";
        public string[] campus_cidrs = new string[] { "118.202.0.0/16", "202.118.0.0/16" };
        public int wait_network_seconds = 90;
        public int http_timeout_seconds = 10;
        public bool stay_alive_after_login = true;
        public string log_file = "";

        public string FullUsername
        {
            get { return username + domain; }
        }

        public string CidrText()
        {
            return string.Join(", ", campus_cidrs);
        }

        public string ResolveLogPath()
        {
            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            if (!string.IsNullOrEmpty(log_file))
            {
                if (Path.IsPathRooted(log_file)) return log_file;
                return Path.Combine(baseDir, log_file);
            }
            return Path.Combine(Path.Combine(baseDir, "logs"), "ipgw.log");
        }

        public static AppConfig Load(string path)
        {
            if (string.IsNullOrEmpty(path)) throw new ArgumentException("配置文件路径为空");
            if (!File.Exists(path))
                throw new FileNotFoundException("找不到配置文件: " + path + "（请复制 config.example.json 为 config.json 并填写账号密码）");

            string text = File.ReadAllText(path, Encoding.UTF8);
            Dictionary<string, object> root;
            try
            {
                JavaScriptSerializer ser = new JavaScriptSerializer();
                root = ser.Deserialize<Dictionary<string, object>>(text);
            }
            catch (Exception ex)
            {
                throw new InvalidDataException("配置文件不是有效的 JSON (" + path + "): " + ex.Message);
            }
            if (root == null) throw new InvalidDataException("配置文件内容为空: " + path);

            AppConfig cfg = new AppConfig();
            cfg.SourcePath = Path.GetFullPath(path);
            cfg.username = GetString(root, "username", cfg.username).Replace(" ", "");
            cfg.password = GetString(root, "password", cfg.password);
            cfg.domain = GetString(root, "domain", cfg.domain);
            cfg.server = GetString(root, "server", cfg.server).Trim();
            cfg.ac_id = GetString(root, "ac_id", cfg.ac_id).Trim();
            cfg.login_method = GetString(root, "login_method", cfg.login_method).Trim().ToLowerInvariant();
            if (cfg.login_method.Length == 0) cfg.login_method = "sso";
            if (cfg.login_method != "sso" && cfg.login_method != "password")
                throw new InvalidDataException("配置项 login_method 仅支持 \"sso\" 或 \"password\": " + cfg.login_method);
            cfg.os = GetString(root, "os", cfg.os);
            cfg.name = GetString(root, "name", cfg.name);
            cfg.wait_network_seconds = GetInt(root, "wait_network_seconds", cfg.wait_network_seconds);
            cfg.http_timeout_seconds = GetInt(root, "http_timeout_seconds", cfg.http_timeout_seconds);
            cfg.stay_alive_after_login = GetBool(root, "stay_alive_after_login", cfg.stay_alive_after_login);
            cfg.log_file = GetString(root, "log_file", cfg.log_file);

            string[] cidrs = GetStringArray(root, "campus_cidrs");
            if (cidrs != null && cidrs.Length > 0) cfg.campus_cidrs = cidrs;

            if (cfg.username.Length == 0)
                throw new InvalidDataException("配置项 username 不能为空 (" + path + ")");
            if (!cfg.server.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
                !cfg.server.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("配置项 server 必须以 http:// 或 https:// 开头: " + cfg.server);
            if (cfg.ac_id.Length == 0) cfg.ac_id = "1";
            if (cfg.wait_network_seconds < 0) cfg.wait_network_seconds = 0;
            if (cfg.http_timeout_seconds < 1) cfg.http_timeout_seconds = 10;

            // 校验 CIDR 格式
            foreach (string c in cfg.campus_cidrs)
            {
                new Cidr(c); // 无效时抛异常
            }
            return cfg;
        }

        private static string GetString(Dictionary<string, object> root, string key, string def)
        {
            object v;
            if (!root.TryGetValue(key, out v) || v == null) return def;
            return Convert.ToString(v, CultureInfo.InvariantCulture);
        }

        private static int GetInt(Dictionary<string, object> root, string key, int def)
        {
            object v;
            if (!root.TryGetValue(key, out v) || v == null) return def;
            try
            {
                return Convert.ToInt32(v, CultureInfo.InvariantCulture);
            }
            catch
            {
                return def;
            }
        }

        private static bool GetBool(Dictionary<string, object> root, string key, bool def)
        {
            object v;
            if (!root.TryGetValue(key, out v) || v == null) return def;
            if (v is bool) return (bool)v;
            string s = Convert.ToString(v, CultureInfo.InvariantCulture).Trim().ToLowerInvariant();
            if (s == "true" || s == "1" || s == "yes") return true;
            if (s == "false" || s == "0" || s == "no") return false;
            return def;
        }

        private static string[] GetStringArray(Dictionary<string, object> root, string key)
        {
            object v;
            if (!root.TryGetValue(key, out v) || v == null) return null;
            object[] arr = v as object[];
            if (arr == null)
            {
                System.Collections.ArrayList list = v as System.Collections.ArrayList;
                if (list == null)
                {
                    string single = v as string;
                    if (single != null) return new string[] { single };
                    return null;
                }
                arr = list.ToArray();
            }
            List<string> result = new List<string>();
            foreach (object item in arr)
            {
                if (item == null) continue;
                string s = Convert.ToString(item, CultureInfo.InvariantCulture).Trim();
                if (s.Length > 0) result.Add(s);
            }
            return result.ToArray();
        }
    }
}
