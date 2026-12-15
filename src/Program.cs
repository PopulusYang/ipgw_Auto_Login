using System;
using System.IO;
using System.Net;
using System.ServiceProcess;
using System.Text;

namespace IpgwAutoLogin
{
    public class Options
    {
        public bool Service;
        public bool Check;
        public bool DryRun;
        public bool SelfTest;
        public bool Install;
        public bool Uninstall;
        public bool ForceLogin;
        public bool Help;
        public string ConfigPath;

        public static Options Parse(string[] args)
        {
            Options o = new Options();
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i];
                switch (a)
                {
                    case "--service": o.Service = true; break;
                    case "--check": o.Check = true; break;
                    case "--dry-run": o.DryRun = true; break;
                    case "--force-login": o.ForceLogin = true; break;
                    case "--selftest": o.SelfTest = true; break;
                    case "--install": o.Install = true; break;
                    case "--uninstall": o.Uninstall = true; break;
                    case "--help":
                    case "-h":
                    case "/?":
                        o.Help = true; break;
                    case "--config":
                        if (i + 1 >= args.Length) throw new ArgumentException("--config 需要一个路径参数");
                        o.ConfigPath = args[++i];
                        break;
                    default:
                        if (a.StartsWith("--config=", StringComparison.Ordinal))
                        {
                            o.ConfigPath = a.Substring("--config=".Length);
                        }
                        else
                        {
                            throw new ArgumentException("未知参数: " + a);
                        }
                        break;
                }
            }
            return o;
        }
    }

    internal static class Program
    {
        private static int Main(string[] args)
        {
            try
            {
                Console.OutputEncoding = Encoding.UTF8;
            }
            catch
            {
                // 忽略
            }
            try
            {
                // 兼容旧版 .NET Framework 默认协议设置，启用 TLS 1.0/1.1/1.2 以访问 https://pass.neu.edu.cn
                ServicePointManager.SecurityProtocol = (SecurityProtocolType)(192 | 768 | 3072);
                ServicePointManager.Expect100Continue = false;
            }
            catch
            {
                // 忽略
            }

            Options opt;
            try
            {
                opt = Options.Parse(args);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("参数错误: " + ex.Message);
                PrintHelp();
                return 1;
            }

            if (opt.Help)
            {
                PrintHelp();
                return 0;
            }

            if (opt.SelfTest) return SelfTest.Run();
            if (opt.Install) return ServiceInstaller.Install(opt);
            if (opt.Uninstall) return ServiceInstaller.Uninstall();

            string exeDir = AppDomain.CurrentDomain.BaseDirectory;
            string configPath = string.IsNullOrEmpty(opt.ConfigPath)
                ? Path.Combine(exeDir, "config.json")
                : Path.GetFullPath(opt.ConfigPath);

            // Windows 服务模式（由 SCM 通过 binPath 的 --service 参数启动）
            if (opt.Service)
            {
                ServiceBase.Run(new IpgwService(configPath));
                return 0;
            }

            AppConfig cfg;
            try
            {
                cfg = AppConfig.Load(configPath);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("加载配置失败: " + ex.Message);
                return 1;
            }

            Logger.Init(cfg.ResolveLogPath(), true);
            Logger.Info("配置文件: " + cfg.SourcePath);

            Engine engine = new Engine(cfg);
            engine.ForceLogin = opt.ForceLogin;
            if (opt.Check)
            {
                return engine.RunCheck();
            }

            bool keepAlive;
            return engine.RunOnce(opt.DryRun, null, out keepAlive);
        }

        private static void PrintHelp()
        {
            Console.WriteLine("IpgwAutoLogin - 东北大学 ipgw.neu.edu.cn 开机自动登录工具");
            Console.WriteLine();
            Console.WriteLine("用法:");
            Console.WriteLine("  IpgwAutoLogin.exe                控制台运行一次完整流程（检测 + 未在线则登录）");
            Console.WriteLine("  IpgwAutoLogin.exe --check        只读检测当前是否为学校以太网连接，不登录");
            Console.WriteLine("  IpgwAutoLogin.exe --dry-run      检测并准备登录请求预览（不提交登录表单）");
            Console.WriteLine("  IpgwAutoLogin.exe --force-login  诊断用：即使已在线也执行一次登录流程（不会注销）");
            Console.WriteLine("  IpgwAutoLogin.exe --selftest     校验内置加密算法测试向量");
            Console.WriteLine("  IpgwAutoLogin.exe --config PATH  指定配置文件路径（默认为 exe 同目录 config.json）");
            Console.WriteLine("  IpgwAutoLogin.exe --install      注册为开机自启的 Windows 服务（需管理员）");
            Console.WriteLine("  IpgwAutoLogin.exe --uninstall    卸载 Windows 服务（需管理员）");
            Console.WriteLine();
            Console.WriteLine("说明:");
            Console.WriteLine("  * 登录走 pass.neu.edu.cn 统一身份认证 (tpass/CAS) -> ipgw.neu.edu.cn/srun_portal_sso；");
            Console.WriteLine("    也支持 login_method=password 走深澜账号密码直登（当前学校策略要求 SSO）。");
            Console.WriteLine("  * 不包含任何注销或下线请求，不会断开你当前的网络连接。");
            Console.WriteLine("  * 服务模式：开机检测到学校有线以太网则自动登录；否则直接停止并退出进程。");
        }
    }
}
