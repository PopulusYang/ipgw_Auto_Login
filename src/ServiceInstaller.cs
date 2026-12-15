using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;

namespace IpgwAutoLogin
{
    /// <summary>
    /// Windows 服务本体。开机由 SCM 启动后：
    ///  - 若检测到是学校以太网则自动登录，登录成功后按配置保持驻留（默认）或退出；
    ///  - 若不是学校以太网（或登录失败）则立即停止服务并结束进程。
    /// </summary>
    public class IpgwService : ServiceBase
    {
        private readonly string _configPath;
        private readonly ManualResetEvent _stopEvent = new ManualResetEvent(false);
        private Thread _worker;
        private volatile bool _stopRequested;

        public IpgwService(string configPath)
        {
            _configPath = configPath;
            this.ServiceName = ServiceInstaller.ServiceName;
            this.CanStop = true;
            this.CanShutdown = true;
            this.AutoLog = false; // 不依赖 Windows 事件日志源，使用自己的日志文件
        }

        protected override void OnStart(string[] args)
        {
            _stopRequested = false;
            _stopEvent.Reset();
            _worker = new Thread(Worker);
            _worker.IsBackground = true;
            _worker.Name = "IpgwWorker";
            _worker.Start();
        }

        private void Worker()
        {
            AppConfig cfg;
            try
            {
                cfg = AppConfig.Load(_configPath);
            }
            catch (Exception ex)
            {
                string fallbackLog = Path.Combine(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "logs"), "ipgw.log");
                Logger.Init(fallbackLog, false);
                Logger.Error("服务启动失败，加载配置出错 (" + _configPath + "): " + ex.Message);
                StopSelf();
                return;
            }

            Logger.Init(cfg.ResolveLogPath(), false);
            Logger.Info("服务已启动，配置文件: " + cfg.SourcePath);

            bool shouldStopSelf = true;
            try
            {
                Engine engine = new Engine(cfg);
                bool keepAlive;
                int code = engine.RunOnce(false, _stopEvent, out keepAlive);
                Logger.Info("自动登录任务结束，结果码=" + code);
                if (code == 0 && keepAlive && !_stopRequested)
                {
                    Logger.Info("服务保持运行中（如需停止请执行: sc stop " + ServiceInstaller.ServiceName + "）");
                    _stopEvent.WaitOne();
                    shouldStopSelf = false; // 由外部停止请求唤醒
                }
                else
                {
                    Logger.Info("服务将自动停止并结束进程");
                    shouldStopSelf = true;
                }
            }
            catch (Exception ex)
            {
                Logger.Error("服务工作线程异常: " + ex);
                shouldStopSelf = true;
            }

            if (shouldStopSelf)
            {
                StopSelf();
            }
        }

        private void StopSelf()
        {
            try
            {
                this.Stop();
            }
            catch (Exception ex)
            {
                Logger.Error("停止服务失败: " + ex.Message);
            }
        }

        protected override void OnStop()
        {
            _stopRequested = true;
            _stopEvent.Set();
            Logger.Info("收到停止请求，服务正在停止");
        }

        protected override void OnShutdown()
        {
            OnStop();
            base.OnShutdown();
        }
    }

    /// <summary>通过 sc.exe 注册/删除 Windows 服务（需要管理员权限）。</summary>
    public static class ServiceInstaller
    {
        public const string ServiceName = "IpgwAutoLogin";
        public const string DisplayName = "NEU IPGW Auto Login";
        public const string Description = "开机检测东北大学校园有线以太网连接并自动登录 IP 控制网关 (ipgw.neu.edu.cn)；非校园以太网则直接退出。";

        public static int Install(Options opt)
        {
            if (!IsAdministrator())
            {
                Console.Error.WriteLine("安装服务需要管理员权限，请右键以管理员身份运行终端/脚本后重试。");
                return 1;
            }

            string exePath = Assembly.GetExecutingAssembly().Location;
            string exeDir = Path.GetDirectoryName(exePath);

            // 检查配置文件是否存在
            string configPath = string.IsNullOrEmpty(opt.ConfigPath) ? Path.Combine(exeDir, "config.json") : Path.GetFullPath(opt.ConfigPath);
            if (!File.Exists(configPath))
            {
                Console.Error.WriteLine("未找到配置文件: " + configPath);
                Console.Error.WriteLine("请先将 config.example.json 复制为 config.json 并填写账号和密码。");
                return 1;
            }

            string inner = "\"" + exePath + "\" --service";
            if (!string.IsNullOrEmpty(opt.ConfigPath))
            {
                inner += " --config \"" + configPath + "\"";
            }

            string args = "create " + ServiceName
                + " binPath= \"" + inner.Replace("\"", "\\\"") + "\""
                + " start= auto"
                + " DisplayName= \"" + DisplayName + "\"";

            Console.WriteLine("> sc.exe " + args);
            int rc = RunSc(args, true);
            if (rc != 0 && rc != 1073) // 1073: 服务已存在
            {
                Console.Error.WriteLine("注册服务失败 (sc 返回 " + rc + ")。");
                if (rc == 5) Console.Error.WriteLine("（拒绝访问：请确认以管理员身份运行）");
                return 1;
            }
            if (rc == 1073)
            {
                Console.WriteLine("服务已存在，未重复创建。如需重装请先执行 --uninstall。");
            }
            RunSc("description " + ServiceName + " \"" + Description + "\"", false);

            Console.WriteLine();
            Console.WriteLine("服务安装完成: " + ServiceName + "（开机自动启动）");
            Console.WriteLine("配置文件: " + configPath);
            Console.WriteLine("请确认已在配置文件中填写 password，然后可执行以下命令立即测试启动:");
            Console.WriteLine("  sc start " + ServiceName);
            Console.WriteLine("日志文件: " + Path.Combine(exeDir, "logs", "ipgw.log"));
            return 0;
        }

        public static int Uninstall()
        {
            if (!IsAdministrator())
            {
                Console.Error.WriteLine("卸载服务需要管理员权限，请以管理员身份运行。");
                return 1;
            }
            RunSc("stop " + ServiceName, false);
            Thread.Sleep(1500);
            int rc = RunSc("delete " + ServiceName, true);
            if (rc == 0)
            {
                Console.WriteLine("服务已卸载: " + ServiceName);
                return 0;
            }
            Console.Error.WriteLine("卸载服务失败 (sc 返回 " + rc + ")。若提示服务标记为删除，请重启后再试。");
            return 1;
        }

        private static bool IsAdministrator()
        {
            try
            {
                WindowsIdentity id = WindowsIdentity.GetCurrent();
                WindowsPrincipal p = new WindowsPrincipal(id);
                return p.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch
            {
                return false;
            }
        }

        private static int RunSc(string arguments, bool printOutput)
        {
            ProcessStartInfo psi = new ProcessStartInfo("sc.exe", arguments);
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            try
            {
                psi.StandardOutputEncoding = Encoding.Default;
                psi.StandardErrorEncoding = Encoding.Default;
            }
            catch
            {
                // 忽略编码设置失败
            }
            using (Process p = Process.Start(psi))
            {
                string stdout = p.StandardOutput.ReadToEnd();
                string stderr = p.StandardError.ReadToEnd();
                p.WaitForExit();
                if (printOutput)
                {
                    if (!string.IsNullOrEmpty(stdout)) Console.Write(stdout);
                    if (!string.IsNullOrEmpty(stderr)) Console.Error.Write(stderr);
                }
                return p.ExitCode;
            }
        }
    }
}
