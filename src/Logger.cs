using System;
using System.IO;
using System.Text;

namespace IpgwAutoLogin
{
    /// <summary>
    /// 简单文件/控制台日志。Windows 服务没有控制台，因此同时写日志文件。
    /// </summary>
    public static class Logger
    {
        private static readonly object Sync = new object();
        private static string _logFile;
        private static bool _echoToConsole;

        public static void Init(string logFile, bool echoToConsole)
        {
            lock (Sync)
            {
                _logFile = string.IsNullOrEmpty(logFile) ? null : logFile;
                _echoToConsole = echoToConsole;
                if (_logFile != null)
                {
                    try
                    {
                        string dir = Path.GetDirectoryName(_logFile);
                        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                    }
                    catch
                    {
                        // 日志目录创建失败不影响主流程
                    }
                }
            }
        }

        public static string LogFilePath
        {
            get { return _logFile; }
        }

        public static void Info(string message)
        {
            Write("INFO ", message);
        }

        public static void Warn(string message)
        {
            Write("WARN ", message);
        }

        public static void Error(string message)
        {
            Write("ERROR", message);
        }

        private static void Write(string level, string message)
        {
            string line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " [" + level + "] " + message;
            lock (Sync)
            {
                if (_echoToConsole)
                {
                    Console.WriteLine(line);
                }
                if (_logFile != null)
                {
                    try
                    {
                        RotateIfNeeded();
                        File.AppendAllText(_logFile, line + "\r\n", new UTF8Encoding(false));
                    }
                    catch
                    {
                        // 写日志失败不应导致程序崩溃
                    }
                }
            }
        }

        private static void RotateIfNeeded()
        {
            try
            {
                FileInfo fi = new FileInfo(_logFile);
                if (fi.Exists && fi.Length > 2 * 1024 * 1024)
                {
                    string old = _logFile + ".old";
                    if (File.Exists(old)) File.Delete(old);
                    File.Move(_logFile, old);
                }
            }
            catch
            {
                // 忽略轮转失败
            }
        }
    }
}
