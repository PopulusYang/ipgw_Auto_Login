using System;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace IpgwAutoLogin
{
    public enum DetectStatus
    {
        /// <summary>网络尚未就绪，可稍后重试</summary>
        Wait,
        /// <summary>已确定不是学校有线以太网</summary>
        NotSchool,
        /// <summary>接口/地址层面满足条件，待门户探测确认</summary>
        Candidate
    }

    public class DetectResult
    {
        public DetectStatus Status;
        public string Message;
        public string NicName = "";
        public string Mac = "";
        public IPAddress IPv4;
        public IPAddress Gateway;
    }

    /// <summary>IPv4 CIDR 匹配。</summary>
    public class Cidr
    {
        private readonly uint _network;
        private readonly uint _mask;
        private readonly string _text;

        public Cidr(string text)
        {
            if (string.IsNullOrEmpty(text)) throw new FormatException("CIDR 为空");
            string t = text.Trim();
            string[] parts = t.Split('/');
            if (parts.Length != 2) throw new FormatException("无效的 CIDR: " + text);
            IPAddress ip;
            int prefix;
            if (!IPAddress.TryParse(parts[0], out ip) || ip.AddressFamily != AddressFamily.InterNetwork)
                throw new FormatException("无效的 CIDR 地址: " + text);
            if (!int.TryParse(parts[1], out prefix) || prefix < 0 || prefix > 32)
                throw new FormatException("无效的 CIDR 前缀长度: " + text);
            _network = ToUint(ip.GetAddressBytes());
            _mask = prefix == 0 ? 0u : (0xFFFFFFFFu << (32 - prefix));
            _text = t;
        }

        public bool Contains(IPAddress addr)
        {
            if (addr == null || addr.AddressFamily != AddressFamily.InterNetwork) return false;
            uint value = ToUint(addr.GetAddressBytes());
            return (value & _mask) == (_network & _mask);
        }

        private static uint ToUint(byte[] b)
        {
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }

        public override string ToString()
        {
            return _text;
        }
    }

    public static class NetworkDetector
    {
        [DllImport("iphlpapi.dll")]
        private static extern int GetBestInterface(uint destAddr, out uint bestIfIndex);

        /// <summary>
        /// 只读检测当前默认路由是否走“有线以太网”，且该接口 IP 位于校园网地址段。
        /// 不发送任何网络请求（DNS 解析除外）。
        /// </summary>
        public static DetectResult Inspect(AppConfig cfg)
        {
            Uri serverUri;
            if (!Uri.TryCreate(cfg.server, UriKind.Absolute, out serverUri))
                return Wait("server 配置无效: " + cfg.server);

            IPAddress portalIp = null;
            try
            {
                IPAddress[] addrs = Dns.GetHostAddresses(serverUri.Host);
                foreach (IPAddress a in addrs)
                {
                    if (a.AddressFamily == AddressFamily.InterNetwork)
                    {
                        portalIp = a;
                        break;
                    }
                }
            }
            catch (Exception ex)
            {
                return Wait("DNS 解析 " + serverUri.Host + " 失败（网络可能尚未就绪）: " + ex.Message);
            }
            if (portalIp == null) return Wait("未能解析 " + serverUri.Host + " 的 IPv4 地址（网络可能尚未就绪）");

            NetworkInterface[] nics = NetworkInterface.GetAllNetworkInterfaces();

            bool anyGateway = false;
            foreach (NetworkInterface nic in nics)
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                try
                {
                    if (GetIPv4Gateway(nic.GetIPProperties()) != null) anyGateway = true;
                }
                catch
                {
                    // 某些虚拟网卡可能抛异常，忽略
                }
            }
            if (!anyGateway) return Wait("尚未获得默认网关（网络可能尚未就绪）");

            NetworkInterface target = null;
            uint ifIndex;
            int rc = GetBestInterface(BitConverter.ToUInt32(portalIp.GetAddressBytes(), 0), out ifIndex);
            if (rc == 0)
            {
                int idx = unchecked((int)ifIndex);
                foreach (NetworkInterface nic in nics)
                {
                    try
                    {
                        IPv4InterfaceProperties p4 = nic.GetIPProperties().GetIPv4Properties();
                        if (p4 != null && p4.Index == idx)
                        {
                            target = nic;
                            break;
                        }
                    }
                    catch
                    {
                        // 忽略
                    }
                }
            }
            if (target == null)
            {
                // 兜底：找一个 Up 的有线网卡，带网关且 IP 在校园网段内
                foreach (NetworkInterface nic in nics)
                {
                    if (nic.OperationalStatus != OperationalStatus.Up || !IsWiredEthernet(nic.NetworkInterfaceType)) continue;
                    try
                    {
                        IPInterfaceProperties props = nic.GetIPProperties();
                        if (GetIPv4Gateway(props) == null) continue;
                        IPAddress a = GetIPv4Unicast(props);
                        if (a != null && IsInCampus(a, cfg))
                        {
                            target = nic;
                            break;
                        }
                    }
                    catch
                    {
                        // 忽略
                    }
                }
                if (target == null) return Wait("无法确定访问 " + serverUri.Host + " 所使用的网络接口");
            }

            if (target.OperationalStatus != OperationalStatus.Up)
                return Wait("路由接口 " + target.Name + " 当前不可用");

            if (!IsWiredEthernet(target.NetworkInterfaceType))
            {
                return NotSchool("当前默认路由接口不是有线以太网，而是: " + target.Name + " (" + target.NetworkInterfaceType + ")");
            }

            IPInterfaceProperties tprops;
            try
            {
                tprops = target.GetIPProperties();
            }
            catch (Exception ex)
            {
                return Wait("读取以太网接口信息失败: " + ex.Message);
            }

            IPAddress ip = GetIPv4Unicast(tprops);
            if (ip == null) return Wait("以太网接口 " + target.Name + " 尚未获得 IPv4 地址");

            IPAddress gw = GetIPv4Gateway(tprops);
            if (gw == null) return Wait("以太网接口 " + target.Name + " 尚未获得 IPv4 默认网关");

            if (!IsInCampus(ip, cfg))
            {
                return NotSchool("以太网接口 " + target.Name + " 的 IP " + ip + " 不在校园网地址段 [" + cfg.CidrText() + "] 内");
            }

            string mac = "未知";
            try
            {
                mac = FormatMac(target.GetPhysicalAddress());
            }
            catch
            {
                // 忽略
            }

            return new DetectResult
            {
                Status = DetectStatus.Candidate,
                Message = "有线以太网 " + target.Name + " 在线: IP " + ip + ", 网关 " + gw + ", MAC " + mac,
                NicName = target.Name,
                Mac = mac,
                IPv4 = ip,
                Gateway = gw
            };
        }

        public static bool IsWiredEthernet(NetworkInterfaceType type)
        {
            return type == NetworkInterfaceType.Ethernet
                || type == NetworkInterfaceType.GigabitEthernet
                || type == NetworkInterfaceType.FastEthernetT
                || type == NetworkInterfaceType.FastEthernetFx
                || type == NetworkInterfaceType.Ethernet3Megabit;
        }

        private static bool IsInCampus(IPAddress ip, AppConfig cfg)
        {
            foreach (string c in cfg.campus_cidrs)
            {
                if (new Cidr(c).Contains(ip)) return true;
            }
            return false;
        }

        private static IPAddress GetIPv4Gateway(IPInterfaceProperties props)
        {
            foreach (GatewayIPAddressInformation g in props.GatewayAddresses)
            {
                if (g.Address != null && g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any))
                    return g.Address;
            }
            return null;
        }

        private static IPAddress GetIPv4Unicast(IPInterfaceProperties props)
        {
            foreach (UnicastIPAddressInformation u in props.UnicastAddresses)
            {
                IPAddress a = u.Address;
                if (a == null || a.AddressFamily != AddressFamily.InterNetwork) continue;
                if (IPAddress.IsLoopback(a)) continue;
                byte[] b = a.GetAddressBytes();
                if (b[0] == 169 && b[1] == 254) continue; // APIPA
                return a;
            }
            return null;
        }

        private static string FormatMac(PhysicalAddress addr)
        {
            if (addr == null) return "未知";
            byte[] b = addr.GetAddressBytes();
            if (b.Length == 0) return "未知";
            string[] parts = new string[b.Length];
            for (int i = 0; i < b.Length; i++) parts[i] = b[i].ToString("X2");
            return string.Join("-", parts);
        }

        private static DetectResult Wait(string message)
        {
            return new DetectResult { Status = DetectStatus.Wait, Message = message };
        }

        private static DetectResult NotSchool(string message)
        {
            return new DetectResult { Status = DetectStatus.NotSchool, Message = message };
        }
    }
}
