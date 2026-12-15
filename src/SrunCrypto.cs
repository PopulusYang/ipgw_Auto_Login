using System;
using System.Security.Cryptography;
using System.Text;

namespace IpgwAutoLogin
{
    /// <summary>
    /// 深澜 (SRun) Portal 认证参数加密算法，与 ipgw.neu.edu.cn 前端 Portal.js 完全一致：
    ///  - password 字段："{MD5}" + HMAC-MD5(key=token, msg=password) 十六进制
    ///  - info 字段："{SRBX1}" + 自定义字母表 Base64( XXTEA(JSON, key=token) )
    ///  - chksum：SHA1(token+username+token+hmd5+token+ac_id+token+ip+token+n+token+type+token+info)
    /// </summary>
    public static class SrunCrypto
    {
        private const string Base64Alphabet = "LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA";
        private const uint Delta = 0x9E3779B9u;

        public static string HmacMd5Hex(string token, string password)
        {
            using (HMACMD5 hmac = new HMACMD5(Encoding.UTF8.GetBytes(token)))
            {
                byte[] hash = hmac.ComputeHash(Encoding.UTF8.GetBytes(password));
                return ToHex(hash);
            }
        }

        public static string Sha1Hex(string text)
        {
            using (SHA1 sha = SHA1.Create())
            {
                byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(text));
                return ToHex(hash);
            }
        }

        /// <summary>
        /// 生成 info 参数。info 各项顺序与门户页面 JSON.stringify({username,password,ip,acid,enc_ver}) 一致，
        /// 且 acid 为字符串（门户从 URL 查询参数取得，值类型是字符串）。
        /// </summary>
        public static string EncodeUserInfo(string username, string password, string ip, string acId, string encVer, string token)
        {
            string json = "{\"username\":" + JsonString(username)
                + ",\"password\":" + JsonString(password)
                + ",\"ip\":" + JsonString(ip)
                + ",\"acid\":" + JsonString(acId)
                + ",\"enc_ver\":" + JsonString(encVer) + "}";
            return "{SRBX1}" + CustomBase64Encode(XxteaEncrypt(json, token));
        }

        // ---------- XXTEA（严格复刻前端 JS 的 UTF-16 code unit 版本） ----------

        private static uint[] ToWords(string str, bool includeLength)
        {
            int len = str.Length;
            int n = (len + 3) / 4;
            uint[] v = new uint[includeLength ? n + 1 : n];
            for (int i = 0; i < len; i++)
            {
                v[i >> 2] |= ((uint)str[i]) << ((i & 3) * 8);
            }
            if (includeLength) v[n] = (uint)len;
            return v;
        }

        private static byte[] ToBytes(uint[] v)
        {
            byte[] bytes = new byte[v.Length * 4];
            for (int i = 0; i < v.Length; i++)
            {
                uint w = v[i];
                bytes[i * 4] = (byte)(w & 0xFF);
                bytes[i * 4 + 1] = (byte)((w >> 8) & 0xFF);
                bytes[i * 4 + 2] = (byte)((w >> 16) & 0xFF);
                bytes[i * 4 + 3] = (byte)((w >> 24) & 0xFF);
            }
            return bytes;
        }

        private static byte[] XxteaEncrypt(string str, string key)
        {
            if (str.Length == 0) return new byte[0];
            uint[] v = ToWords(str, true);
            uint[] k = ToWords(key, false);
            if (k.Length < 4)
            {
                uint[] padded = new uint[4];
                Array.Copy(k, padded, k.Length);
                k = padded;
            }

            int n = v.Length - 1;
            uint z = v[n];
            uint y = v[0];
            uint sum = 0;
            int q = (int)Math.Floor(6.0 + 52.0 / (n + 1));
            int p;
            while (q-- > 0)
            {
                sum += Delta;
                uint e = (sum >> 2) & 3;
                for (p = 0; p < n; p++)
                {
                    y = v[p + 1];
                    uint m = ((z >> 5) ^ (y << 2));
                    m += ((y >> 3) ^ (z << 4) ^ (sum ^ y));
                    m += (k[(p & 3) ^ (int)e] ^ z);
                    z = unchecked(v[p] + m);
                    v[p] = z;
                }
                y = v[0];
                uint m2 = ((z >> 5) ^ (y << 2));
                m2 += ((y >> 3) ^ (z << 4) ^ (sum ^ y));
                m2 += (k[(p & 3) ^ (int)e] ^ z);
                z = unchecked(v[n] + m2);
                v[n] = z;
            }
            return ToBytes(v);
        }

        private static string CustomBase64Encode(byte[] data)
        {
            if (data.Length == 0) return "";
            StringBuilder sb = new StringBuilder(((data.Length + 2) / 3) * 4);
            int imax = data.Length - data.Length % 3;
            int i;
            for (i = 0; i < imax; i += 3)
            {
                int b10 = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
                sb.Append(Base64Alphabet[(b10 >> 18) & 63]);
                sb.Append(Base64Alphabet[(b10 >> 12) & 63]);
                sb.Append(Base64Alphabet[(b10 >> 6) & 63]);
                sb.Append(Base64Alphabet[b10 & 63]);
            }
            switch (data.Length - imax)
            {
                case 1:
                    {
                        int b10 = data[i] << 16;
                        sb.Append(Base64Alphabet[(b10 >> 18) & 63]);
                        sb.Append(Base64Alphabet[(b10 >> 12) & 63]);
                        sb.Append("==");
                        break;
                    }
                case 2:
                    {
                        int b10 = (data[i] << 16) | (data[i + 1] << 8);
                        sb.Append(Base64Alphabet[(b10 >> 18) & 63]);
                        sb.Append(Base64Alphabet[(b10 >> 12) & 63]);
                        sb.Append(Base64Alphabet[(b10 >> 6) & 63]);
                        sb.Append('=');
                        break;
                    }
            }
            return sb.ToString();
        }

        /// <summary>与 JavaScript JSON.stringify(string) 等价的字符串转义。</summary>
        public static string JsonString(string s)
        {
            StringBuilder sb = new StringBuilder(s.Length + 2);
            sb.Append('"');
            foreach (char c in s)
            {
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20)
                        {
                            sb.Append("\\u");
                            sb.Append(((int)c).ToString("x4"));
                        }
                        else
                        {
                            sb.Append(c);
                        }
                        break;
                }
            }
            sb.Append('"');
            return sb.ToString();
        }

        private static string ToHex(byte[] bytes)
        {
            StringBuilder sb = new StringBuilder(bytes.Length * 2);
            for (int i = 0; i < bytes.Length; i++)
            {
                sb.Append(bytes[i].ToString("x2"));
            }
            return sb.ToString();
        }
    }
}
