using System;

namespace IpgwAutoLogin
{
    /// <summary>
    /// 加密算法自检：与门户前端 JS（blueimp-md5 + js-sha1 + Portal.js XXTEA/Base64）生成的参考向量比对。
    /// 参考向量由 Node 运行门户页面自带的 md5/sha1 库和 Portal.js 中的 XXTEA/Base64 代码得到。
    /// </summary>
    public static class SelfTest
    {
        public static int Run()
        {
            int failed = 0;

            // 向量 1：完整登录参数（参考 token 来自真实 get_challenge 响应格式）
            string token = "38411d0c2e78670adc07f06d8b576a9595ee05aca105f21e6f1b40d453d31496";
            string username = "20235902";
            string password = "TestPass123!";
            string ip = "118.202.40.57";
            string acId = "1";

            string hmd5 = SrunCrypto.HmacMd5Hex(token, password);
            Check(ref failed, "HmacMd5Hex", hmd5, "7afdec26096b832d965d1d79002b46b5");

            string info = SrunCrypto.EncodeUserInfo(username, password, ip, acId, "srun_bx1", token);
            Check(ref failed, "EncodeUserInfo#1", info,
                "{SRBX1}y406BxxzvBJNEABtIabYoSyRs+KW+aHBhfYyxO9VXm9N9c6tiU1Eg52/PH/5tbSfXDsCyP09i9gltvNhZVQMWWTH2JnOY5/qRq4YZy8Mj7cjfYj3I+Fh97DPHK57i1CoCpiNCrwFTvfRUEjU");

            string chksumStr = token + username + token + hmd5 + token + acId + token + ip + token + "200" + token + "1" + token + info;
            Check(ref failed, "Sha1Hex#1", SrunCrypto.Sha1Hex(chksumStr), "0cf0cfed2e671e2953c70831432a4d4014eb4953");

            // 向量 2：短 token / 短账号密码
            string info2 = SrunCrypto.EncodeUserInfo("user1", "p@ss", "10.0.0.5", "1", "srun_bx1", "abc123");
            Check(ref failed, "EncodeUserInfo#2", info2,
                "{SRBX1}nrL/zicLbAwSFdjwcvyDdT3lqiNNlK3KtKgH8OjVtSSZz/KXHQwGwAhW6wK8FMgNY3AnnENxEdq5NjVnBfN5RSaO4zVIly2QLc6vNpph6Uo7RgR9oLY1KlHEUYL=");

            // 向量 3：含中文密码（验证 UTF-16 code unit 版本 XXTEA 与前端一致）
            string token3 = "abc123";
            string password3 = "密码P@ss中文";
            string hmd5b = SrunCrypto.HmacMd5Hex(token3, password3);
            Check(ref failed, "HmacMd5Hex#3", hmd5b, "ad6d7743669684b60b4d4650cdfa76df");
            string info3 = SrunCrypto.EncodeUserInfo("20235902", password3, "118.202.40.57", "1", "srun_bx1", token3);
            Check(ref failed, "EncodeUserInfo#3", info3,
                "{SRBX1}DZvd/zxQc88KExGqQwxK1St5NjhDmCBXZv1ZqLcVPPev3AlVXC2GXkuQhGlVVK8on722pV5wKwDpmt03jSxhzjrJ9Oi/kyCiEOO0cZF4ZLMMG0JUHT6HQFz7jEtgv1vrjQY7W2dqsN9=");
            string chksumStr3 = token3 + "20235902" + token3 + hmd5b + token3 + "1" + token3 + "118.202.40.57" + token3 + "200" + token3 + "1" + token3 + info3;
            Check(ref failed, "Sha1Hex#3", SrunCrypto.Sha1Hex(chksumStr3), "112b37b830d72b9dda129189b43f795348a6a32e");

            Console.WriteLine(failed == 0 ? "自检全部通过" : "自检失败项: " + failed);
            return failed == 0 ? 0 : 1;
        }

        private static void Check(ref int failed, string name, string actual, string expected)
        {
            bool ok = actual == expected;
            Console.WriteLine((ok ? "[PASS] " : "[FAIL] ") + name);
            if (!ok)
            {
                failed++;
                Console.WriteLine("  expected: " + expected);
                Console.WriteLine("  actual  : " + actual);
            }
        }
    }
}
