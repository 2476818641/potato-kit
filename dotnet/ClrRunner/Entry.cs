using System;
using System.Reflection;

namespace ClrRunner
{
    // 被 clr_run BOF 通过 ICLRRuntimeHost::ExecuteInDefaultAppDomain 调用：
    //   ClrRunner.Entry.Run("<base64 的 NET 程序集字节>|<命令行参数>")
    // 用 Assembly.Load(byte[]) 全程内存加载，不落盘。
    public static class Entry
    {
        public static int Run(string arg)
        {
            if (string.IsNullOrEmpty(arg)) return 2;
            int sep = arg.IndexOf('|');
            string b64 = sep >= 0 ? arg.Substring(0, sep) : arg;
            string rest = sep >= 0 ? arg.Substring(sep + 1) : "";
            byte[] pe = Convert.FromBase64String(b64);
            Assembly asm = Assembly.Load(pe);
            MethodInfo ep = asm.EntryPoint;
            if (ep == null) return 3;
            string[] argv = rest.Length == 0 ? new string[0] : rest.Split(' ');
            object[] p = ep.GetParameters().Length == 0 ? null : (ep.GetParameters().Length == 1 ? new object[] { argv } : new object[] { argv, null });
            try { ep.Invoke(null, p); return 0; }
            catch (Exception e) { return 1; }
        }
    }
}
