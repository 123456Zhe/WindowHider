// ============================================================
// WindowHider - 窗口隐身器
//
// 按住准星拖到任意窗口上松开，该窗口就会从截图、录屏、
// 远程桌面/监控软件的画面里"隐身"——全屏截屏里会直接透出
// 窗口后面的桌面/其他窗口，就像这个窗口不存在一样，
// 而你自己的屏幕上照常显示、照常操作。
//
// 原理：Windows 官方 API SetWindowDisplayAffinity(hwnd,
//       WDA_EXCLUDEFROMCAPTURE)，DWM 在合成层直接把该窗口
//       排除在一切软件捕获之外。和 DRM 播放器防录屏是同一招。
//
// 编译：双击 build.bat（调用 Windows 自带的 csc.exe，
//       不用装 Visual Studio，不用装任何东西）
// ============================================================

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace WindowHider
{
    // ---------------- Win32 声明 ----------------
    static class Native
    {
        public const uint WDA_NONE = 0;
        public const uint WDA_EXCLUDEFROMCAPTURE = 0x11; // 17

        public const uint PROCESS_CREATE_THREAD = 0x0002;
        public const uint PROCESS_QUERY_INFORMATION = 0x0400;
        public const uint PROCESS_VM_OPERATION = 0x0008;
        public const uint PROCESS_VM_WRITE = 0x0020;
        public const uint PROCESS_VM_READ = 0x0010;
        public const uint PROCESS_ACCESS = PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION
                                          | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ;

        public const uint MEM_COMMIT = 0x1000;
        public const uint MEM_RESERVE = 0x2000;
        public const uint PAGE_EXECUTE_READWRITE = 0x40;
        public const uint MEM_RELEASE = 0x8000;

        public const uint WAIT_OBJECT_0 = 0x00000000;
        public const uint WAIT_TIMEOUT = 0x00000102;
        public const uint STILL_ACTIVE = 259; // GetExitCodeThread 返回 259 表示线程仍在运行

        public const uint TH32CS_SNAPMODULE = 0x00000008;
        public const uint TH32CS_SNAPMODULE32 = 0x00000010;
        public const uint GA_ROOT = 2;
        public const uint DSTINVERT = 0x00550009;

        [StructLayout(LayoutKind.Sequential)]
        public struct RECT { public int Left, Top, Right, Bottom; }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct MODULEENTRY32
        {
            public uint dwSize;
            public uint th32ModuleID;
            public uint th32ProcessID;
            public uint GlblcntUsage;
            public uint ProccntUsage;
            public IntPtr modBaseAddr;
            public uint modBaseSize;
            public IntPtr hModule;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
            public string szModule;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szExePath;
        }

        public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint dwAffinity);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern bool GetWindowDisplayAffinity(IntPtr hWnd, out uint pdwAffinity);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll")]
        public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

        [DllImport("user32.dll")]
        public static extern bool IsWindow(IntPtr hWnd);

        [DllImport("user32.dll")]
        public static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        public static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

        [DllImport("user32.dll")]
        public static extern IntPtr GetAncestor(IntPtr hWnd, uint gaFlags);

        [DllImport("user32.dll")]
        public static extern IntPtr WindowFromPoint(Point point);

        [DllImport("user32.dll")]
        public static extern bool GetCursorPos(out Point lpPoint);

        [DllImport("user32.dll")]
        public static extern IntPtr GetWindowDC(IntPtr hWnd);

        [DllImport("user32.dll")]
        public static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

        [DllImport("user32.dll")]
        public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);

        [DllImport("gdi32.dll")]
        public static extern bool PatBlt(IntPtr hdc, int x, int y, int w, int h, uint rop);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr VirtualAllocEx(IntPtr hProcess, IntPtr lpAddress, uint dwSize,
                                                   uint flAllocationType, uint flProtect);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool VirtualFreeEx(IntPtr hProcess, IntPtr lpAddress, uint dwSize, uint dwFreeType);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool WriteProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress,
                                                     byte[] lpBuffer, uint nSize, out UIntPtr lpNumberOfBytesWritten);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr CreateRemoteThread(IntPtr hProcess, IntPtr lpThreadAttributes,
                                                       uint dwStackSize, IntPtr lpStartAddress,
                                                       IntPtr lpParameter, uint dwCreationFlags, IntPtr lpThreadId);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GetExitCodeThread(IntPtr hThread, out uint lpExitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool IsWow64Process(IntPtr hProcess, out bool wow64Process);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

        // 注意：必须显式 CharSet.Unicode，否则默认按 ANSI 绑定 Module32FirstA，
        // 与 Unicode 版 MODULEENTRY32 的 dwSize 对不上，枚举直接失败。
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool Module32First(IntPtr hSnapshot, ref MODULEENTRY32 lpme);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool Module32Next(IntPtr hSnapshot, ref MODULEENTRY32 lpme);
    }

    // ---------------- PE 导出表解析 ----------------
    // 用途：在目标进程里算出 SetWindowDisplayAffinity 的真实地址。
    // 因为该 API 必须由"拥有窗口的进程自己"调用，外部进程调会直接被拒绝，
    // 所以我们向目标进程注入一小段机器码，让它自己调。
    // 要注入就得先知道函数在目标进程里的地址：读目标进程 user32.dll 的
    // 加载基址 + 解析磁盘上同版本 DLL 的导出表得到 RVA，两者相加即得。
    static class PeExport
    {
        public static uint GetExportRva(string dllPath, string funcName)
        {
            byte[] data;
            try { data = File.ReadAllBytes(dllPath); }
            catch { return 0; }
            if (data.Length < 0x40 || data[0] != 'M' || data[1] != 'Z') return 0;

            uint e_lfanew = BitConverter.ToUInt32(data, 0x3C);
            if (e_lfanew + 24 > (uint)data.Length) return 0;
            if (data[e_lfanew] != 'P' || data[e_lfanew + 1] != 'E') return 0;

            ushort numSections = BitConverter.ToUInt16(data, (int)e_lfanew + 6);
            ushort optSize = BitConverter.ToUInt16(data, (int)e_lfanew + 20);
            int optOff = (int)e_lfanew + 24;
            if (optOff + optSize > data.Length) return 0;

            ushort magic = BitConverter.ToUInt16(data, optOff);
            int exportDirOff; // DataDirectory[0] 偏移
            if (magic == 0x10b) exportDirOff = optOff + 96;       // PE32
            else if (magic == 0x20b) exportDirOff = optOff + 112; // PE32+
            else return 0;

            uint exportRva = BitConverter.ToUInt32(data, exportDirOff);
            int secOff = optOff + optSize;

            uint numNames = ReadU32(data, secOff, numSections, exportRva + 24);
            uint addrFuncs = ReadU32(data, secOff, numSections, exportRva + 28);
            uint addrNames = ReadU32(data, secOff, numSections, exportRva + 32);
            uint addrOrdinals = ReadU32(data, secOff, numSections, exportRva + 36);
            if (numNames == 0 || numNames == 0xFFFFFFFF) return 0;

            for (uint i = 0; i < numNames; i++)
            {
                uint nameRva = ReadU32(data, secOff, numSections, addrNames + i * 4);
                if (nameRva == 0xFFFFFFFF) continue;
                if (ReadAscii(data, secOff, numSections, nameRva) == funcName)
                {
                    ushort ord = ReadU16(data, secOff, numSections, addrOrdinals + i * 2);
                    return ReadU32(data, secOff, numSections, addrFuncs + (uint)ord * 4);
                }
            }
            return 0;
        }

        static int RvaToOffset(byte[] data, int secOff, ushort numSections, uint rva)
        {
            for (int i = 0; i < numSections; i++)
            {
                int s = secOff + i * 40;
                if (s + 40 > data.Length) break;
                uint vsize = BitConverter.ToUInt32(data, s + 8);
                uint vaddr = BitConverter.ToUInt32(data, s + 12);
                uint rawSize = BitConverter.ToUInt32(data, s + 16);
                uint rawPtr = BitConverter.ToUInt32(data, s + 20);
                uint size = Math.Max(vsize, rawSize);
                if (rva >= vaddr && rva < vaddr + size)
                    return (int)(rawPtr + (rva - vaddr));
            }
            return -1;
        }

        static uint ReadU32(byte[] data, int secOff, ushort numSections, uint rva)
        {
            int off = RvaToOffset(data, secOff, numSections, rva);
            if (off < 0 || off + 4 > data.Length) return 0xFFFFFFFF;
            return BitConverter.ToUInt32(data, off);
        }

        static ushort ReadU16(byte[] data, int secOff, ushort numSections, uint rva)
        {
            int off = RvaToOffset(data, secOff, numSections, rva);
            if (off < 0 || off + 2 > data.Length) return 0xFFFF;
            return BitConverter.ToUInt16(data, off);
        }

        static string ReadAscii(byte[] data, int secOff, ushort numSections, uint rva)
        {
            int off = RvaToOffset(data, secOff, numSections, rva);
            if (off < 0) return "";
            int end = off;
            while (end < data.Length && data[end] != 0 && end - off < 256) end++;
            return Encoding.ASCII.GetString(data, off, end - off);
        }
    }

    // ---------------- 注入器 ----------------
    static class Injector
    {
        public static string LastError = "";

        // affinity: 0x11=隐身, 0=恢复
        public static bool SetAffinity(IntPtr hwnd, uint affinity)
        {
            LastError = "";
            uint pid;
            Native.GetWindowThreadProcessId(hwnd, out pid);
            if (pid == 0) { LastError = "无法获取窗口所属进程"; return false; }

            IntPtr hProcess = Native.OpenProcess(Native.PROCESS_ACCESS, false, pid);
            if (hProcess == IntPtr.Zero)
            {
                int err = Marshal.GetLastWin32Error();
                LastError = err == 5
                    ? "拒绝访问：目标以更高权限运行，请以管理员身份运行本工具"
                    : "无法打开目标进程，错误码 " + err;
                return false;
            }

            try
            {
                // 判断目标进程是 32 位还是 64 位
                bool targetIs64;
                if (IntPtr.Size == 8)
                {
                    bool wow; Native.IsWow64Process(hProcess, out wow);
                    targetIs64 = !wow;
                }
                else
                {
                    bool selfWow; Native.IsWow64Process(Native.GetCurrentProcess(), out selfWow);
                    if (selfWow)
                    {
                        bool wow; Native.IsWow64Process(hProcess, out wow);
                        if (!wow) { LastError = "32 位工具无法注入 64 位进程，请换 64 位系统编译"; return false; }
                    }
                    targetIs64 = false;
                }

                IntPtr funcAddr = GetRemoteProcAddress(pid, targetIs64, "user32.dll", "SetWindowDisplayAffinity");
                if (funcAddr == IntPtr.Zero) { LastError = "无法定位目标进程中的 SetWindowDisplayAffinity"; return false; }

                byte[] code = targetIs64 ? Build64(hwnd, funcAddr, affinity)
                                         : Build32(hwnd, funcAddr, affinity);

                IntPtr remote = Native.VirtualAllocEx(hProcess, IntPtr.Zero, (uint)code.Length,
                    Native.MEM_COMMIT | Native.MEM_RESERVE, Native.PAGE_EXECUTE_READWRITE);
                if (remote == IntPtr.Zero) { LastError = "远程内存分配失败"; return false; }

                UIntPtr written;
                if (!Native.WriteProcessMemory(hProcess, remote, code, (uint)code.Length, out written))
                {
                    Native.VirtualFreeEx(hProcess, remote, 0, Native.MEM_RELEASE);
                    LastError = "远程内存写入失败"; return false;
                }

                IntPtr hThread = Native.CreateRemoteThread(hProcess, IntPtr.Zero, 0, remote,
                                                           IntPtr.Zero, 0, IntPtr.Zero);
                if (hThread == IntPtr.Zero)
                {
                    Native.VirtualFreeEx(hProcess, remote, 0, Native.MEM_RELEASE);
                    LastError = "创建远程线程失败，错误码 " + Marshal.GetLastWin32Error(); return false;
                }

                uint waitResult = Native.WaitForSingleObject(hThread, 5000);
                if (waitResult != Native.WAIT_OBJECT_0)
                {
                    // 超时（或等待失败）：远程线程可能还在执行 shellcode，
                    // 此时释放远程内存会把线程正在执行的代码页抽走，导致目标进程崩溃。
                    // 这块内存只有几十字节，故意不释放（泄漏），保进程不崩比省内存重要。
                    // 注意 CloseHandle 只关闭我们这边的线程句柄，不会终止远程线程本身。
                    Native.CloseHandle(hThread);
                    LastError = waitResult == Native.WAIT_TIMEOUT
                        ? "远程线程 5 秒内未结束，注入已取消（目标进程不受影响）"
                        : "等待远程线程失败，错误码 " + Marshal.GetLastWin32Error();
                    return false;
                }
                uint exitCode = 0;
                Native.GetExitCodeThread(hThread, out exitCode);
                Native.CloseHandle(hThread);
                Native.VirtualFreeEx(hProcess, remote, 0, Native.MEM_RELEASE);

                // STILL_ACTIVE(259) 表示线程仍在运行，不能当作成功（之前会漏过
                // 下面两道检查被误判为成功）；正常等待返回后不应出现，这里做防御性检查。
                if (exitCode == Native.STILL_ACTIVE)
                {
                    LastError = "远程线程仍在运行，注入结果未知";
                    return false;
                }
                if (exitCode == 0) { LastError = "目标进程内调用 API 失败"; return false; }
                if (exitCode >= 0xC0000000)
                {
                    LastError = string.Format("目标进程内执行崩溃（异常码 0x{0:X8}），请截图反馈", exitCode);
                    return false;
                }

                // 二次验证：跨进程直接读该窗口的 affinity（读是允许的）。
                // 注意 Win10 2004 以下的系统会把 0x11 当作 WDA_MONITOR(1) 生效，
                // 所以只要"非 0"就算设置成功，"0"算清除成功。
                uint actual = 0;
                if (Native.GetWindowDisplayAffinity(hwnd, out actual))
                {
                    bool expectHidden = (affinity != Native.WDA_NONE);
                    bool isHidden = (actual != Native.WDA_NONE);
                    if (expectHidden == isHidden) return true;
                    LastError = "注入调用已执行，但系统未接受该窗口的隐身设置";
                    return false;
                }
                return true;
            }
            finally { Native.CloseHandle(hProcess); }
        }

        static IntPtr GetRemoteProcAddress(uint pid, bool targetIs64, string dllName, string funcName)
        {
            // 1) 目标进程里 user32.dll 的加载基址
            IntPtr snap = Native.CreateToolhelp32Snapshot(
                Native.TH32CS_SNAPMODULE | Native.TH32CS_SNAPMODULE32, pid);
            if (snap == new IntPtr(-1)) return IntPtr.Zero;
            IntPtr baseAddr = IntPtr.Zero;
            try
            {
                var me = new Native.MODULEENTRY32();
                me.dwSize = (uint)Marshal.SizeOf(typeof(Native.MODULEENTRY32));
                if (Native.Module32First(snap, ref me))
                {
                    do
                    {
                        if (string.Equals(me.szModule, dllName, StringComparison.OrdinalIgnoreCase))
                        { baseAddr = me.modBaseAddr; break; }
                    } while (Native.Module32Next(snap, ref me));
                }
            }
            finally { Native.CloseHandle(snap); }
            if (baseAddr == IntPtr.Zero) return IntPtr.Zero;

            // 2) 磁盘上对应版本 DLL 的导出表 RVA
            string windir = Environment.GetEnvironmentVariable("windir");
            if (string.IsNullOrEmpty(windir)) windir = @"C:\Windows";
            string dllPath = (!targetIs64 && Environment.Is64BitOperatingSystem)
                ? Path.Combine(windir, @"SysWOW64\" + dllName)
                : Path.Combine(windir, @"System32\" + dllName);
            uint rva = PeExport.GetExportRva(dllPath, funcName);
            if (rva == 0) return IntPtr.Zero;

            return new IntPtr(baseAddr.ToInt64() + rva);
        }

        // x64: SetWindowDisplayAffinity(hwnd, affinity)
        // 注意：CreateRemoteThread 启动时 RSP 是 8 字节对齐（RtlUserThreadStart 经 call 进入），
        // 而 x64 ABI 要求 call 之前 RSP 必须 16 字节对齐，否则被调函数里一旦用 movaps 等对齐指令
        // 就会崩溃（0xC0000005）。所以先 sub rsp,0x28（8 字节对齐 + 32 字节影子空间），调完恢复。
        static byte[] Build64(IntPtr hwnd, IntPtr func, uint affinity)
        {
            var sc = new List<byte>();
            sc.AddRange(new byte[] { 0x48, 0x83, 0xEC, 0x28 });          // sub rsp, 0x28
            sc.AddRange(new byte[] { 0x48, 0xB9 });
            sc.AddRange(BitConverter.GetBytes(hwnd.ToInt64()));          // mov rcx, hwnd
            sc.AddRange(new byte[] { 0x48, 0xC7, 0xC2 });
            sc.AddRange(BitConverter.GetBytes(affinity));                // mov rdx, affinity
            sc.AddRange(new byte[] { 0x48, 0xB8 });
            sc.AddRange(BitConverter.GetBytes(func.ToInt64()));          // mov rax, func
            sc.AddRange(new byte[] { 0xFF, 0xD0 });                      // call rax
            sc.AddRange(new byte[] { 0x48, 0x83, 0xC4, 0x28 });          // add rsp, 0x28
            sc.Add(0xC3);                                                // ret
            return sc.ToArray();
        }

        // x86: push affinity; push hwnd; call func  (stdcall)
        static byte[] Build32(IntPtr hwnd, IntPtr func, uint affinity)
        {
            var sc = new List<byte>();
            sc.Add(0x68); sc.AddRange(BitConverter.GetBytes(affinity));  // push affinity
            sc.Add(0x68); sc.AddRange(BitConverter.GetBytes(hwnd.ToInt32())); // push hwnd
            sc.Add(0xB8); sc.AddRange(BitConverter.GetBytes(func.ToInt32()));  // mov eax, func
            sc.AddRange(new byte[] { 0xFF, 0xD0 });                      // call eax
            sc.Add(0xC3);                                                // ret
            return sc.ToArray();
        }
    }
}

namespace WindowHider
{
    // ---------------- 主界面 ----------------
    class MainForm : Form
    {
        Button btnFinder;
        Label lblTarget;
        ListView lv;
        Button btnUnprotect;
        Button btnUnprotectAll;
        CheckBox chkSelf;
        Label lblStatus;
        NotifyIcon tray;
        System.Windows.Forms.Timer autoTimer;

        bool dragging = false;
        IntPtr highlightHwnd = IntPtr.Zero;

        // 窗口的稳定身份：HWND + 所属进程的 PID 与创建时间。
        // 单存裸 HWND 不够，Windows 会把已销毁窗口的句柄值复用给新窗口；
        // 复用后若身份不符，就当死句柄处理，绝不向无关进程注入。
        struct WinId
        {
            public uint Pid;
            public long StartTicks; // 进程创建时间（Ticks），拿不到时为 0
            public WinId(uint pid, long startTicks) { Pid = pid; StartTicks = startTicks; }
        }

        // 自动隐身名单：进程名（小写，不带 .exe）
        readonly HashSet<string> autoExes = new HashSet<string>();
        // 已隐身的窗口：HWND -> 记录时的进程身份。
        // 每次使用前用 CurrentWinId 核对，身份不符即当死句柄移除。
        readonly Dictionary<IntPtr, WinId> hiddenHwnds = new Dictionary<IntPtr, WinId>();
        // 还原失败、仍保留在列表里可重试的窗口：HWND -> 失败原因。
        // 还原成功或重新隐身成功时清除。用于列表「还原失败」状态与状态栏提示。
        readonly Dictionary<IntPtr, string> restoreFailed = new Dictionary<IntPtr, string>();

        // ---- 注入改异步后新增的状态（UI 线程与后台线程共享） ----
        // 保护下面四个集合的锁
        readonly object stateLock = new object();
        // 串行化所有注入调用：Injector.LastError 是静态共享的，并发调用会互相覆盖
        readonly object injectLock = new object();
        // 注入失败的退避：exe（小写）-> 下次可重试的时间
        readonly Dictionary<string, DateTime> retryAfter = new Dictionary<string, DateTime>();
        // 连续失败次数：exe（小写）-> 次数
        readonly Dictionary<string, int> failCount = new Dictionary<string, int>();
        // 后台自动补隐身进行中（避免多轮重叠）
        bool autoBusy = false;
        // 正在关闭（FormClosing 已触发）：后台隐身任务看到此标志立即停手，
        // 否则可能在 UnprotectAll 还原之后又把窗口重新隐身
        bool closing = false;
        // 手动还原的代际计数：每次「取消所选保护」/「全部还原」递增。
        // 在途的后台隐身任务启动时捕获一个快照，每次注入前校验未变才继续，
        // 否则用户刚还原、后台却把窗口重新隐身（且 autoExes 已被清，之后无人还原）。
        int restoreGeneration = 0;

        const int MaxAutoRetries = 5;       // 同一 exe 连续失败 5 次后停止自动重试
        const int MaxBackoffSeconds = 300;  // 退避上限 5 分钟

        public MainForm()
        {
            Text = "窗口隐身器";
            ClientSize = new Size(540, 430);
            StartPosition = FormStartPosition.CenterScreen;
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;

            var lblHelp = new Label()
            {
                Text = "按住下面的准星不放，拖到任意窗口上松开，\r\n该窗口就会从截图 / 录屏 / 远程画面里隐身（Win10 2004+ 上截屏里直接透出后面内容），\r\n你自己屏幕上照常显示。之后该程序新开的窗口会自动隐身。",
                Location = new Point(12, 10),
                Size = new Size(516, 48),
            };
            Controls.Add(lblHelp);

            btnFinder = new Button()
            {
                Text = "🎯 按住拖到目标窗口",
                Location = new Point(12, 62),
                Size = new Size(200, 40),
                Font = new Font(Font.FontFamily, 11),
            };
            btnFinder.MouseDown += FinderDown;
            btnFinder.MouseUp += FinderUp;
            btnFinder.MouseMove += FinderMove;
            Controls.Add(btnFinder);

            lblTarget = new Label()
            {
                Text = "当前目标：无",
                Location = new Point(224, 62),
                Size = new Size(304, 40),
                ForeColor = Color.Gray,
            };
            Controls.Add(lblTarget);

            lv = new ListView()
            {
                Location = new Point(12, 112),
                Size = new Size(516, 210),
                View = View.Details,
                FullRowSelect = true,
                GridLines = true,
            };
            lv.Columns.Add("程序", 140);
            lv.Columns.Add("PID", 70);
            lv.Columns.Add("窗口标题", 220);
            lv.Columns.Add("状态", 80);
            Controls.Add(lv);

            btnUnprotect = new Button()
            {
                Text = "取消所选保护",
                Location = new Point(12, 332),
                Size = new Size(120, 30),
            };
            btnUnprotect.Click += (s, e) => UnprotectSelected();
            Controls.Add(btnUnprotect);

            btnUnprotectAll = new Button()
            {
                Text = "全部还原",
                Location = new Point(142, 332),
                Size = new Size(120, 30),
            };
            btnUnprotectAll.Click += (s, e) => UnprotectAll();
            Controls.Add(btnUnprotectAll);

            chkSelf = new CheckBox()
            {
                Text = "连本工具一起隐身",
                Location = new Point(280, 337),
                Size = new Size(160, 24),
            };
            chkSelf.CheckedChanged += (s, e) =>
            {
                // 自己的窗口直接调 API 就行，不用注入
                Native.SetWindowDisplayAffinity(Handle,
                    chkSelf.Checked ? Native.WDA_EXCLUDEFROMCAPTURE : Native.WDA_NONE);
            };
            Controls.Add(chkSelf);

            lblStatus = new Label()
            {
                Text = "就绪",
                Location = new Point(12, 372),
                Size = new Size(516, 44),
                ForeColor = Color.Gray,
            };
            Controls.Add(lblStatus);

            // 最小化到托盘
            tray = new NotifyIcon()
            {
                Icon = SystemIcons.Shield,
                Text = "窗口隐身器（双击还原）",
                Visible = false,
            };
            tray.DoubleClick += (s, e) =>
            {
                Show(); WindowState = FormWindowState.Normal;
                tray.Visible = false;
            };
            Resize += (s, e) =>
            {
                if (WindowState == FormWindowState.Minimized)
                { Hide(); tray.Visible = true; }
            };

            // 每 2 秒：给自动名单里的进程新开窗口补隐身
            autoTimer = new System.Windows.Forms.Timer() { Interval = 2000 };
            autoTimer.Tick += (s, e) => AutoProtectTick();
            autoTimer.Start();

            FormClosing += (s, e) =>
            {
                // 先停定时器并立关闭标志，再还原：在途的后台隐身任务看到标志会停手，
                // 否则它可能在还原之后又把窗口重新隐身，进程一退就再也还原不了
                autoTimer.Stop();
                lock (stateLock) { closing = true; }
                int closeFail = UnprotectAllOnClose();
                // issue #1：关闭时仍有窗口还原失败，提示一次而不是静默退出
                if (closeFail > 0)
                    MessageBox.Show(this,
                        closeFail + " 个窗口还原失败，关闭后它们可能仍处于隐身状态。\r\n"
                        + "可重新打开本工具，拖准星到该窗口后再「取消所选保护」，或关闭该窗口所属程序。",
                        "窗口隐身器", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                tray.Visible = false; tray.Dispose();
            };
        }

        // ---------- 准星拖拽（Spy++ 式） ----------
        void FinderDown(object s, MouseEventArgs e)
        {
            if (e.Button != MouseButtons.Left) return;
            dragging = true;
            btnFinder.Capture = true;
            Cursor.Current = Cursors.Cross;
            lblTarget.Text = "当前目标：拖动中…";
        }

        void FinderMove(object s, MouseEventArgs e)
        {
            if (!dragging) return;
            Point pt;
            Native.GetCursorPos(out pt);
            IntPtr w = Native.WindowFromPoint(pt);
            w = Native.GetAncestor(w, Native.GA_ROOT);
            if (w == Handle || w == IntPtr.Zero) w = IntPtr.Zero;

            if (w != highlightHwnd)
            {
                EraseHighlight();
                highlightHwnd = w;
                DrawHighlight();
            }
            lblTarget.Text = "当前目标：" + (w == IntPtr.Zero ? "（无）" : Describe(w));
        }

        void FinderUp(object s, MouseEventArgs e)
        {
            if (!dragging) return;
            dragging = false;
            btnFinder.Capture = false;
            IntPtr target = highlightHwnd; // 先取值，再擦除
            EraseHighlight();

            if (target == IntPtr.Zero) { lblTarget.Text = "当前目标：无"; return; }
            ProtectWindowPick(target);
        }

        string Describe(IntPtr hwnd)
        {
            uint pid; Native.GetWindowThreadProcessId(hwnd, out pid);
            string exe = ExeNameOf(pid);
            var sb = new StringBuilder(256);
            Native.GetWindowText(hwnd, sb, sb.Capacity);
            string title = sb.ToString();
            if (title.Length > 24) title = title.Substring(0, 24) + "…";
            return exe + (string.IsNullOrEmpty(title) ? "" : " - " + title);
        }

        void DrawHighlight()
        {
            if (highlightHwnd == IntPtr.Zero) return;
            Native.RECT rc;
            if (!Native.GetWindowRect(highlightHwnd, out rc)) return;
            IntPtr hdc = Native.GetWindowDC(highlightHwnd);
            if (hdc == IntPtr.Zero) return;
            int w = rc.Right - rc.Left, h = rc.Bottom - rc.Top, t = 5;
            Native.PatBlt(hdc, 0, 0, w, t, Native.DSTINVERT);
            Native.PatBlt(hdc, 0, h - t, w, t, Native.DSTINVERT);
            Native.PatBlt(hdc, 0, 0, t, h, Native.DSTINVERT);
            Native.PatBlt(hdc, w - t, 0, t, h, Native.DSTINVERT);
            Native.ReleaseDC(highlightHwnd, hdc);
        }

        void EraseHighlight()
        {
            // 反色再画一次即擦除
            DrawHighlight();
            highlightHwnd = IntPtr.Zero;
        }

        // ---------- 保护逻辑 ----------
        void ProtectWindowPick(IntPtr hwnd)
        {
            lock (stateLock) { if (closing) return; }
            uint pid; Native.GetWindowThreadProcessId(hwnd, out pid);
            string exe = ExeNameOf(pid);
            if (string.IsNullOrEmpty(exe)) { SetStatus("无法识别目标进程"); return; }

            int myGen;
            lock (stateLock) { autoExes.Add(exe.ToLower()); myGen = restoreGeneration; }
            IntPtr selfHandle = Handle;
            SetStatus(exe + " 正在隐身…");
            // 注入放后台线程：同步注入最长 5 秒/窗口，直接放 UI 线程会卡界面
            ThreadPool.QueueUserWorkItem(_ =>
            {
                int ok = 0, fail = 0;
                string err = "";
                foreach (var w in TopWindowsOf(pid, selfHandle))
                {
                    // closing 或用户在此期间做过手动还原（代际已变）→ 立即停手，
                    // 否则会把用户刚还原的窗口又重新隐身
                    lock (stateLock) { if (closing || restoreGeneration != myGen) return; }
                    // 已在集合且身份未变、确实处于隐身状态 → 跳过；
                    // 身份不符（句柄被复用）或实际未隐身 → 重新注入
                    if (AlreadyHidden(w)) { ok++; continue; }
                    bool done;
                    WinId id;
                    if (!CurrentWinId(w, out id)) { continue; } // 窗口已消失
                    // issue #7：注入前先登记进 hiddenHwnds（与代际校验同一把锁）。
                    // 注入最长数秒，若注入后才登记，期间用户点还原/关窗口时还原
                    // 快照看不到这个在途窗口，注入完成又因代际已变被丢弃，窗口
                    // 实际已隐身却不在集合里，成为无人能还原的孤儿。先登记则
                    // 还原快照必然包含它，且还原注入与隐身注入同走 injectLock
                    // 串行化，顺序恒为先隐身、后还原；之后才想登记的会被代际
                    // 校验挡下，根本不会注入。
                    lock (stateLock)
                    {
                        if (closing || restoreGeneration != myGen) return;
                        hiddenHwnds[w] = id;
                    }
                    lock (injectLock)
                    {
                        done = Injector.SetAffinity(w, Native.WDA_EXCLUDEFROMCAPTURE);
                        if (!done) err = Injector.LastError;
                    }
                    if (done)
                    {
                        lock (stateLock)
                        {
                            // 注入期间用户已手动还原/关闭：窗口已预登记，交给
                            // 还原路径处理（或留在集合里可见可还原），只停手。
                            // 并发另一路注入失败可能已撤销预登记，缺失则补登记
                            // 并标还原失败，保证已隐身的窗口永远可见可还原。
                            if (closing || restoreGeneration != myGen)
                            {
                                if (!hiddenHwnds.ContainsKey(w))
                                {
                                    hiddenHwnds[w] = id;
                                    restoreFailed[w] = "还原期间完成隐身，请再点一次还原";
                                }
                                return;
                            }
                            hiddenHwnds[w] = id; // 重申登记，防并发失败路径误删预登记
                            restoreFailed.Remove(w); // 重新隐身成功，清掉旧的「还原失败」标记
                        }
                        ok++;
                    }
                    else
                    {
                        // 注入失败且窗口实际未隐身 → 撤销预登记；实际已隐身
                        // （并发的另一路注入成功）则保留登记，防孤儿。
                        uint actual;
                        if (Native.GetWindowDisplayAffinity(w, out actual)
                            && actual == Native.WDA_NONE)
                        {
                            lock (stateLock)
                            {
                                WinId cur;
                                if (hiddenHwnds.TryGetValue(w, out cur)
                                    && cur.Pid == id.Pid && cur.StartTicks == id.StartTicks)
                                    hiddenHwnds.Remove(w);
                            }
                        }
                        fail++;
                    }
                }
                SafeBeginInvoke(() =>
                {
                    RefreshList();
                    if (fail > 0 && ok == 0)
                        SetStatus("失败：" + err);
                    else
                        SetStatus(string.Format("{0} 已隐身（{1} 个窗口），之后新开的窗口会自动隐身", exe, ok)
                                  + (fail > 0 ? string.Format("，{0} 个失败", fail) : ""));
                });
            });
        }

        void AutoProtectTick()
        {
            List<string> exes;
            int myGen;
            lock (stateLock)
            {
                if (closing) return;
                if (autoBusy) return; // 上一轮后台补隐身还没跑完，等下一轮
                autoBusy = true;
                exes = new List<string>(autoExes);
                myGen = restoreGeneration;
            }
            IntPtr selfHandle = Handle;
            // 注入放后台线程：WinForms Timer 回调跑在 UI 线程，同步注入会卡界面
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    bool changed = false;
                    // 死句柄清理：窗口已销毁、或 HWND 被系统复用给别的进程 → 移除。
                    // 这步绝不能被 autoExes 为空短路（原 bug #5）：放弃重试后
                    // 自动名单清空，死句柄却会永远留在集合里等复用导致误判。
                    List<KeyValuePair<IntPtr, WinId>> entries;
                    lock (stateLock) { entries = new List<KeyValuePair<IntPtr, WinId>>(hiddenHwnds); }
                    var dead = new List<KeyValuePair<IntPtr, WinId>>();
                    foreach (var kv in entries)
                        if (!StillSameWindow(kv.Key, kv.Value)) dead.Add(kv);
                    if (dead.Count > 0)
                    {
                        lock (stateLock)
                        {
                            foreach (var kv in dead)
                            {
                                WinId cur;
                                if (hiddenHwnds.TryGetValue(kv.Key, out cur)
                                    && cur.Pid == kv.Value.Pid && cur.StartTicks == kv.Value.StartTicks)
                                { hiddenHwnds.Remove(kv.Key); restoreFailed.Remove(kv.Key); changed = true; }
                            }
                        }
                    }

                    int selfPid;
                    using (Process self = Process.GetCurrentProcess()) { selfPid = self.Id; }

                    var gaveUp = new List<string>();
                    foreach (string exe in exes)
                    {
                        // 退避中：跳过，等下一轮
                        lock (stateLock)
                        {
                            DateTime t;
                            if (retryAfter.TryGetValue(exe, out t) && DateTime.Now < t) continue;
                        }
                        Process[] ps;
                        try { ps = Process.GetProcessesByName(exe); }
                        catch { continue; }
                        int attempted = 0, ok = 0;
                        bool abort = false;
                        try
                        {
                            foreach (var p in ps)
                            {
                                uint pid = (uint)p.Id;
                                if (pid == (uint)selfPid) continue;
                                foreach (var w in TopWindowsOf(pid, selfHandle))
                                {
                                    // closing 或用户期间手动还原（代际变）→ 停手
                                    lock (stateLock) { if (closing || restoreGeneration != myGen) { abort = true; break; } }
                                    // 身份未变且确实隐身 → 跳过；句柄复用/未隐身 → 重新注入
                                    if (AlreadyHidden(w)) continue;
                                    WinId wid;
                                    if (!CurrentWinId(w, out wid)) continue; // 窗口已消失
                                    // issue #7：同 ProtectWindowPick，注入前先登记
                                    // （与代际校验同一把锁），防在途注入被还原
                                    // 快照漏掉后成孤儿。
                                    lock (stateLock)
                                    {
                                        if (closing || restoreGeneration != myGen) { abort = true; break; }
                                        hiddenHwnds[w] = wid;
                                    }
                                    changed = true;
                                    attempted++;
                                    bool done;
                                    lock (injectLock)
                                    {
                                        done = Injector.SetAffinity(w, Native.WDA_EXCLUDEFROMCAPTURE);
                                    }
                                    if (done)
                                    {
                                        lock (stateLock)
                                        {
                                            // 代际已变：已预登记，交还原路径处理，只停手；
                                            // 登记被并发失败路径误删则补登记标失败，防孤儿
                                            if (closing || restoreGeneration != myGen)
                                            {
                                                if (!hiddenHwnds.ContainsKey(w))
                                                {
                                                    hiddenHwnds[w] = wid;
                                                    restoreFailed[w] = "还原期间完成隐身，请再点一次还原";
                                                }
                                                abort = true; break;
                                            }
                                            hiddenHwnds[w] = wid; // 重申登记
                                            restoreFailed.Remove(w);
                                        }
                                        ok++;
                                    }
                                    else
                                    {
                                        // 注入失败且实际未隐身 → 撤销预登记；
                                        // 实际已隐身（并发注入成功）保留登记防孤儿。
                                        uint actual;
                                        if (Native.GetWindowDisplayAffinity(w, out actual)
                                            && actual == Native.WDA_NONE)
                                        {
                                            lock (stateLock)
                                            {
                                                WinId cur;
                                                if (hiddenHwnds.TryGetValue(w, out cur)
                                                    && cur.Pid == wid.Pid && cur.StartTicks == wid.StartTicks)
                                                    hiddenHwnds.Remove(w);
                                            }
                                        }
                                    }
                                }
                                if (abort) break;
                            }
                        }
                        finally
                        {
                            // 提前 return 也要释放所有进程句柄（Dispose 可重复调用）
                            foreach (var p in ps) { try { p.Dispose(); } catch { } }
                        }
                        if (abort) break; // 跳出去刷新列表（预登记窗口要可见）；finally 仍清 autoBusy
                        // 失败退避与重试上限：指数退避 10s/20s/40s/80s（上限 5 分钟），
                        // 连续 5 次失败后停止自动重试（用户重新拖准星可再试）
                        lock (stateLock)
                        {
                            if (attempted > 0 && ok == 0)
                            {
                                int n = 0;
                                failCount.TryGetValue(exe, out n);
                                n++;
                                failCount[exe] = n;
                                if (n >= MaxAutoRetries)
                                {
                                    autoExes.Remove(exe);
                                    failCount.Remove(exe);
                                    retryAfter.Remove(exe);
                                    gaveUp.Add(exe);
                                }
                                else
                                {
                                    int delay = Math.Min(10 << (n - 1), MaxBackoffSeconds);
                                    retryAfter[exe] = DateTime.Now.AddSeconds(delay);
                                }
                            }
                            else if (ok > 0)
                            {
                                failCount.Remove(exe);
                                retryAfter.Remove(exe);
                            }
                        }
                    }

                    if (changed || gaveUp.Count > 0)
                    {
                        SafeBeginInvoke(() =>
                        {
                            if (changed) RefreshList();
                            if (gaveUp.Count > 0)
                                SetStatus(string.Join("、", gaveUp.ToArray())
                                    + " 连续 " + MaxAutoRetries + " 次注入失败，已停止自动重试（重新拖准星可再试）");
                        });
                    }
                }
                finally
                {
                    lock (stateLock) { autoBusy = false; }
                }
            });
        }

        // selfHandle 由调用方在 UI 线程传入，避免后台线程访问控件 Handle
        List<IntPtr> TopWindowsOf(uint pid, IntPtr selfHandle)
        {
            var list = new List<IntPtr>();
            IntPtr self = selfHandle;
            Native.EnumWindows((h, l) =>
            {
                uint wpid; Native.GetWindowThreadProcessId(h, out wpid);
                if (wpid != pid) return true;
                if (h == self) return true;
                if (!Native.IsWindowVisible(h)) return true;
                if (Native.GetAncestor(h, Native.GA_ROOT) != h) return true;
                list.Add(h);
                return true;
            }, IntPtr.Zero);
            return list;
        }

        string ExeNameOf(uint pid)
        {
            try
            {
                // Process 对象持有进程句柄，必须 Dispose；准星拖动时每鼠标移动
                // 都会调一次，不释放就是每移动漏一个句柄。
                using (Process p = Process.GetProcessById((int)pid))
                {
                    return p.ProcessName;
                }
            }
            catch { return ""; }
        }

        // 进程创建时间（Ticks）。拿不到（进程已退出/无权限）时返回 0。
        static long ProcessStartTicks(uint pid)
        {
            try
            {
                using (Process p = Process.GetProcessById((int)pid))
                {
                    try { return p.StartTime.Ticks; }
                    catch { return 0; }
                }
            }
            catch { return 0; }
        }

        // 读取窗口当前的稳定身份（HWND 所属进程的 PID + 创建时间）。
        // 窗口已不存在、或拿不到 PID 时返回 false。
        static bool CurrentWinId(IntPtr hwnd, out WinId id)
        {
            id = new WinId(0, 0);
            if (!Native.IsWindow(hwnd)) return false;
            uint pid;
            Native.GetWindowThreadProcessId(hwnd, out pid);
            if (pid == 0) return false;
            id = new WinId(pid, ProcessStartTicks(pid));
            return true;
        }

        // 集合里记录的句柄是否仍指向当初那个进程的窗口。
        // 句柄被系统复用给别的进程（或窗口已销毁）时返回 false。
        static bool StillSameWindow(IntPtr hwnd, WinId recorded)
        {
            WinId now;
            if (!CurrentWinId(hwnd, out now)) return false;
            if (now.Pid != recorded.Pid) return false;
            // 两边都拿到了创建时间才比较；任一为 0（无权限）时退回只比 PID。
            if (now.StartTicks != 0 && recorded.StartTicks != 0
                && now.StartTicks != recorded.StartTicks) return false;
            return true;
        }

        // 该窗口是否可信地「已隐身」：在集合里、身份未变、且实际 affinity 非 0。
        // 身份不符（句柄复用）即清掉死记录并返回 false，促使重新注入。
        bool AlreadyHidden(IntPtr hwnd)
        {
            WinId recorded;
            lock (stateLock)
            {
                if (!hiddenHwnds.TryGetValue(hwnd, out recorded)) return false;
            }
            if (!StillSameWindow(hwnd, recorded))
            {
                lock (stateLock)
                {
                    WinId cur;
                    if (hiddenHwnds.TryGetValue(hwnd, out cur)
                        && cur.Pid == recorded.Pid && cur.StartTicks == recorded.StartTicks)
                        hiddenHwnds.Remove(hwnd);
                }
                return false;
            }
            // 确实处于隐身状态才算数；被外力清掉（actual==0）则需重新注入
            uint actual;
            if (Native.GetWindowDisplayAffinity(hwnd, out actual) && actual == Native.WDA_NONE)
                return false;
            return true;
        }

        void UnprotectSelected()
        {
            if (lv.SelectedItems.Count == 0) return;
            var item = lv.SelectedItems[0];
            string exe = item.SubItems[0].Text.ToLower();
            uint pid = uint.Parse(item.SubItems[1].Text);

            // 关键（issue #4）：在启动还原线程之前就先处理自动名单并递增代际，
            // 不要等还原做完。否则这期间的 AutoProtectTick 会看到 exe 还在名单、
            // 窗口已移出 hiddenHwnds，把正在还原的窗口重新隐身，状态却显示「已还原」。
            // 递增代际让在途的后台隐身任务立即停手。
            bool stillProtected;
            List<KeyValuePair<IntPtr, WinId>> targets;
            lock (stateLock)
            {
                restoreGeneration++;
                // issue #8：还原范围只取 hiddenHwnds 中属于该 PID 的窗口快照，
                // 绝不按 PID 全量枚举注入 WDA_NONE——同进程里程序自设防捕获的
                // 窗口（本工具从未隐身过）会被误解除。快照与代际递增同一把锁：
                // 在途注入已预登记（issue #7）的窗口必然在快照内，之后才想
                // 登记的会被代际校验挡下、根本不会注入。
                targets = new List<KeyValuePair<IntPtr, WinId>>();
                foreach (var kv in hiddenHwnds)
                    if (kv.Value.Pid == pid) targets.Add(kv);
                // 同名其他进程仍有隐身窗口时，保留该 exe 的自动保护；
                // 否则立刻移除，避免还原过程中/之后被重新隐身。
                stillProtected = false;
                foreach (var kv in hiddenHwnds)
                {
                    uint wpid; Native.GetWindowThreadProcessId(kv.Key, out wpid);
                    if (wpid != pid && string.Equals(ExeNameOf(wpid), exe, StringComparison.OrdinalIgnoreCase))
                    { stillProtected = true; break; }
                }
                if (!stillProtected)
                {
                    autoExes.Remove(exe);
                    failCount.Remove(exe);
                    retryAfter.Remove(exe);
                }
            }

            SetStatus(exe + "（PID " + pid + "）正在还原…");
            // 还原注入同样放后台线程，避免 UI 卡顿（见 ProtectWindowPick）
            ThreadPool.QueueUserWorkItem(_ =>
            {
                int ok = 0, fail = 0; string err = "";
                foreach (var kv in targets)
                {
                    IntPtr w = kv.Key;
                    // issue #8/#5：身份不符（句柄被复用/窗口已销毁）绝不注入
                    // WDA_NONE，只丢弃死记录，与 RestoreAllCore 同口径。
                    if (!StillSameWindow(w, kv.Value))
                    {
                        lock (stateLock)
                        {
                            WinId cur;
                            if (hiddenHwnds.TryGetValue(w, out cur)
                                && cur.Pid == kv.Value.Pid && cur.StartTicks == kv.Value.StartTicks)
                            { hiddenHwnds.Remove(w); restoreFailed.Remove(w); }
                        }
                        continue;
                    }
                    // 快照后该窗口已被别的路径处理掉（还原成功/预登记撤销）→
                    // 跳过，不对已不在集合里的窗口注入 WDA_NONE。
                    lock (stateLock)
                    {
                        WinId cur;
                        if (!hiddenHwnds.TryGetValue(w, out cur)
                            || cur.Pid != kv.Value.Pid || cur.StartTicks != kv.Value.StartTicks)
                            continue;
                    }
                    bool done;
                    lock (injectLock)
                    {
                        done = Injector.SetAffinity(w, Native.WDA_NONE);
                        if (!done) err = Injector.LastError;
                    }
                    // issue #1：只在还原成功时才移出集合；失败的窗口保留在列表里，
                    // 标「还原失败」，用户可重试，且不会从界面消失。
                    if (done)
                    {
                        lock (stateLock)
                        {
                            WinId cur;
                            if (hiddenHwnds.TryGetValue(w, out cur)
                                && cur.Pid == kv.Value.Pid && cur.StartTicks == kv.Value.StartTicks)
                            { hiddenHwnds.Remove(w); restoreFailed.Remove(w); }
                        }
                        ok++;
                    }
                    else
                    {
                        // 只对我们确实隐身过的窗口记失败（可重试），避免给无关窗口留标记
                        lock (stateLock)
                        {
                            WinId cur;
                            if (hiddenHwnds.TryGetValue(w, out cur)
                                && cur.Pid == kv.Value.Pid && cur.StartTicks == kv.Value.StartTicks)
                            { restoreFailed[w] = err; fail++; }
                        }
                    }
                }
                // issue #1：有窗口还原失败时，把 exe 放回自动名单，保留其补隐身/还原入口
                // （这些窗口仍在 hiddenHwnds 且仍隐身，AutoProtectTick 会跳过它们，不会重复注入）
                if (fail > 0) lock (stateLock) { if (!closing) autoExes.Add(exe); }
                SafeBeginInvoke(() =>
                {
                    RefreshList();
                    if (fail > 0)
                        SetStatus(string.Format("{0}（PID {1}）{2} 个窗口还原失败，已保留可重试：{3}",
                            exe, pid, fail, err));
                    else
                        SetStatus(stillProtected
                            ? exe + "（PID " + pid + "）已还原，同名其他进程继续自动保护"
                            : exe + " 已还原");
                });
            });
        }

        // 手动「全部还原」按钮：放后台线程（issue #4：UI 线程每窗口最长阻塞 5 秒）。
        void UnprotectAll()
        {
            // 递增代际：在途的后台隐身任务（AutoProtectTick / ProtectWindowPick）立即停手
            lock (stateLock) { restoreGeneration++; }
            SetStatus("正在全部还原…");
            ThreadPool.QueueUserWorkItem(_ => RestoreAllCore(false));
        }

        // 关闭窗口时调用，保持同步（后台还原可能赶不上进程退出），
        // 关闭时短暂卡顿可接受。closing 标志已在 FormClosing 里置位。
        // 返回还原失败的窗口数。
        int UnprotectAllOnClose()
        {
            lock (stateLock) { restoreGeneration++; }
            return RestoreAllCore(true);
        }

        int RestoreAllCore(bool onClose)
        {
            // 先快照 HWND+身份，不在这里清空集合：还原失败的要留回集合（issue #1）。
            List<KeyValuePair<IntPtr, WinId>> snapshot;
            lock (stateLock)
            {
                snapshot = new List<KeyValuePair<IntPtr, WinId>>(hiddenHwnds);
                // 清自动名单，先停自动补隐身；失败项稍后按需保留。
                autoExes.Clear();
                failCount.Clear();
                retryAfter.Clear();
            }

            int ok = 0, fail = 0; string err = "";
            var succeeded = new List<IntPtr>();
            var failed = new Dictionary<IntPtr, string>();
            var staleDrop = new List<IntPtr>();
            var failedExes = new HashSet<string>();

            foreach (var kv in snapshot)
            {
                IntPtr h = kv.Key;
                // issue #5：句柄已被无关进程复用（或窗口已销毁）→ 不要向它注入
                // WDA_NONE（会误解除人家自己设的防捕获），直接从集合丢弃。
                if (!StillSameWindow(h, kv.Value)) { staleDrop.Add(h); continue; }

                bool done;
                lock (injectLock)
                {
                    done = Injector.SetAffinity(h, Native.WDA_NONE);
                    if (!done) err = Injector.LastError;
                }
                if (done) { succeeded.Add(h); ok++; }
                else
                {
                    failed[h] = err; fail++;
                    uint wpid; Native.GetWindowThreadProcessId(h, out wpid);
                    string e = ExeNameOf(wpid).ToLower();
                    if (!string.IsNullOrEmpty(e)) failedExes.Add(e);
                }
            }

            lock (stateLock)
            {
                foreach (var h in succeeded) { hiddenHwnds.Remove(h); restoreFailed.Remove(h); }
                foreach (var h in staleDrop) { hiddenHwnds.Remove(h); restoreFailed.Remove(h); }
                // issue #1：还原失败的窗口留在集合、标「还原失败」，用户可重试；
                // 对应 exe 保留在自动名单里，否则连自动补/还原入口都没了。
                foreach (var kv in failed)
                {
                    if (hiddenHwnds.ContainsKey(kv.Key)) restoreFailed[kv.Key] = kv.Value;
                }
                if (!onClose)
                    foreach (var e in failedExes) autoExes.Add(e);
            }

            SafeBeginInvoke(() =>
            {
                RefreshList();
                if (fail > 0)
                    SetStatus(string.Format("已还原 {0} 个，{1} 个还原失败（已保留可重试）：{2}", ok, fail, err));
                else
                    SetStatus("已全部还原");
            });
            return fail;
        }

        void RefreshList()
        {
            // 后台线程也会改 hiddenHwnds，先快照再枚举，避免"集合已修改"异常
            List<KeyValuePair<IntPtr, WinId>> snapshot;
            HashSet<IntPtr> failedSnapshot;
            lock (stateLock)
            {
                snapshot = new List<KeyValuePair<IntPtr, WinId>>(hiddenHwnds);
                failedSnapshot = new HashSet<IntPtr>(restoreFailed.Keys);
            }
            lv.Items.Clear();
            foreach (var kv in snapshot)
            {
                IntPtr h = kv.Key;
                // 身份不符（句柄被复用给无关进程）或窗口已消失的不显示，避免把
                // 无关窗口列成「隐身中」（issue #5）。死句柄由 AutoProtectTick 清理。
                if (!StillSameWindow(h, kv.Value)) continue;
                uint pid; Native.GetWindowThreadProcessId(h, out pid);
                var sb = new StringBuilder(256);
                Native.GetWindowText(h, sb, sb.Capacity);
                string title = sb.ToString();
                if (title == "") title = "(无标题)";
                string status = failedSnapshot.Contains(h) ? "还原失败" : "隐身中";
                var item = new ListViewItem(new string[]
                {
                    ExeNameOf(pid), pid.ToString(), title, status
                });
                lv.Items.Add(item);
            }
        }

        void SetStatus(string s) { lblStatus.Text = s; }

        // 后台线程回 UI 线程的安全封装：窗口已关闭时 BeginInvoke 会抛异常，直接忽略
        void SafeBeginInvoke(MethodInvoker action)
        {
            try
            {
                if (!IsDisposed && IsHandleCreated) BeginInvoke(action);
            }
            catch { /* 窗口已关闭 */ }
        }
    }

    // ---------------- 入口 ----------------
    static class Program
    {
        [STAThread]
        static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
        }
    }
}
