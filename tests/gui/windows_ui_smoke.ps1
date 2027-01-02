[CmdletBinding()]
param(
    [string]$ExePath = (Join-Path $env:LOCALAPPDATA 'TailRemoteBuild\build-x64\Release\TailRemote.exe'),
    [int]$Seed = 133742,
    [int]$FuzzActions = 220,
    [int]$LeakCycles = 20,
    [int]$MaxSeconds = 15
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $ExePath)) {
    throw "Release TailRemote.exe not found at: $ExePath"
}
$ExePath = (Resolve-Path -LiteralPath $ExePath).Path

function ConvertTo-SidString {
    param([Parameter(Mandatory = $true)]$Identity)
    if ($Identity -is [System.Security.Principal.SecurityIdentifier]) {
        return $Identity.Value
    }
    if ($Identity -is [System.Security.Principal.NTAccount]) {
        return $Identity.Translate([System.Security.Principal.SecurityIdentifier]).Value
    }
    $value = ([string]$Identity).Trim()
    if ($value.StartsWith('S-1-', [System.StringComparison]::OrdinalIgnoreCase)) {
        return ([System.Security.Principal.SecurityIdentifier]::new($value)).Value
    }
    return ([System.Security.Principal.NTAccount]::new($value)).Translate([System.Security.Principal.SecurityIdentifier]).Value
}

function New-PrivateSocketDir {
    $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $dir = Join-Path ([System.IO.Path]::GetTempPath()) ("tr-gui-smoke-" + $PID + "-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
    [System.IO.Directory]::CreateDirectory($dir) | Out-Null
    try {
        # Match the host's canonical protected private directory DACL. Hosted
        # %TEMP% can copy its Authenticated Users grant onto new directories as
        # an explicit ACE, which icacls /inheritance:r leaves in place.
        $sddl = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        $acl = Get-Acl -LiteralPath $dir
        # Get-Acl's .Owner/.Group can be strings under pwsh 7; ask
        # ObjectSecurity for the SID form instead of calling .Translate.
        $ownerSid = ConvertTo-SidString -Identity $acl.GetOwner([System.Security.Principal.SecurityIdentifier])
        $groupSid = ConvertTo-SidString -Identity $acl.GetGroup([System.Security.Principal.SecurityIdentifier])
        $sddl = "O:$ownerSid" + "G:$groupSid" + $sddl
        $expected = @{ 'S-1-5-18' = 0x1f01ff; 'S-1-5-32-544' = 0x1f01ff }
        if ($sid -ne 'S-1-5-18') {
            $sddl += "(A;OICI;0x1301bf;;;$sid)"
            $expected[$sid] = 0x1301bf
        }
        $acl.SetSecurityDescriptorSddlForm($sddl)
        Set-Acl -LiteralPath $dir -AclObject $acl
        $check = Get-Acl -LiteralPath $dir
        if (-not $check.AreAccessRulesProtected) {
            throw "GUI smoke admin socket directory DACL is not protected"
        }
        $ownerSid = ConvertTo-SidString -Identity $check.GetOwner([System.Security.Principal.SecurityIdentifier])
        if ($ownerSid -notin $expected.Keys) {
            throw "GUI smoke admin socket directory has untrusted owner $ownerSid"
        }
        $rules = @($check.Access)
        if ($rules.Count -ne $expected.Count) {
            throw "GUI smoke admin socket directory has unexpected ACE count $($rules.Count)"
        }
        foreach ($expectedSid in $expected.Keys) {
            $matching = @($rules | Where-Object {
                (ConvertTo-SidString -Identity $_.IdentityReference) -eq $expectedSid
            })
            if ($matching.Count -ne 1 -or
                (([int]$matching[0].FileSystemRights) -band $expected[$expectedSid]) -ne $expected[$expectedSid]) {
                throw "GUI smoke admin socket directory has unexpected ACE for $expectedSid"
            }
        }
        return $dir
    } catch {
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        throw
    }
}

$csharp = @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

public static class WinGuiHarness {
    public const uint GR_GDIOBJECTS = 0;
    public const uint GR_USEROBJECTS = 1;
    public const uint WM_NULL = 0x0000;
    public const uint WM_CLOSE = 0x0010;
    public const uint WM_THEMECHANGED = 0x031A;
    public const uint WM_DPICHANGED = 0x02E0;
    public const uint WM_KEYDOWN = 0x0100;
    public const uint WM_TIMER = 0x0113;
    public const uint WM_MOUSEMOVE = 0x0200;
    public const uint WM_LBUTTONDOWN = 0x0201;
    public const uint WM_LBUTTONUP = 0x0202;
    public const uint WM_MOUSEWHEEL = 0x020A;
    public const int VK_TAB = 0x09;
    public const int SW_RESTORE = 9;
    public const uint SMTO_ABORTIFHUNG = 0x0002;

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct POINT {
        public int X;
        public int Y;
    }

    private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("user32.dll")]
    public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetClassNameW(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr FindWindowExW(IntPtr parent, IntPtr childAfter, string className, string windowName);

    [DllImport("user32.dll")]
    public static extern bool IsWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern bool IsIconic(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("user32.dll")]
    public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);

    [DllImport("user32.dll")]
    public static extern bool GetClientRect(IntPtr hWnd, out RECT lpRect);

    [DllImport("user32.dll")]
    public static extern bool ScreenToClient(IntPtr hWnd, ref POINT lpPoint);

    [DllImport("user32.dll")]
    public static extern bool MoveWindow(IntPtr hWnd, int x, int y, int width, int height, bool repaint);

    [DllImport("user32.dll")]
    public static extern bool PostMessageW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll", SetLastError = true)]
    public static extern IntPtr SendMessageTimeoutW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam,
        uint flags, uint timeoutMs, out IntPtr result);

    [DllImport("user32.dll", SetLastError = true)]
    public static extern IntPtr SendMessageTimeoutW(IntPtr hWnd, uint msg, IntPtr wParam, ref RECT lParam,
        uint flags, uint timeoutMs, out IntPtr result);

    [DllImport("user32.dll")]
    public static extern uint GetGuiResources(IntPtr hProcess, uint uiFlags);

    [DllImport("user32.dll")]
    public static extern uint GetDpiForWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern IntPtr GetWindowDpiAwarenessContext(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern bool AreDpiAwarenessContextsEqual(IntPtr a, IntPtr b);

    public static IntPtr FindWindowForPid(int pid, string targetClass) {
        IntPtr found = IntPtr.Zero;
        var sb = new StringBuilder(128);
        EnumWindows((hWnd, lp) => {
            uint wpid;
            GetWindowThreadProcessId(hWnd, out wpid);
            if ((int)wpid != pid) return true;
            sb.Clear();
            GetClassNameW(hWnd, sb, sb.Capacity);
            if (sb.ToString() == targetClass) {
                found = hWnd;
                return false;
            }
            return true;
        }, IntPtr.Zero);
        return found;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct TOOLINFO {
        public uint cbSize;
        public uint uFlags;
        public IntPtr hwnd;
        public IntPtr uId;
        public RECT rect;
        public IntPtr hinst;
        public IntPtr lpszText;
        public IntPtr lParam;
        public IntPtr lpReserved;
    }

    [DllImport("user32.dll", EntryPoint = "SendMessageW", CharSet = CharSet.Unicode)]
    private static extern IntPtr SendMessageTooltipW(IntPtr hWnd, uint msg, IntPtr wParam, ref TOOLINFO lParam);

    [DllImport("user32.dll")]
    private static extern bool SetWindowPos(IntPtr hWnd, IntPtr insertAfter, int x, int y, int cx, int cy, uint flags);

    [DllImport("user32.dll")]
    private static extern IntPtr GetDC(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

    [DllImport("gdi32.dll")]
    private static extern uint GetPixel(IntPtr hdc, int x, int y);

    [DllImport("user32.dll")]
    private static extern bool SetCursorPos(int x, int y);

    public static void SetTopmost(IntPtr hWnd, bool topmost) {
        SetWindowPos(hWnd, topmost ? new IntPtr(-1) : new IntPtr(-2), 0, 0, 0, 0, 0x0013);
    }

    public static void ParkCursor() {
        SetCursorPos(5, 5);
    }

    public static int GetScreenPixel(int x, int y) {
        IntPtr dc = GetDC(IntPtr.Zero);
        if (dc == IntPtr.Zero) return -1;
        try {
            uint c = GetPixel(dc, x, y);
            if (c == 0xFFFFFFFFu) return -1;
            return unchecked((int)c);
        } finally {
            ReleaseDC(IntPtr.Zero, dc);
        }
    }

    public static int[] GetScreenPixels(int x, int y, int width, int height) {
        if (width <= 0 || height <= 0) return new int[0];
        int[] pixels = new int[width * height];
        IntPtr dc = GetDC(IntPtr.Zero);
        if (dc == IntPtr.Zero) return null;
        try {
            for (int row = 0; row < height; row++) {
                for (int col = 0; col < width; col++) {
                    uint c = GetPixel(dc, x + col, y + row);
                    pixels[row * width + col] = (c == 0xFFFFFFFFu) ? -1 : unchecked((int)c);
                }
            }
        } finally {
            ReleaseDC(IntPtr.Zero, dc);
        }
        return pixels;
    }

    private static string ReadTooltip(IntPtr tooltipHwnd, IntPtr panelHwnd, int toolId) {
        IntPtr buffer = Marshal.AllocHGlobal(2048);
        try {
            for (int i = 0; i < 2048; i += 8) Marshal.WriteInt64(buffer, i, 0);
            TOOLINFO ti = new TOOLINFO();
            ti.cbSize = (uint)Marshal.SizeOf(typeof(TOOLINFO));
            ti.hwnd = panelHwnd;
            ti.uId = new IntPtr(toolId);
            ti.lpszText = buffer;
            SendMessageTooltipW(tooltipHwnd, 0x0438, IntPtr.Zero, ref ti);
            return Marshal.PtrToStringUni(buffer) ?? string.Empty;
        } finally {
            Marshal.FreeHGlobal(buffer);
        }
    }

    public static string ReadFooterTooltip(int pid, IntPtr panelHwnd, int toolId) {
        IntPtr tip = FindWindowForPid(pid, "tooltips_class32");
        if (tip == IntPtr.Zero) return null;
        return ReadTooltip(tip, panelHwnd, toolId);
    }

    public static bool IsPerMonitorV2(IntPtr hWnd) {
        IntPtr ctx = GetWindowDpiAwarenessContext(hWnd);
        return AreDpiAwarenessContextsEqual(ctx, new IntPtr(-4));
    }

    public static bool PingWindow(IntPtr hWnd, uint timeoutMs) {
        IntPtr res;
        return SendMessageTimeoutW(hWnd, WM_NULL, IntPtr.Zero, IntPtr.Zero, SMTO_ABORTIFHUNG, timeoutMs, out res) != IntPtr.Zero;
    }

    public static bool SendDpiChanged(IntPtr hWnd, int dpi, uint timeoutMs) {
        RECT r;
        if (!GetWindowRect(hWnd, out r)) {
            r = new RECT { Left = 80, Top = 80, Right = 600, Bottom = 500 };
        }
        IntPtr wp = new IntPtr((dpi << 16) | (dpi & 0xFFFF));
        IntPtr res;
        return SendMessageTimeoutW(hWnd, WM_DPICHANGED, wp, ref r, SMTO_ABORTIFHUNG, timeoutMs, out res) != IntPtr.Zero;
    }

    public static bool SendThemeChanged(IntPtr hWnd, uint timeoutMs) {
        IntPtr res;
        return SendMessageTimeoutW(hWnd, WM_THEMECHANGED, IntPtr.Zero, IntPtr.Zero, SMTO_ABORTIFHUNG, timeoutMs, out res) != IntPtr.Zero;
    }

    public static bool SendWheel(IntPtr hWnd, int delta, uint timeoutMs) {
        IntPtr wp = new IntPtr(((delta & 0xFFFF) << 16));
        IntPtr res;
        return SendMessageTimeoutW(hWnd, WM_MOUSEWHEEL, wp, IntPtr.Zero, SMTO_ABORTIFHUNG, timeoutMs, out res) != IntPtr.Zero;
    }

    public static void ClickClient(IntPtr hWnd, int cx, int cy) {
        IntPtr lp = new IntPtr(((cy & 0xFFFF) << 16) | (cx & 0xFFFF));
        PostMessageW(hWnd, WM_MOUSEMOVE, IntPtr.Zero, lp);
        PostMessageW(hWnd, WM_LBUTTONDOWN, new IntPtr(1), lp);
        PostMessageW(hWnd, WM_LBUTTONUP, IntPtr.Zero, lp);
    }

    public static int CountChildWindows(IntPtr hWnd) {
        int count = 0;
        IntPtr child = IntPtr.Zero;
        while ((child = FindWindowExW(hWnd, child, null, null)) != IntPtr.Zero) {
            count++;
        }
        return count;
    }
}

public sealed class UiaControlInfo {
    public string AutomationId;
    public string Name;
    public int ControlType;
    public bool Enabled;
    public WinGuiHarness.RECT Rect;
    public int ToggleState;
}

public sealed class UiaBridge : IDisposable {
    private static readonly Guid CLSID_CUIAutomation = new Guid("ff48dba4-60ef-4201-aa87-54103eef594e");
    private static readonly Guid IID_IUIAutomation = new Guid("30cbe57d-d9d0-452a-ab13-7ac5ac4825ee");
    private const int TreeScope_Children = 2;
    private const int UIA_InvokePatternId = 10000;
    private const int UIA_TogglePatternId = 10015;

    [DllImport("ole32.dll")]
    private static extern int CoInitializeEx(IntPtr pvReserved, uint dwCoInit);

    [DllImport("ole32.dll")]
    private static extern void CoUninitialize();

    [DllImport("ole32.dll")]
    private static extern int CoCreateInstance(ref Guid rclsid, IntPtr pUnkOuter, uint dwClsContext,
        ref Guid riid, out IntPtr ppv);

    [DllImport("oleaut32.dll")]
    private static extern void SysFreeString(IntPtr bstr);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate uint ReleaseFn(IntPtr self);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int ElementFromHandleFn(IntPtr self, IntPtr hwnd, out IntPtr element);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int CreateTrueConditionFn(IntPtr self, out IntPtr cond);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int FindAllFn(IntPtr self, int scope, IntPtr cond, out IntPtr arr);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int GetCurrentPatternFn(IntPtr self, int patternId, out IntPtr pat);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int GetIntFn(IntPtr self, out int val);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int GetBstrFn(IntPtr self, out IntPtr bstr);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int GetRectFn(IntPtr self, out WinGuiHarness.RECT rect);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int GetElementFn(IntPtr self, int index, out IntPtr el);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int VoidActionFn(IntPtr self);

    private IntPtr _uia;
    private IntPtr _trueCond;
    private bool _comInit;

    public UiaBridge() {
        int hrInit = CoInitializeEx(IntPtr.Zero, 2);
        _comInit = (hrInit == 0 || hrInit == 1);
        Guid clsid = CLSID_CUIAutomation;
        Guid iid = IID_IUIAutomation;
        int hr = CoCreateInstance(ref clsid, IntPtr.Zero, 1, ref iid, out _uia);
        if (hr != 0 || _uia == IntPtr.Zero) {
            throw new InvalidOperationException("CoCreateInstance(CUIAutomation) failed: 0x" + hr.ToString("X8"));
        }
        hr = VCall<CreateTrueConditionFn>(_uia, 21)(_uia, out _trueCond);
        if (hr != 0 || _trueCond == IntPtr.Zero) {
            throw new InvalidOperationException("CreateTrueCondition failed: 0x" + hr.ToString("X8"));
        }
    }

    private static T VCall<T>(IntPtr obj, int slot) where T : Delegate {
        IntPtr vtbl = Marshal.ReadIntPtr(obj);
        IntPtr fn = Marshal.ReadIntPtr(vtbl, slot * IntPtr.Size);
        return Marshal.GetDelegateForFunctionPointer<T>(fn);
    }

    private static void ComRelease(IntPtr ptr) {
        if (ptr != IntPtr.Zero) {
            VCall<ReleaseFn>(ptr, 2)(ptr);
        }
    }

    private static string TakeBstr(IntPtr bstr) {
        if (bstr == IntPtr.Zero) return string.Empty;
        try {
            return Marshal.PtrToStringBSTR(bstr) ?? string.Empty;
        } finally {
            SysFreeString(bstr);
        }
    }

    public string GetRootAutomationId(IntPtr hwnd) {
        IntPtr root;
        if (VCall<ElementFromHandleFn>(_uia, 6)(_uia, hwnd, out root) != 0 || root == IntPtr.Zero)
            return string.Empty;
        try {
            IntPtr bstr;
            if (VCall<GetBstrFn>(root, 29)(root, out bstr) != 0)
                return string.Empty;
            return TakeBstr(bstr);
        } finally {
            ComRelease(root);
        }
    }

    private List<IntPtr> GetChildren(IntPtr hwnd) {
        var list = new List<IntPtr>();
        IntPtr root;
        if (VCall<ElementFromHandleFn>(_uia, 6)(_uia, hwnd, out root) != 0 || root == IntPtr.Zero)
            return list;
        IntPtr arr = IntPtr.Zero;
        try {
            if (VCall<FindAllFn>(root, 6)(root, TreeScope_Children, _trueCond, out arr) != 0 || arr == IntPtr.Zero)
                return list;
            int len;
            if (VCall<GetIntFn>(arr, 3)(arr, out len) != 0)
                return list;
            var getEl = VCall<GetElementFn>(arr, 4);
            for (int i = 0; i < len; i++) {
                IntPtr el;
                if (getEl(arr, i, out el) == 0 && el != IntPtr.Zero)
                    list.Add(el);
            }
        } finally {
            ComRelease(arr);
            ComRelease(root);
        }
        return list;
    }

    public Dictionary<string, UiaControlInfo> Snapshot(IntPtr hwnd) {
        var map = new Dictionary<string, UiaControlInfo>(StringComparer.Ordinal);
        var elems = GetChildren(hwnd);
        try {
            foreach (var el in elems) {
                IntPtr aidBstr, nameBstr;
                int ctype, en;
                WinGuiHarness.RECT rect;
                if (VCall<GetBstrFn>(el, 29)(el, out aidBstr) != 0) continue;
                string aid = TakeBstr(aidBstr);
                string name = VCall<GetBstrFn>(el, 23)(el, out nameBstr) == 0 ? TakeBstr(nameBstr) : string.Empty;
                VCall<GetIntFn>(el, 21)(el, out ctype);
                VCall<GetIntFn>(el, 28)(el, out en);
                VCall<GetRectFn>(el, 43)(el, out rect);
                int tstate = -1;
                IntPtr tpat;
                if (VCall<GetCurrentPatternFn>(el, 16)(el, UIA_TogglePatternId, out tpat) == 0 && tpat != IntPtr.Zero) {
                    try {
                        int st;
                        if (VCall<GetIntFn>(tpat, 4)(tpat, out st) == 0) tstate = st;
                    } finally {
                        ComRelease(tpat);
                    }
                }
                map[aid] = new UiaControlInfo {
                    AutomationId = aid,
                    Name = name,
                    ControlType = ctype,
                    Enabled = en != 0,
                    Rect = rect,
                    ToggleState = tstate
                };
            }
        } finally {
            foreach (var el in elems) ComRelease(el);
        }
        return map;
    }

    public bool Invoke(IntPtr hwnd, string automationId) {
        var elems = GetChildren(hwnd);
        try {
            foreach (var el in elems) {
                IntPtr aidBstr;
                if (VCall<GetBstrFn>(el, 29)(el, out aidBstr) != 0) continue;
                if (TakeBstr(aidBstr) != automationId) continue;
                IntPtr pat;
                if (VCall<GetCurrentPatternFn>(el, 16)(el, UIA_InvokePatternId, out pat) != 0 || pat == IntPtr.Zero)
                    return false;
                try {
                    return VCall<VoidActionFn>(pat, 3)(pat) == 0;
                } finally {
                    ComRelease(pat);
                }
            }
            return false;
        } finally {
            foreach (var el in elems) ComRelease(el);
        }
    }

    public bool Toggle(IntPtr hwnd, string automationId) {
        var elems = GetChildren(hwnd);
        try {
            foreach (var el in elems) {
                IntPtr aidBstr;
                if (VCall<GetBstrFn>(el, 29)(el, out aidBstr) != 0) continue;
                if (TakeBstr(aidBstr) != automationId) continue;
                IntPtr pat;
                if (VCall<GetCurrentPatternFn>(el, 16)(el, UIA_TogglePatternId, out pat) != 0 || pat == IntPtr.Zero)
                    return false;
                try {
                    return VCall<VoidActionFn>(pat, 3)(pat) == 0;
                } finally {
                    ComRelease(pat);
                }
            }
            return false;
        } finally {
            foreach (var el in elems) ComRelease(el);
        }
    }

    public void Dispose() {
        ComRelease(_trueCond);
        _trueCond = IntPtr.Zero;
        ComRelease(_uia);
        _uia = IntPtr.Zero;
        if (_comInit) {
            CoUninitialize();
            _comInit = false;
        }
    }
}

public sealed class MockHostServer : IDisposable {
    private readonly Socket _listener;
    private readonly CancellationTokenSource _cts = new CancellationTokenSource();
    private readonly Thread _acceptThread;
    private readonly object _lock = new object();
    private readonly string _socketDir;
    private readonly string _socketPath;
    private readonly string _previousAdminSocket;

    public int Port { get; private set; }
    public string SocketPath { get { return _socketPath; } }
    public bool LaunchAtLogin { get; set; }
    public bool DirectEnabled { get; set; }
    public int DirectPort { get; set; }
    public int RequestCount { get; private set; }
    public bool Online { get; set; }
    public bool FailPeers { get; set; }
    public int PeerCount { get; set; }
    public string UpdateState { get; set; }
    public string UpdateAvailable { get; set; }
    public bool UpdateAutoInstall { get; set; }

    public MockHostServer(string socketDir) {
        LaunchAtLogin = false;
        DirectEnabled = false;
        DirectPort = 7444;
        Online = true;
        FailPeers = false;
        PeerCount = 2;
        UpdateState = "idle";
        UpdateAvailable = "";
        UpdateAutoInstall = false;

        // The panel reaches the host only through the private AF_UNIX admin
        // socket. The mock binds one and exposes its path so the panel inherits
        // TAILREMOTE_ADMIN_SOCKET; Port is just the isolation port used for the
        // panel's single-instance mutex.
        TcpListener probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        Port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        _socketDir = socketDir;
        _socketPath = Path.Combine(_socketDir, "admin.sock");
        _listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        _listener.Bind(new UnixDomainSocketEndPoint(_socketPath));
        _listener.Listen(64);
        _previousAdminSocket = Environment.GetEnvironmentVariable("TAILREMOTE_ADMIN_SOCKET", EnvironmentVariableTarget.Process);
        Environment.SetEnvironmentVariable("TAILREMOTE_ADMIN_SOCKET", _socketPath, EnvironmentVariableTarget.Process);
        _acceptThread = new Thread(AcceptLoop) { IsBackground = true };
        _acceptThread.Start();
    }

    private void AcceptLoop() {
        while (!_cts.IsCancellationRequested) {
            try {
                Socket client = _listener.Accept();
                ThreadPool.QueueUserWorkItem(_ => HandleClient(client));
            } catch {
                if (_cts.IsCancellationRequested) break;
            }
        }
    }

    private void HandleClient(Socket client) {
        using (client) {
            try {
                NetworkStream ns = new NetworkStream(client, false);
                ns.ReadTimeout = 2000;
                ns.WriteTimeout = 2000;
                byte[] buf = new byte[16384];
                int total = 0;
                int headerEnd = -1;
                while (total < buf.Length) {
                    int n = ns.Read(buf, total, buf.Length - total);
                    if (n <= 0) break;
                    total += n;
                    headerEnd = FindHeaderEnd(buf, total);
                    if (headerEnd >= 0) break;
                }
                if (headerEnd < 0) return;

                string head = Encoding.ASCII.GetString(buf, 0, headerEnd);
                string[] lines = head.Split(new[] { "\r\n" }, StringSplitOptions.None);
                if (lines.Length == 0) return;
                string[] parts = lines[0].Split(' ');
                if (parts.Length < 2) return;
                string method = parts[0];
                string path = parts[1];
                int contentLength = 0;
                string origin = string.Empty;
                string localKey = string.Empty;
                for (int i = 1; i < lines.Length; i++) {
                    int colon = lines[i].IndexOf(':');
                    if (colon <= 0) continue;
                    string k = lines[i].Substring(0, colon).Trim();
                    string v = lines[i].Substring(colon + 1).Trim();
                    if (k.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                        int.TryParse(v, out contentLength);
                    else if (k.Equals("Origin", StringComparison.OrdinalIgnoreCase))
                        origin = v;
                    else if (k.Equals("X-TailRemote-Local", StringComparison.OrdinalIgnoreCase))
                        localKey = v;
                }

                int bodyStart = headerEnd + 4;
                byte[] bodyBytes = new byte[contentLength];
                int have = Math.Min(contentLength, total - bodyStart);
                if (have > 0) Buffer.BlockCopy(buf, bodyStart, bodyBytes, 0, have);
                while (have < contentLength) {
                    int n = ns.Read(bodyBytes, have, contentLength - have);
                    if (n <= 0) break;
                    have += n;
                }
                string body = Encoding.UTF8.GetString(bodyBytes, 0, have);

                int code = 200;
                string extraHeaders = string.Empty;
                string json = "{}";

                // The admin transport strips browser authority headers. A
                // regression that starts sending them again fails the smoke.
                if (origin.Length != 0 || localKey.Length != 0) {
                    code = 403;
                    json = "{\"error\":\"browser authority headers are not allowed on the admin socket\"}";
                } else lock (_lock) {
                    RequestCount++;
                    if (method == "GET" && path == "/api/access") {
                        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                        string pendingId = new string('a', 64);
                        string deviceId = new string('b', 64);
                        json = "{\"enabled\":true,\"limits\":{\"maxDevices\":64,\"maxPending\":16," +
                            "\"maxPendingPerIp\":4,\"pendingTtlSec\":600},\"pending\":[{\"id\":\"" + pendingId +
                            "\",\"code\":\"ABC234\",\"name\":\"Smoke Browser\",\"platform\":\"Windows\"," +
                            "\"transport\":\"Serve\",\"login\":\"\",\"ip\":\"100.64.0.99\",\"createdAt\":" + now +
                            ",\"expiresAt\":" + (now + 600) + "}],\"devices\":[{\"id\":\"" + deviceId +
                            "\",\"name\":\"Smoke Device\",\"platform\":\"Windows\",\"transport\":\"Direct\"," +
                            "\"login\":\"\",\"ip\":\"192.168.1.60\",\"createdAt\":" + now + ",\"lastSeen\":" + now +
                            ",\"activeSessions\":0,\"unattended\":false,\"secure\":true,\"legacyCookie\":false}]," +
                            "\"denied\":[{\"ip\":\"100.64.0.88\",\"transport\":\"direct\"}," +
                            "{\"ip\":\"100.64.0.55\",\"transport\":\"serve\"}]}";
                    } else if (method == "GET" && path == "/api/status") {
                        string urlVal = Online ? "https://smoke-pc.example.test:7443" : "";
                        string addrs = "[{\"label\":\"LAN (192.168.1.50)\",\"url\":\"https://192.168.1.50:" + DirectPort +
                            "\",\"shareUrl\":\"https://192.168.1.50:" + DirectPort + "/\",\"qrUrl\":\"https://192.168.1.50:" +
                            DirectPort + "/\"}]";
                        json = "{\"name\":\"Smoke PC\",\"url\":\"" + urlVal + "\",\"networkError\":\"\"," +
                            "\"displays\":[{\"id\":\"disp0\",\"isVirtual\":false}],\"connections\":0," +
                            "\"launchAtLogin\":" + (LaunchAtLogin ? "true" : "false") + "," +
                            "\"remoteUnlock\":false," +
                            "\"virtualDisplayDriverInstalled\":true," +
                            "\"direct\":{\"enabled\":" + (DirectEnabled ? "true" : "false") + ",\"port\":" + DirectPort +
                            ",\"error\":\"\",\"addresses\":" + addrs + "}," +
                            "\"update\":{\"current\":\"1.2.1\",\"state\":\"" + UpdateState + "\",\"available\":\"" +
                            UpdateAvailable + "\",\"autoInstall\":" + (UpdateAutoInstall ? "true" : "false") +
                            ",\"progress\":0}}";
                    } else if (method == "GET" && path.StartsWith("/api/peers", StringComparison.Ordinal)) {
                        extraHeaders = "X-Discovery-Complete: 1\r\n";
                        if (FailPeers) {
                            code = 503;
                            json = "[]";
                        } else {
                            var sb = new StringBuilder();
                            sb.Append('[');
                            for (int i = 0; i < PeerCount; i++) {
                                if (i > 0) sb.Append(',');
                                if (i == 0) {
                                    sb.Append("{\"name\":\"Studio Mac\",\"dns\":\"studio.example.test\",\"url\":\"https://studio.example.test:7443\",\"latencyMs\":4,\"networkPath\":\"direct\",\"deviceType\":\"laptop\",\"available\":true}");
                                } else {
                                    sb.Append("{\"name\":\"Desktop ").Append(i).Append("\",\"dns\":\"desktop").Append(i)
                                      .Append(".example.test\",\"url\":\"https://desktop").Append(i)
                                      .Append(".example.test:7443\",\"latencyMs\":").Append(8 + i)
                                      .Append(",\"networkPath\":\"direct\",\"deviceType\":\"desktop\",\"available\":true}");
                                }
                            }
                            sb.Append(']');
                            json = sb.ToString();
                        }
                    } else if (method == "POST") {
                        if (path == "/api/settings") {
                            if (body.Contains("\"launchAtLogin\":true")) LaunchAtLogin = true;
                            else if (body.Contains("\"launchAtLogin\":false")) LaunchAtLogin = false;
                            json = "{}";
                        } else if (path == "/api/direct") {
                            if (body.Contains("\"enabled\":true")) DirectEnabled = true;
                            else if (body.Contains("\"enabled\":false")) DirectEnabled = false;
                            int pIdx = body.IndexOf("\"port\":", StringComparison.Ordinal);
                            if (pIdx >= 0) {
                                int s = pIdx + 7;
                                int e = s;
                                while (e < body.Length && char.IsDigit(body[e])) e++;
                                int parsed;
                                if (int.TryParse(body.Substring(s, e - s), out parsed) && parsed >= 1024 && parsed <= 65535)
                                    DirectPort = parsed;
                            }
                            json = "{}";
                        } else if (path == "/api/update/check") {
                            // Keep background/silent checks from clobbering the
                            // footer fixtures below while the panel is running.
                            json = "{\"ok\":false,\"error\":\"Update check disabled in smoke\"}";
                        } else if (path == "/api/wake") {
                            json = "{\"ok\":true,\"via\":\"This PC\"}";
                        } else {
                            code = 404;
                            json = "{}";
                        }
                    } else {
                        code = 404;
                        json = "{}";
                    }
                }

                byte[] payload = Encoding.UTF8.GetBytes(json);
                string statusText = code == 200 ? "OK" : code == 403 ? "Forbidden" : code == 503 ? "Service Unavailable" : "Not Found";
                string respHead = "HTTP/1.1 " + code + " " + statusText + "\r\n" +
                    "Content-Type: application/json\r\n" +
                    extraHeaders +
                    "Content-Length: " + payload.Length + "\r\n" +
                    "Connection: close\r\n\r\n";
                byte[] respHeadBytes = Encoding.ASCII.GetBytes(respHead);
                ns.Write(respHeadBytes, 0, respHeadBytes.Length);
                ns.Write(payload, 0, payload.Length);
            } catch {
            }
        }
    }

    private static int FindHeaderEnd(byte[] buf, int len) {
        for (int i = 0; i <= len - 4; i++) {
            if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n')
                return i;
        }
        return -1;
    }

    public void Dispose() {
        _cts.Cancel();
        try { _listener.Close(); } catch { }
        try { _acceptThread.Join(1000); } catch { }
        _cts.Dispose();
        try { File.Delete(_socketPath); } catch { }
        try { Directory.Delete(_socketDir, true); } catch { }
        try {
            if (Environment.GetEnvironmentVariable("TAILREMOTE_ADMIN_SOCKET", EnvironmentVariableTarget.Process) == _socketPath) {
                Environment.SetEnvironmentVariable("TAILREMOTE_ADMIN_SOCKET", _previousAdminSocket, EnvironmentVariableTarget.Process);
            }
        } catch { }
    }
}
'@

if (-not ('WinGuiHarness' -as [type])) {
    Add-Type -TypeDefinition $csharp -Language CSharp
}

function Wait-Until {
    param(
        [scriptblock]$Condition,
        [string]$Label,
        [int]$TimeoutMs = 5000
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $TimeoutMs) {
        $res = & $Condition
        if ($res) { return $res }
        Start-Sleep -Milliseconds 15
    }
    throw "Timed out waiting for: $Label"
}

function Get-RgbComponents {
    param([int]$Color)
    if ($Color -lt 0) { throw "Screen pixel capture failed" }
    return @{
        R = ($Color -band 0xFF)
        G = (($Color -shr 8) -band 0xFF)
        B = (($Color -shr 16) -band 0xFF)
    }
}

function Get-ColorDistance {
    param($A, $B)
    $dr = [Math]::Abs([int]$A.R - [int]$B.R)
    $dg = [Math]::Abs([int]$A.G - [int]$B.G)
    $db = [Math]::Abs([int]$A.B - [int]$B.B)
    return [Math]::Max($dr, [Math]::Max($dg, $db))
}

function Get-ColorSpread {
    param($Color)
    $max = [Math]::Max([int]$Color.R, [Math]::Max([int]$Color.G, [int]$Color.B))
    $min = [Math]::Min([int]$Color.R, [Math]::Min([int]$Color.G, [int]$Color.B))
    return $max - $min
}

function Get-FooterState {
    param($Session, $Uia)
    $s = $Uia.Snapshot($Session.Hwnd)
    if (-not $s.ContainsKey('FooterVersion')) { return $null }
    # PanelInternal.h FooterVersion = 30; the tooltip is registered with that id.
    $tip = [WinGuiHarness]::ReadFooterTooltip($Session.Proc.Id, $Session.Hwnd, 30)
    if ($null -eq $tip) { throw "FooterVersion tooltip window not found" }
    $name = [string]$s['FooterVersion'].Name
    $rect = $s['FooterVersion'].Rect
    $tipText = [string]$tip
    return @{
        Name = $name
        Rect = $rect
        Tip = $tipText
    }
}

function Get-RefreshedFooterState {
    param($Session, $Uia)
    [void][WinGuiHarness]::PostMessageW($Session.Hwnd, [WinGuiHarness]::WM_TIMER, [IntPtr]1, [IntPtr]::Zero)
    Start-Sleep -Milliseconds 40
    return Get-FooterState -Session $Session -Uia $Uia
}

function Get-FooterScale {
    param($Rect)
    return (($Rect.Bottom - $Rect.Top) / 24.0)
}

function Get-FooterWidthDip {
    param($Rect)
    $scale = Get-FooterScale $Rect
    return (($Rect.Right - $Rect.Left) / $scale)
}

function Get-FooterIconSample {
    param($Info, [bool]$ErrorIcon)
    $rect = $Info.Rect
    $scale = Get-FooterScale $rect
    $widthDip = ($rect.Right - $rect.Left) / $scale
    $centerDip = if ($ErrorIcon) { 9.0 } else { $widthDip / 2.0 }
    $centerY = [int][Math]::Round(($rect.Top + $rect.Bottom) / 2.0)
    # 7 DIP from the icon center stays inside the 8 DIP circle and outside the
    # up-arrow/refresh glyph, so this samples the circle fill itself.
    $iconX = [int][Math]::Round($rect.Left + ($centerDip + 7.0) * $scale)
    $bgX = [int][Math]::Round($rect.Left - 6.0 * $scale)
    $icon = Get-RgbComponents ([WinGuiHarness]::GetScreenPixel($iconX, $centerY))
    $bg = Get-RgbComponents ([WinGuiHarness]::GetScreenPixel($bgX, $centerY))
    return @{
        WidthDip = $widthDip
        Icon = $icon
        Background = $bg
    }
}

function Measure-FooterTextPixels {
    param($Info, [double]$StartDip = 21.0)
    $rect = $Info.Rect
    $scale = Get-FooterScale $rect
    $centerY = [int][Math]::Round(($rect.Top + $rect.Bottom) / 2.0)
    $bg = Get-RgbComponents ([WinGuiHarness]::GetScreenPixel([int][Math]::Round($rect.Left - 6.0 * $scale), $centerY))
    $left = [int][Math]::Round($rect.Left + $StartDip * $scale)
    $right = [int][Math]::Round($rect.Right - 4.0 * $scale)
    $top = [int][Math]::Round($rect.Top + 3.0 * $scale)
    $bottom = [int][Math]::Round($rect.Bottom - 3.0 * $scale)
    $pixels = [WinGuiHarness]::GetScreenPixels($left, $top, ($right - $left), ($bottom - $top))
    if ($null -eq $pixels) { throw "Screen pixel capture failed for footer text" }
    $count = 0
    for ($i = 0; $i -lt $pixels.Length; $i++) {
        $c = $pixels[$i]
        if ($c -lt 0) { throw "Screen pixel capture failed for footer text" }
        $r = $c -band 0xFF
        $g = ($c -shr 8) -band 0xFF
        $b = ($c -shr 16) -band 0xFF
        $diff = [Math]::Max([Math]::Abs($r - $bg.R), [Math]::Max([Math]::Abs($g - $bg.G), [Math]::Abs($b - $bg.B)))
        if ($diff -gt 18) { $count++ }
    }
    return $count
}

function Start-IsolatedPanel {
    param([int]$Port)
    $psi = [System.Diagnostics.ProcessStartInfo]::new($ExePath, '--panel')
    $psi.UseShellExecute = $false
    $psi.EnvironmentVariables['TAILREMOTE_PANEL_PORT'] = "$Port"
    $proc = [System.Diagnostics.Process]::Start($psi)
    if (-not $proc) { throw "Failed to launch $ExePath --panel" }
    try {
        $hwnd = Wait-Until -Label 'TailRemote.NativePanel window' -TimeoutMs 5000 -Condition {
            if ($proc.HasExited) {
                throw "TailRemote.exe exited prematurely during startup (exit code 0x$($proc.ExitCode.ToString('X8')))"
            }
            $h = [WinGuiHarness]::FindWindowForPid($proc.Id, 'TailRemote.NativePanel')
            if ($h -ne [IntPtr]::Zero -and [WinGuiHarness]::IsWindowVisible($h)) { return $h }
            return $null
        }
        return @{ Proc = $proc; Hwnd = $hwnd }
    } catch {
        if (-not $proc.HasExited) {
            try {
                $proc.Kill()
                $proc.WaitForExit(2000) | Out-Null
            } catch { }
        }
        throw
    }
}

function Close-IsolatedPanel {
    param($Session, [switch]$ViaUia, $Uia)
    $proc = $Session.Proc
    $hwnd = $Session.Hwnd
    if (-not $proc.HasExited) {
        if ($ViaUia -and $Uia -and [WinGuiHarness]::IsWindow($hwnd)) {
            [void]$Uia.Invoke($hwnd, 'WinCloseBtn')
        } elseif ([WinGuiHarness]::IsWindow($hwnd)) {
            [void][WinGuiHarness]::PostMessageW($hwnd, [WinGuiHarness]::WM_CLOSE, [IntPtr]::Zero, [IntPtr]::Zero)
        }
        if (-not $proc.WaitForExit(4000)) {
            $proc.Kill()
            $proc.WaitForExit(2000) | Out-Null
            throw "TailRemote.exe did not exit cleanly within 4s"
        }
    }
    $code = $proc.ExitCode
    if ($code -ne 0) {
        throw "TailRemote.exe exited with non-zero code: $code (0x$($code.ToString('X8')))"
    }
}

$totalTimer = [System.Diagnostics.Stopwatch]::StartNew()
# The panel validates TAILREMOTE_ADMIN_SOCKET's parent as a private directory;
# create a protected mock socket directory before binding the mock listener.
$socketDir = New-PrivateSocketDir
try {
    $server = [MockHostServer]::new($socketDir)
} catch {
    Remove-Item -LiteralPath $socketDir -Recurse -Force -ErrorAction SilentlyContinue
    throw
}
$env:TAILREMOTE_ADMIN_SOCKET = $server.SocketPath
$uia = [UiaBridge]::new()
$activeSession = $null

try {
    Write-Host "[L1] Starting Windows Release GUI Smoke against $ExePath (isolated port $($server.Port), admin socket $($server.SocketPath))"

    $activeSession = Start-IsolatedPanel -Port $server.Port
    $proc = $activeSession.Proc
    $hwnd = $activeSession.Hwnd

    $childCount = [WinGuiHarness]::CountChildWindows($hwnd)
    if ($childCount -ne 0) {
        throw "Expected 0 child HWNDs in single-surface D2D panel, got $childCount"
    }
    if (-not [WinGuiHarness]::IsPerMonitorV2($hwnd)) {
        throw "Expected PerMonitorV2 DPI awareness on TailRemote.NativePanel"
    }
    $rootAid = $uia.GetRootAutomationId($hwnd)
    if ($rootAid -ne 'TailRemotePanel') {
        throw "Expected UIA root AutomationId 'TailRemotePanel', got '$rootAid'"
    }

    $snap = Wait-Until -Label 'UIA controls ready' -TimeoutMs 5000 -Condition {
        $s = $uia.Snapshot($hwnd)
        if ($s.ContainsKey('Login') -and $s['Login'].Enabled -and
            $s.ContainsKey('Copy') -and $s['Copy'].Enabled -and
            $s.ContainsKey('Peer:studio.example.test')) {
            return $s
        }
        return $null
    }

    if ($snap['Login'].ToggleState -ne 0) {
        throw "Expected initial Login ToggleState=0, got $($snap['Login'].ToggleState)"
    }
    if (-not $uia.Toggle($hwnd, 'Login')) { throw "UIA Toggle(Login) failed" }
    Wait-Until -Label 'Login toggle ON' -TimeoutMs 4000 -Condition {
        $s = $uia.Snapshot($hwnd)
        return $server.LaunchAtLogin -and $s.ContainsKey('Login') -and $s['Login'].Enabled -and $s['Login'].ToggleState -eq 1
    } | Out-Null

    if (-not $uia.Toggle($hwnd, 'Login')) { throw "UIA Toggle(Login) OFF failed" }
    Wait-Until -Label 'Login toggle OFF' -TimeoutMs 4000 -Condition {
        $s = $uia.Snapshot($hwnd)
        return (-not $server.LaunchAtLogin) -and $s.ContainsKey('Login') -and $s['Login'].Enabled -and $s['Login'].ToggleState -eq 0
    } | Out-Null

    if (-not $uia.Invoke($hwnd, 'TabDirect')) { throw "UIA Invoke(TabDirect) failed" }
    Wait-Until -Label 'Direct tab active' -TimeoutMs 4000 -Condition {
        $s = $uia.Snapshot($hwnd)
        return $s.ContainsKey('DirToggle') -and (-not $s.ContainsKey('Copy'))
    } | Out-Null

    if (-not $uia.Toggle($hwnd, 'DirToggle')) { throw "UIA Toggle(DirToggle) failed" }
    Wait-Until -Label 'Direct enabled controls visible' -TimeoutMs 4000 -Condition {
        $s = $uia.Snapshot($hwnd)
        return $server.DirectEnabled -and $s.ContainsKey('DirCopyBtn') -and $s.ContainsKey('AccessBtn') -and $s.ContainsKey('DirPortPill')
    } | Out-Null

    if (-not $uia.Invoke($hwnd, 'AccessBtn')) { throw "UIA Invoke(AccessBtn) failed" }
    $accessDialog = Wait-Until -Label 'TailRemote.AccessDialog open' -TimeoutMs 3000 -Condition {
        $a = [WinGuiHarness]::FindWindowForPid($proc.Id, 'TailRemote.AccessDialog')
        if ($a -ne [IntPtr]::Zero -and [WinGuiHarness]::IsWindowVisible($a)) { return $a }
        return $null
    }
    # The Access dialog exposes Approve, Deny and the blocked-source Remove
    # action; removed legacy options must not be present as buttons.
    $approveButton = [WinGuiHarness]::FindWindowExW($accessDialog, [IntPtr]::Zero, 'BUTTON', 'Approve')
    $denyButton = [WinGuiHarness]::FindWindowExW($accessDialog, [IntPtr]::Zero, 'BUTTON', 'Deny')
    $removeButton = [WinGuiHarness]::FindWindowExW($accessDialog, [IntPtr]::Zero, 'BUTTON', 'Remove')
    if ($approveButton -eq [IntPtr]::Zero -or $denyButton -eq [IntPtr]::Zero -or $removeButton -eq [IntPtr]::Zero) {
        throw "Access dialog is missing its Approve, Deny or Remove button"
    }
    foreach ($removed in @('Allow Once', 'Always Trust')) {
        if ([WinGuiHarness]::FindWindowExW($accessDialog, [IntPtr]::Zero, 'BUTTON', $removed) -ne [IntPtr]::Zero) {
            throw "Access dialog still exposes removed option '$removed'"
        }
    }
    [void][WinGuiHarness]::PingWindow($accessDialog, 2000)
    [void][WinGuiHarness]::PostMessageW($accessDialog, [WinGuiHarness]::WM_CLOSE, [IntPtr]::Zero, [IntPtr]::Zero)
    Wait-Until -Label 'TailRemote.AccessDialog close' -TimeoutMs 2500 -Condition {
        return [WinGuiHarness]::FindWindowForPid($proc.Id, 'TailRemote.AccessDialog') -eq [IntPtr]::Zero
    } | Out-Null

    if (-not $uia.Invoke($hwnd, 'TabTailscale')) { throw "UIA Invoke(TabTailscale) failed" }
    Wait-Until -Label 'Tailscale tab active' -TimeoutMs 4000 -Condition {
        $s = $uia.Snapshot($hwnd)
        return $s.ContainsKey('Copy') -and (-not $s.ContainsKey('DirToggle'))
    } | Out-Null

    [void][WinGuiHarness]::MoveWindow($hwnd, 80, 80, 520, 460, $true)

    # Footer update control states (fork.13): idle version text; available
    # accent up-arrow only; error keeps the cached accent up-arrow plus version
    # text; error without a cached newer release switches to a neutral refresh
    # circle plus version text and a failure tooltip.
    [WinGuiHarness]::ParkCursor()
    Start-Sleep -Milliseconds 80
    $footerIdle = Wait-Until -Label 'footer idle state' -TimeoutMs 4000 -Condition {
        $info = Get-RefreshedFooterState -Session $activeSession -Uia $uia
        if ($info -and $info.Tip -and ($info.Tip -notmatch '9\.9\.9')) { return $info }
        return $null
    }
    if (-not $footerIdle.Name.StartsWith('v')) {
        throw "FooterVersion Name should expose the current version, got '$($footerIdle.Name)'"
    }
    $footerIdleWidth = Get-FooterWidthDip $footerIdle.Rect
    if ($footerIdleWidth -le 46.0) {
        throw "Idle footer should show the version text (width $footerIdleWidth DIP)"
    }
    [void][WinGuiHarness]::SetTopmost($hwnd, $true)
    try {
        Start-Sleep -Milliseconds 80
        $idleTextPixels = Measure-FooterTextPixels $footerIdle 6.0
        if ($idleTextPixels -lt 8) {
            throw "Idle footer version text is not visible (screen pixels=$idleTextPixels)"
        }

        $server.UpdateState = 'available'
        $server.UpdateAvailable = '9.9.9'
        $server.UpdateAutoInstall = $false
        $footerAvailable = Wait-Until -Label 'footer available state' -TimeoutMs 5000 -Condition {
            $info = Get-RefreshedFooterState -Session $activeSession -Uia $uia
            if ($info -and ($info.Tip -match '9\.9\.9') -and ($info.Name -eq $footerIdle.Name)) { return $info }
            return $null
        }
        $availableWidth = Get-FooterWidthDip $footerAvailable.Rect
        if ([Math]::Abs($availableWidth - 26.0) -gt 1.5) {
            throw "Available footer should be icon-only (26 DIP), got $availableWidth DIP"
        }
        $availableTip = $footerAvailable.Tip
        Start-Sleep -Milliseconds 60
        $availableSample = Get-FooterIconSample $footerAvailable $false
        if ((Get-ColorDistance $availableSample.Icon $availableSample.Background) -le 20) {
            throw "Available footer accent up-arrow is not visible"
        }

        $server.UpdateState = 'error'
        $server.UpdateAvailable = '9.9.9'
        $footerCached = Wait-Until -Label 'footer error with cached update' -TimeoutMs 5000 -Condition {
            $info = Get-RefreshedFooterState -Session $activeSession -Uia $uia
            if ($info -and ($info.Tip -eq $availableTip) -and ($info.Name -eq $footerIdle.Name) -and
                ((Get-FooterWidthDip $info.Rect) -gt 46.0)) { return $info }
            return $null
        }
        Start-Sleep -Milliseconds 60
        $cachedSample = Get-FooterIconSample $footerCached $true
        if ((Get-ColorDistance $cachedSample.Icon $cachedSample.Background) -le 20) {
            throw "Error footer with a cached update is missing its icon"
        }
        if ((Get-ColorDistance $cachedSample.Icon $availableSample.Icon) -gt 35) {
            throw "Error footer with a cached update should keep the accent up-arrow"
        }
        $cachedTextPixels = Measure-FooterTextPixels $footerCached
        if ($cachedTextPixels -lt 8) {
            throw "Error footer with a cached update should show the version text (screen pixels=$cachedTextPixels)"
        }

        $server.UpdateState = 'error'
        $server.UpdateAvailable = ''
        $footerUncached = Wait-Until -Label 'footer error without cached update' -TimeoutMs 5000 -Condition {
            $info = Get-RefreshedFooterState -Session $activeSession -Uia $uia
            if ($info -and $info.Tip -and ($info.Tip -ne $availableTip) -and ($info.Tip -notmatch '9\.9\.9') -and
                ($info.Tip -ne $footerIdle.Tip) -and ($info.Name -eq $footerIdle.Name) -and
                ((Get-FooterWidthDip $info.Rect) -gt 46.0)) { return $info }
            return $null
        }
        Start-Sleep -Milliseconds 60
        $uncachedSample = Get-FooterIconSample $footerUncached $true
        if ((Get-ColorDistance $uncachedSample.Icon $uncachedSample.Background) -le 20) {
            throw "Error footer without a cached update is missing its icon"
        }
        if ((Get-ColorDistance $uncachedSample.Icon $availableSample.Icon) -le 35) {
            throw "Error footer without a cached update should not keep the accent up-arrow"
        }
        if ((Get-ColorSpread $uncachedSample.Icon) -gt 30) {
            throw "Error footer without a cached update should use a neutral refresh circle"
        }
        $uncachedTextPixels = Measure-FooterTextPixels $footerUncached
        if ($uncachedTextPixels -lt 8) {
            throw "Error footer without a cached update should still show the version text (screen pixels=$uncachedTextPixels)"
        }
    } finally {
        $server.UpdateState = 'idle'
        $server.UpdateAvailable = ''
        $server.UpdateAutoInstall = $false
        [void][WinGuiHarness]::SetTopmost($hwnd, $false)
    }
    $footerRestored = Wait-Until -Label 'footer restored to idle' -TimeoutMs 5000 -Condition {
        $info = Get-RefreshedFooterState -Session $activeSession -Uia $uia
        if ($info -and ($info.Tip -eq $footerIdle.Tip) -and ($info.Name -eq $footerIdle.Name) -and
            ((Get-FooterWidthDip $info.Rect) -gt 46.0)) { return $info }
        return $null
    }

    [void][WinGuiHarness]::MoveWindow($hwnd, 80, 80, 520, 360, $true)
    if (-not [WinGuiHarness]::SendDpiChanged($hwnd, 144, 3000)) { throw "WM_DPICHANGED(144) failed" }
    if (-not [WinGuiHarness]::SendDpiChanged($hwnd, 96, 3000)) { throw "WM_DPICHANGED(96) failed" }
    if (-not [WinGuiHarness]::SendThemeChanged($hwnd, 3000)) { throw "WM_THEMECHANGED failed" }
    if (-not [WinGuiHarness]::SendWheel($hwnd, -120, 3000)) { throw "WM_MOUSEWHEEL failed" }
    [void][WinGuiHarness]::PostMessageW($hwnd, [WinGuiHarness]::WM_KEYDOWN, [IntPtr][WinGuiHarness]::VK_TAB, [IntPtr]::Zero)
    if (-not [WinGuiHarness]::PingWindow($hwnd, 3000)) { throw "Window unresponsive after Win32 message checks" }

    $dupPsi = [System.Diagnostics.ProcessStartInfo]::new($ExePath, '--panel')
    $dupPsi.UseShellExecute = $false
    $dupPsi.EnvironmentVariables['TAILREMOTE_PANEL_PORT'] = "$($server.Port)"
    $dupProc = [System.Diagnostics.Process]::Start($dupPsi)
    if (-not $dupProc) {
        throw "Failed to launch duplicate TailRemote.exe --panel"
    }
    try {
        if (-not $dupProc.WaitForExit(3000)) {
            $dupProc.Kill()
            $dupProc.WaitForExit(2000) | Out-Null
            throw "Isolated single-instance handoff timed out"
        }
        if ($dupProc.ExitCode -ne 0) {
            throw "Isolated single-instance handoff failed (exit=$($dupProc.ExitCode))"
        }
    } finally {
        if (-not $dupProc.HasExited) {
            try { $dupProc.Kill() } catch { }
        }
        $dupProc.Dispose()
    }
    if ($proc.HasExited -or -not [WinGuiHarness]::IsWindow($hwnd)) {
        throw "Primary panel died after duplicate launch"
    }

    if (-not $uia.Invoke($hwnd, 'TabDirect')) { throw "UIA Invoke(TabDirect) for leak check failed" }
    Wait-Until -Label 'DirPortPill ready for leak check' -TimeoutMs 4000 -Condition {
        $s = $uia.Snapshot($hwnd)
        return $s.ContainsKey('DirPortPill') -and $s['DirPortPill'].Enabled
    } | Out-Null

    $openClosePopover = {
        param([int]$TargetPid, [IntPtr]$PanelHwnd)
        [void]$uia.Invoke($PanelHwnd, 'DirPortPill')
        $pop = Wait-Until -Label 'TailRemote.PortPopover open' -TimeoutMs 2500 -Condition {
            $p = [WinGuiHarness]::FindWindowForPid($TargetPid, 'TailRemote.PortPopover')
            if ($p -ne [IntPtr]::Zero -and [WinGuiHarness]::IsWindowVisible($p)) { return $p }
            return $null
        }
        [void][WinGuiHarness]::PingWindow($pop, 2000)
        [void][WinGuiHarness]::PostMessageW($pop, [WinGuiHarness]::WM_CLOSE, [IntPtr]::Zero, [IntPtr]::Zero)
        Wait-Until -Label 'TailRemote.PortPopover close' -TimeoutMs 2500 -Condition {
            return [WinGuiHarness]::FindWindowForPid($TargetPid, 'TailRemote.PortPopover') -eq [IntPtr]::Zero
        } | Out-Null
    }

    for ($w = 0; $w -lt 2; $w++) {
        & $openClosePopover $proc.Id $hwnd
        [void][WinGuiHarness]::SendThemeChanged($hwnd, 2000)
        [void][WinGuiHarness]::SendDpiChanged($hwnd, 120, 2000)
        [void][WinGuiHarness]::SendDpiChanged($hwnd, 96, 2000)
    }
    [void][WinGuiHarness]::PingWindow($hwnd, 2000)

    $gdiBefore = [WinGuiHarness]::GetGuiResources($proc.Handle, [WinGuiHarness]::GR_GDIOBJECTS)
    $userBefore = [WinGuiHarness]::GetGuiResources($proc.Handle, [WinGuiHarness]::GR_USEROBJECTS)

    for ($c = 0; $c -lt $LeakCycles; $c++) {
        if ($proc.HasExited) { throw "Panel crashed during leak cycle $c" }
        & $openClosePopover $proc.Id $hwnd
        if (($c % 2) -eq 0) {
            [void][WinGuiHarness]::SendThemeChanged($hwnd, 2000)
        } else {
            [void][WinGuiHarness]::SendDpiChanged($hwnd, 144, 2000)
            [void][WinGuiHarness]::SendDpiChanged($hwnd, 96, 2000)
        }
    }
    [void][WinGuiHarness]::PingWindow($hwnd, 2000)

    $gdiAfter = [WinGuiHarness]::GetGuiResources($proc.Handle, [WinGuiHarness]::GR_GDIOBJECTS)
    $userAfter = [WinGuiHarness]::GetGuiResources($proc.Handle, [WinGuiHarness]::GR_USEROBJECTS)
    $gdiDelta = [int]$gdiAfter - [int]$gdiBefore
    $userDelta = [int]$userAfter - [int]$userBefore
    Write-Host ("[L1] Handle leak check ({0}x cycles): GDI {1} -> {2} (delta {3}), USER {4} -> {5} (delta {6})" -f `
        $LeakCycles, $gdiBefore, $gdiAfter, $gdiDelta, $userBefore, $userAfter, $userDelta)
    if ($gdiDelta -gt 2 -or $userDelta -gt 2) {
        throw "GUI handle leak detected across $LeakCycles cycles: GDI delta=$gdiDelta, USER delta=$userDelta"
    }

    Close-IsolatedPanel -Session $activeSession -ViaUia -Uia $uia
    $activeSession = $null

    for ($r = 0; $r -lt 3; $r++) {
        $activeSession = Start-IsolatedPanel -Port $server.Port
        Wait-Until -Label "Reopen cycle $r UIA ready" -TimeoutMs 4000 -Condition {
            return $uia.Snapshot($activeSession.Hwnd).ContainsKey('Login')
        } | Out-Null
        Close-IsolatedPanel -Session $activeSession
        $activeSession = $null
    }

    Write-Host ("[L1] PASS ({0:F2}s)" -f $totalTimer.Elapsed.TotalSeconds)

    Write-Host ("[L2] Starting deterministic UI fuzzer (Seed={0}, Actions={1})" -f $Seed, $FuzzActions)
    $rngState = @{ V = [uint32]($Seed -band 0xFFFFFFFF) }
    if ($rngState.V -eq 0) { $rngState.V = [uint32]2463534242 }
    $nextRand = {
        param([int]$MaxExclusive)
        [uint32]$x = $rngState.V
        $x = $x -bxor ($x -shl 13)
        $x = $x -bxor ($x -shr 17)
        $x = $x -bxor ($x -shl 5)
        $rngState.V = $x
        return [int]($x % [uint32]$MaxExclusive)
    }

    $activeSession = Start-IsolatedPanel -Port $server.Port
    Wait-Until -Label 'L2 initial UIA ready' -TimeoutMs 4000 -Condition {
        return $uia.Snapshot($activeSession.Hwnd).ContainsKey('Login')
    } | Out-Null

    $fuzzGdiStart = [WinGuiHarness]::GetGuiResources($activeSession.Proc.Handle, [WinGuiHarness]::GR_GDIOBJECTS)
    $fuzzUserStart = [WinGuiHarness]::GetGuiResources($activeSession.Proc.Handle, [WinGuiHarness]::GR_USEROBJECTS)
    $dpis = @(96, 120, 144, 192)
    $reopenCount = 0
    $seenActions = [System.Collections.Generic.HashSet[int]]::new()
    $safeClickTargets = @('TabTailscale', 'TabDirect', 'Login', 'DirToggle', 'AccessBtn')

    for ($i = 1; $i -le $FuzzActions; $i++) {
        $proc = $activeSession.Proc
        $hwnd = $activeSession.Hwnd
        if ($proc.HasExited) {
            throw "Panel exited unexpectedly before fuzz action $i (exit=0x$($proc.ExitCode.ToString('X8')))"
        }
        $action = & $nextRand 12
        [void]$seenActions.Add($action)
        switch ($action) {
            0 {
                $w = 420 + (& $nextRand 180)
                $h = 330 + (& $nextRand 340)
                [void][WinGuiHarness]::MoveWindow($hwnd, 60, 60, $w, $h, $true)
            }
            1 {
                $d = $dpis[(& $nextRand $dpis.Length)]
                [void][WinGuiHarness]::SendDpiChanged($hwnd, $d, 2000)
            }
            2 {
                [void][WinGuiHarness]::SendThemeChanged($hwnd, 2000)
            }
            3 {
                $tab = if ((& $nextRand 2) -eq 0) { 'TabDirect' } else { 'TabTailscale' }
                [void]$uia.Invoke($hwnd, $tab)
            }
            4 {
                [void]$uia.Toggle($hwnd, 'Login')
            }
            5 {
                [void]$uia.Toggle($hwnd, 'DirToggle')
            }
            6 {
                $s = $uia.Snapshot($hwnd)
                if ($s.ContainsKey('DirPortPill') -and $s['DirPortPill'].Enabled) {
                    [void]$uia.Invoke($hwnd, 'DirPortPill')
                    $pop = [WinGuiHarness]::FindWindowForPid($proc.Id, 'TailRemote.PortPopover')
                    if ($pop -ne [IntPtr]::Zero) {
                        [void][WinGuiHarness]::PostMessageW($pop, [WinGuiHarness]::WM_CLOSE, [IntPtr]::Zero, [IntPtr]::Zero)
                    }
                }
            }
            7 {
                [void]$uia.Invoke($hwnd, 'AccessBtn')
            }
            8 {
                $s = $uia.Snapshot($hwnd)
                $picked = $safeClickTargets[(& $nextRand $safeClickTargets.Length)]
                if ($s.ContainsKey($picked) -and $s[$picked].Enabled) {
                    $r = $s[$picked].Rect
                    $pt = [WinGuiHarness+POINT]::new()
                    $pt.X = [int](($r.Left + $r.Right) / 2)
                    $pt.Y = [int](($r.Top + $r.Bottom) / 2)
                    if ([WinGuiHarness]::ScreenToClient($hwnd, [ref]$pt)) {
                        for ($k = 0; $k -lt 3; $k++) {
                            [WinGuiHarness]::ClickClient($hwnd, $pt.X, $pt.Y)
                        }
                    }
                } else {
                    [WinGuiHarness]::ClickClient($hwnd, 240, 24)
                }
            }
            9 {
                $delta = if ((& $nextRand 2) -eq 0) { -120 } else { 120 }
                [void][WinGuiHarness]::SendWheel($hwnd, $delta, 2000)
            }
            10 {
                [void][WinGuiHarness]::PostMessageW($hwnd, [WinGuiHarness]::WM_KEYDOWN, [IntPtr][WinGuiHarness]::VK_TAB, [IntPtr]::Zero)
            }
            11 {
                $server.Online = ((& $nextRand 5) -ne 0)
                $server.PeerCount = & $nextRand 18
                $server.FailPeers = ((& $nextRand 6) -eq 0)
                $timerId = if ((& $nextRand 2) -eq 0) { 1 } else { 3 }
                [void][WinGuiHarness]::PostMessageW($hwnd, [WinGuiHarness]::WM_TIMER, [IntPtr]$timerId, [IntPtr]::Zero)
            }
        }
        if ($i -eq 75 -or $i -eq 150) {
            Close-IsolatedPanel -Session $activeSession
            $activeSession = Start-IsolatedPanel -Port $server.Port
            Wait-Until -Label "L2 reopen $i UIA ready" -TimeoutMs 4000 -Condition {
                return $uia.Snapshot($activeSession.Hwnd).ContainsKey('Login')
            } | Out-Null
            $fuzzGdiStart = [WinGuiHarness]::GetGuiResources($activeSession.Proc.Handle, [WinGuiHarness]::GR_GDIOBJECTS)
            $fuzzUserStart = [WinGuiHarness]::GetGuiResources($activeSession.Proc.Handle, [WinGuiHarness]::GR_USEROBJECTS)
            $reopenCount++
        }
        if (($i % 25) -eq 0) {
            $pop = [WinGuiHarness]::FindWindowForPid($activeSession.Proc.Id, 'TailRemote.PortPopover')
            if ($pop -ne [IntPtr]::Zero) {
                [void][WinGuiHarness]::PostMessageW($pop, [WinGuiHarness]::WM_CLOSE, [IntPtr]::Zero, [IntPtr]::Zero)
            }
            $accessDialog = [WinGuiHarness]::FindWindowForPid($activeSession.Proc.Id, 'TailRemote.AccessDialog')
            if ($accessDialog -ne [IntPtr]::Zero) {
                [void][WinGuiHarness]::PostMessageW($accessDialog, [WinGuiHarness]::WM_CLOSE, [IntPtr]::Zero, [IntPtr]::Zero)
            }
            if (-not [WinGuiHarness]::PingWindow($activeSession.Hwnd, 3000)) {
                throw "Panel hung at fuzz action $i (Seed=$Seed)"
            }
        }
    }

    $pop = [WinGuiHarness]::FindWindowForPid($activeSession.Proc.Id, 'TailRemote.PortPopover')
    if ($pop -ne [IntPtr]::Zero) {
        [void][WinGuiHarness]::PostMessageW($pop, [WinGuiHarness]::WM_CLOSE, [IntPtr]::Zero, [IntPtr]::Zero)
    }
    $accessDialog = [WinGuiHarness]::FindWindowForPid($activeSession.Proc.Id, 'TailRemote.AccessDialog')
    if ($accessDialog -ne [IntPtr]::Zero) {
        [void][WinGuiHarness]::PostMessageW($accessDialog, [WinGuiHarness]::WM_CLOSE, [IntPtr]::Zero, [IntPtr]::Zero)
    }
    if (-not [WinGuiHarness]::PingWindow($activeSession.Hwnd, 3000)) {
        throw "Panel unresponsive after $FuzzActions fuzz actions"
    }

    $fuzzGdiEnd = [WinGuiHarness]::GetGuiResources($activeSession.Proc.Handle, [WinGuiHarness]::GR_GDIOBJECTS)
    $fuzzUserEnd = [WinGuiHarness]::GetGuiResources($activeSession.Proc.Handle, [WinGuiHarness]::GR_USEROBJECTS)
    if (([int]$fuzzGdiEnd - [int]$fuzzGdiStart) -gt 25 -or ([int]$fuzzUserEnd - [int]$fuzzUserStart) -gt 25) {
        throw "Excessive GUI handle growth during fuzzing: GDI $fuzzGdiStart -> $fuzzGdiEnd, USER $fuzzUserStart -> $fuzzUserEnd"
    }

    if ($seenActions.Count -lt 10) {
        throw "Fuzzer exercised only $($seenActions.Count) distinct action types; expected >= 10"
    }

    Close-IsolatedPanel -Session $activeSession
    $activeSession = $null

    $elapsed = $totalTimer.Elapsed.TotalSeconds
    Write-Host ("[L2] PASS ({0} actions, {1} distinct types, {2} reopens, GDI {3}->{4}, USER {5}->{6}, total {7:F2}s)" -f `
        $FuzzActions, $seenActions.Count, $reopenCount, $fuzzGdiStart, $fuzzGdiEnd, $fuzzUserStart, $fuzzUserEnd, $elapsed)

    if ($elapsed -gt $MaxSeconds) {
        throw ("Total execution time {0:F2}s exceeded {1}s budget" -f $elapsed, $MaxSeconds)
    }
    Write-Host ("ALL WINDOWS GUI SMOKE + FUZZ CHECKS PASSED in {0:F2}s (requests served: {1})" -f $elapsed, $server.RequestCount)
} finally {
    if ($activeSession -and $activeSession.Proc -and -not $activeSession.Proc.HasExited) {
        try {
            if ([WinGuiHarness]::IsWindow($activeSession.Hwnd)) {
                [void][WinGuiHarness]::PostMessageW($activeSession.Hwnd, [WinGuiHarness]::WM_CLOSE, [IntPtr]::Zero, [IntPtr]::Zero)
            }
            if (-not $activeSession.Proc.WaitForExit(2000)) {
                $activeSession.Proc.Kill()
            }
        } catch { }
    }
    if ($uia) { $uia.Dispose() }
    if ($server) { $server.Dispose() }
    Remove-Item Env:TAILREMOTE_ADMIN_SOCKET -ErrorAction SilentlyContinue
}
