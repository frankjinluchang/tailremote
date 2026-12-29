[CmdletBinding()]
param(
    [string]$ExePath = (Join-Path $env:LOCALAPPDATA 'TailRemoteBuild\build-x64\Release\TailRemote.exe'),
    [int]$Seed = 133742,
    [int]$FuzzActions = 220,
    [int]$LeakCycles = 20,
    [int]$MaxSeconds = 15
)

$ErrorActionPreference = 'Stop'

# Requires an interactive Windows desktop / window station: the panel, the
# Access dialog, its MessageBoxes, and the certificate save dialog are real
# Win32 windows driven through UIA and window messages. Invoke directly:
#   pwsh -File tests/gui/windows_ui_smoke.ps1 -ExePath <path to TailRemote.exe>
# No extra parameters or environment variables are required. Text assertions
# assume an English (en-US) UI; control IDs, states and request checks are
# locale-independent.

if (-not (Test-Path -LiteralPath $ExePath)) {
    throw "Release TailRemote.exe not found at: $ExePath"
}
$ExePath = (Resolve-Path -LiteralPath $ExePath).Path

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
    public const uint WM_GETTEXT = 0x000D;
    public const uint WM_CLOSE = 0x0010;
    public const uint WM_COMMAND = 0x0111;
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
    public static extern bool IsWindowEnabled(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern IntPtr GetDlgItem(IntPtr hDlg, int nIDDlgItem);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "GetWindowTextW", ExactSpelling = true)]
    public static extern int GetWindowTextW(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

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

    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "SendMessageTimeoutW", ExactSpelling = true, SetLastError = true)]
    public static extern IntPtr SendMessageTimeoutW(IntPtr hWnd, uint msg, IntPtr wParam, StringBuilder lParam,
        uint flags, uint timeoutMs, out IntPtr result);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool OpenClipboard(IntPtr hWndNewOwner);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool CloseClipboard();

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool EmptyClipboard();

    [DllImport("user32.dll", EntryPoint = "GetClipboardData", SetLastError = true)]
    private static extern IntPtr GetClipboardDataNative(uint uFormat);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalLock(IntPtr hMem);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GlobalUnlock(IntPtr hMem);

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

    public static int GetClientWidth(IntPtr hWnd) {
        RECT r;
        if (!GetClientRect(hWnd, out r)) return 0;
        return r.Right - r.Left;
    }

    public static int GetClientHeight(IntPtr hWnd) {
        RECT r;
        if (!GetClientRect(hWnd, out r)) return 0;
        return r.Bottom - r.Top;
    }

    public static string GetWindowTitle(IntPtr hWnd) {
        if (hWnd == IntPtr.Zero) return string.Empty;
        var sb = new StringBuilder(512);
        GetWindowTextW(hWnd, sb, sb.Capacity);
        return sb.ToString();
    }

    // WM_GETTEXT is a system message, so user32 marshals the buffer across
    // processes even when the control belongs to another process. GetWindowText
    // alone cannot read child-control text across processes.
    public static string GetControlText(IntPtr hWnd) {
        if (hWnd == IntPtr.Zero) return string.Empty;
        var sb = new StringBuilder(2048);
        IntPtr res;
        if (SendMessageTimeoutW(hWnd, WM_GETTEXT, new IntPtr(sb.Capacity), sb, SMTO_ABORTIFHUNG, 2000, out res) == IntPtr.Zero)
            return string.Empty;
        return sb.ToString();
    }

    public static ButtonInfo GetButton(IntPtr parent, int id) {
        IntPtr h = GetDlgItem(parent, id);
        if (h == IntPtr.Zero) {
            return new ButtonInfo { Exists = false, Visible = false, Enabled = false, Text = string.Empty };
        }
        return new ButtonInfo {
            Exists = true,
            Visible = IsWindowVisible(h),
            Enabled = IsWindowEnabled(h),
            Text = GetControlText(h)
        };
    }

    public static bool SendCommand(IntPtr parent, int id) {
        IntPtr h = GetDlgItem(parent, id);
        if (h == IntPtr.Zero) return false;
        IntPtr res;
        return SendMessageTimeoutW(parent, WM_COMMAND, new IntPtr(id), h, SMTO_ABORTIFHUNG, 2000, out res) != IntPtr.Zero;
    }

    public static string GetDialogBody(IntPtr dialog) {
        if (dialog == IntPtr.Zero) return string.Empty;
        var sb = new StringBuilder();
        IntPtr child = IntPtr.Zero;
        while ((child = FindWindowExW(dialog, child, "Static", null)) != IntPtr.Zero) {
            string text = GetControlText(child);
            if (text.Length > 0) {
                if (sb.Length > 0) sb.Append('\n');
                sb.Append(text);
            }
        }
        return sb.ToString();
    }

    public static bool ClearClipboard() {
        for (int attempt = 0; attempt < 20; attempt++) {
            if (OpenClipboard(IntPtr.Zero)) {
                try {
                    return EmptyClipboard();
                } finally {
                    CloseClipboard();
                }
            }
            Thread.Sleep(25);
        }
        return false;
    }

    public static string GetClipboardText() {
        for (int attempt = 0; attempt < 20; attempt++) {
            if (OpenClipboard(IntPtr.Zero)) {
                try {
                    IntPtr h = GetClipboardDataNative(13); // CF_UNICODETEXT
                    if (h == IntPtr.Zero) return string.Empty;
                    IntPtr p = GlobalLock(h);
                    if (p == IntPtr.Zero) return string.Empty;
                    try {
                        return Marshal.PtrToStringUni(p) ?? string.Empty;
                    } finally {
                        GlobalUnlock(h);
                    }
                } finally {
                    CloseClipboard();
                }
            }
            Thread.Sleep(25);
        }
        return string.Empty;
    }
}

public sealed class ButtonInfo {
    public bool Exists;
    public bool Visible;
    public bool Enabled;
    public string Text;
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

public sealed class CapturedRequest {
    public string Method;
    public string Path;
    public string Body;
    public string Origin;
    public string ContentType;
}

public sealed class MockAccessPending {
    public string Id;
    public string Code;
    public string Peer;
    public string Ip;
    public string UserAgent;
    public long CreatedAt;
    public long ExpiresAt;
}

public sealed class MockAccessDevice {
    public string Id;
    public string Login;
    public string Name;
    public string Peer;
    public string Ip;
    public string UserAgent;
    public long CreatedAt;
    public long LastSeen;
    public int ActiveSessions;
    public bool Unattended;
}

public sealed class MockHostServer : IDisposable {
    private const string TlsSha = "3f1fd4b34fbcead61565bd9c67fffc84da3476e9d7dcc9b6688ce100cd8e9b41";
    private const string TlsDisplay = "3F:1F:D4:B3:4F:BC:EA:D6:15:65:BD:9C:67:FF:FC:84:DA:34:76:E9:D7:DC:C9:B6:68:8C:E1:00:CD:8E:9B:41";
    private const string TlsCode = "7WFX-9CTF";
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _cts = new CancellationTokenSource();
    private readonly Thread _acceptThread;
    private readonly object _lock = new object();
    private readonly List<MockAccessPending> _pending = new List<MockAccessPending>();
    private readonly List<MockAccessDevice> _devices = new List<MockAccessDevice>();
    private readonly List<CapturedRequest> _requests = new List<CapturedRequest>();
    private bool _selfEnrollActive;

    public int Port { get; private set; }
    public bool LaunchAtLogin { get; set; }
    public bool DirectEnabled { get; set; }
    public int DirectPort { get; set; }
    public int RequestCount { get; private set; }
    public bool Online { get; set; }
    public bool FailPeers { get; set; }
    public int PeerCount { get; set; }
    public bool FailEnrollStart { get; set; }

    public int PendingCount {
        get { lock (_lock) { return _pending.Count; } }
    }

    public int DeviceCount {
        get { lock (_lock) { return _devices.Count; } }
    }

    public bool SelfEnrollActive {
        get { lock (_lock) { return _selfEnrollActive; } }
        set { lock (_lock) { _selfEnrollActive = value; } }
    }

    public MockHostServer() {
        LaunchAtLogin = false;
        DirectEnabled = false;
        DirectPort = 7444;
        Online = true;
        FailPeers = false;
        PeerCount = 2;
        FailEnrollStart = false;
        ResetAccess();

        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptThread = new Thread(AcceptLoop) { IsBackground = true };
        _acceptThread.Start();
    }

    public void ResetAccess() {
        lock (_lock) {
            _pending.Clear();
            _devices.Clear();
            _pending.Add(new MockAccessPending {
                Id = "11112222333344445555666677778888",
                Code = "ABC123",
                Peer = "127.0.0.1",
                Ip = "192.168.1.50",
                UserAgent = "smoke-browser-1",
                CreatedAt = 1,
                ExpiresAt = 9999999999L
            });
            _pending.Add(new MockAccessPending {
                Id = "22223333444455556666777788889999",
                Code = "DEF456",
                Peer = "127.0.0.1",
                Ip = "192.168.1.50",
                UserAgent = "smoke-browser-2",
                CreatedAt = 2,
                ExpiresAt = 9999999999L
            });
            _devices.Add(new MockAccessDevice {
                Id = "aaaabbbbccccddddeeeeffff00001111",
                Login = "",
                Name = "Dev One",
                Peer = "127.0.0.1",
                Ip = "192.168.1.50",
                UserAgent = "smoke-browser",
                CreatedAt = 1,
                LastSeen = 2,
                ActiveSessions = 0,
                Unattended = false
            });
            _devices.Add(new MockAccessDevice {
                Id = "bbbbccccddddeeeeffff000011112222",
                Login = "",
                Name = "Automation",
                Peer = "",
                Ip = "",
                UserAgent = "",
                CreatedAt = 1,
                LastSeen = 0,
                ActiveSessions = 0,
                Unattended = true
            });
            _selfEnrollActive = false;
            FailEnrollStart = false;
        }
    }

    public void ClearRequests() {
        lock (_lock) { _requests.Clear(); }
    }

    public int CountRequests(string method, string path) {
        lock (_lock) {
            int count = 0;
            foreach (var r in _requests) {
                if (r.Method == method && r.Path == path) count++;
            }
            return count;
        }
    }

    public CapturedRequest FindRequest(string method, string path) {
        lock (_lock) {
            for (int i = _requests.Count - 1; i >= 0; i--) {
                if (_requests[i].Method == method && _requests[i].Path == path) return _requests[i];
            }
            return null;
        }
    }

    public string FirstPendingId() {
        lock (_lock) { return _pending.Count > 0 ? _pending[0].Id : string.Empty; }
    }

    public string FirstDeviceId() {
        lock (_lock) { return _devices.Count > 0 ? _devices[0].Id : string.Empty; }
    }

    public bool HasDevice(string id) {
        lock (_lock) {
            foreach (var d in _devices) {
                if (d.Id == id) return true;
            }
            return false;
        }
    }

    private string AccessStateJsonLocked() {
        var sb = new StringBuilder();
        sb.Append("{\"enabled\":true,\"pending\":[");
        for (int i = 0; i < _pending.Count; i++) {
            if (i > 0) sb.Append(',');
            var p = _pending[i];
            sb.Append("{\"id\":\"").Append(EscapeJson(p.Id))
              .Append("\",\"code\":\"").Append(EscapeJson(p.Code))
              .Append("\",\"login\":\"\",\"name\":\"\",\"peer\":\"").Append(EscapeJson(p.Peer))
              .Append("\",\"ip\":\"").Append(EscapeJson(p.Ip))
              .Append("\",\"userAgent\":\"").Append(EscapeJson(p.UserAgent))
              .Append("\",\"createdAt\":").Append(p.CreatedAt)
              .Append(",\"expiresAt\":").Append(p.ExpiresAt).Append('}');
        }
        sb.Append("],\"devices\":[");
        for (int i = 0; i < _devices.Count; i++) {
            if (i > 0) sb.Append(',');
            var d = _devices[i];
            sb.Append("{\"id\":\"").Append(EscapeJson(d.Id))
              .Append("\",\"login\":\"").Append(EscapeJson(d.Login))
              .Append("\",\"name\":\"").Append(EscapeJson(d.Name))
              .Append("\",\"peer\":\"").Append(EscapeJson(d.Peer))
              .Append("\",\"ip\":\"").Append(EscapeJson(d.Ip))
              .Append("\",\"userAgent\":\"").Append(EscapeJson(d.UserAgent))
              .Append("\",\"createdAt\":").Append(d.CreatedAt)
              .Append(",\"lastSeen\":").Append(d.LastSeen)
              .Append(",\"activeSessions\":").Append(d.ActiveSessions)
              .Append(",\"unattended\":").Append(d.Unattended ? "true" : "false").Append('}');
        }
        sb.Append("],\"selfEnroll\":{\"active\":").Append(_selfEnrollActive ? "true" : "false")
          .Append(",\"expiresAt\":").Append(_selfEnrollActive ? 9999999999L : 0L).Append("}}");
        return sb.ToString();
    }

    private static string EscapeJson(string s) {
        if (s == null) return string.Empty;
        return s.Replace("\\", "\\\\").Replace("\"", "\\\"");
    }

    private void AcceptLoop() {
        while (!_cts.IsCancellationRequested) {
            try {
                TcpClient client = _listener.AcceptTcpClient();
                ThreadPool.QueueUserWorkItem(_ => HandleClient(client));
            } catch {
                if (_cts.IsCancellationRequested) break;
            }
        }
    }

    private void HandleClient(TcpClient client) {
        using (client) {
            try {
                client.ReceiveTimeout = 2000;
                client.SendTimeout = 2000;
                NetworkStream ns = client.GetStream();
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
                string contentType = string.Empty;
                for (int i = 1; i < lines.Length; i++) {
                    int colon = lines[i].IndexOf(':');
                    if (colon <= 0) continue;
                    string k = lines[i].Substring(0, colon).Trim();
                    string v = lines[i].Substring(colon + 1).Trim();
                    if (k.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                        int.TryParse(v, out contentLength);
                    else if (k.Equals("Origin", StringComparison.OrdinalIgnoreCase))
                        origin = v;
                    else if (k.Equals("Content-Type", StringComparison.OrdinalIgnoreCase))
                        contentType = v;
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
                string expectedOrigin = "http://127.0.0.1:" + Port;

                lock (_lock) {
                    RequestCount++;
                    _requests.Add(new CapturedRequest {
                        Method = method,
                        Path = path,
                        Body = body,
                        Origin = origin,
                        ContentType = contentType
                    });
                    if (method == "GET" && path == "/api/status") {
                        string urlVal = Online ? "https://smoke-pc.example.test:7443" : "";
                        string directBase = "https://192.168.1.50:" + DirectPort + "#cert=" + TlsSha;
                        string addrs = "[{\"label\":\"LAN (192.168.1.50)\",\"url\":\"" + directBase + "\"}]";
                        json = "{\"name\":\"Smoke PC\",\"url\":\"" + urlVal + "\",\"networkError\":\"\"," +
                            "\"displays\":[{\"id\":\"disp0\",\"isVirtual\":false}],\"connections\":0," +
                            "\"launchAtLogin\":" + (LaunchAtLogin ? "true" : "false") + "," +
                            "\"remoteUnlock\":false," +
                            "\"virtualDisplayDriverInstalled\":true," +
                            "\"tls\":{\"transport\":\"http-loopback\",\"selfSigned\":false}," +
                            "\"direct\":{\"enabled\":" + (DirectEnabled ? "true" : "false") +
                            ",\"approvalRequired\":true,\"port\":" + DirectPort +
                            ",\"error\":\"\",\"addresses\":" + addrs + "}," +
                            "\"update\":{\"current\":\"1.2.1\",\"state\":\"idle\",\"available\":\"\",\"progress\":0}}";
                    } else if (method == "GET" && path == "/api/tls") {
                        if (DirectEnabled) {
                            json = "{\"tls\":{\"transport\":\"https-direct\",\"selfSigned\":true," +
                                "\"certSha256\":\"" + TlsSha + "\",\"sha256\":\"" + TlsSha + "\"," +
                                "\"certSha256Display\":\"" + TlsDisplay + "\",\"sha256Display\":\"" + TlsDisplay + "\"," +
                                "\"shortCode\":\"" + TlsCode + "\",\"notAfter\":\"2028-01-30T06:22:47Z\"," +
                                "\"subject\":\"O=TailRemote, CN=TailRemote smoke-host\"," +
                                "\"issuer\":\"O=TailRemote, CN=TailRemote smoke-host\"}," +
                                "\"certPem\":\"-----BEGIN CERTIFICATE-----\\nMIIBFixtureOnly\\n-----END CERTIFICATE-----\\n\"," +
                                "\"certPath\":\"C:\\\\ProgramData\\\\TailRemote\\\\tls\\\\cert.der\"}";
                        } else {
                            code = 404;
                            json = "{\"error\":\"HTTPS certificate unavailable.\"}";
                        }
                    } else if (method == "GET" && path == "/api/access") {
                        json = AccessStateJsonLocked();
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
                        if (origin != expectedOrigin) {
                            code = 403;
                            json = "{\"error\":\"forbidden\"}";
                        } else if (path == "/api/settings") {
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
                            json = "{\"ok\":true,\"updateAvailable\":false,\"currentVersion\":\"1.2.1\"}";
                        } else if (path == "/api/access/self-enroll/start") {
                            if (FailEnrollStart) {
                                code = 500;
                                json = "{\"error\":\"Serve is not available for enrollment.\"}";
                            } else {
                                _selfEnrollActive = true;
                                json = "{\"url\":\"http://127.0.0.1:" + Port + "/enroll\",\"expiresAt\":9999999999}";
                            }
                        } else if (path == "/api/access/self-enroll/cancel") {
                            _selfEnrollActive = false;
                            json = "{\"ok\":true}";
                        } else if (path.StartsWith("/api/access/pending/", StringComparison.Ordinal)) {
                            string rest = path.Substring("/api/access/pending/".Length);
                            int slash = rest.LastIndexOf('/');
                            string id = slash > 0 ? rest.Substring(0, slash) : string.Empty;
                            string action = slash > 0 ? rest.Substring(slash + 1) : string.Empty;
                            int idx = -1;
                            for (int i = 0; i < _pending.Count; i++) {
                                if (_pending[i].Id == id) { idx = i; break; }
                            }
                            if (idx >= 0 && action == "approve") {
                                var approved = _pending[idx];
                                _pending.RemoveAt(idx);
                                _devices.Add(new MockAccessDevice {
                                    Id = "approved-" + approved.Code.ToLowerInvariant(),
                                    Login = "",
                                    Name = "Approved " + approved.Code,
                                    Peer = approved.Peer,
                                    Ip = approved.Ip,
                                    UserAgent = approved.UserAgent,
                                    CreatedAt = 9999999999L,
                                    LastSeen = 0,
                                    ActiveSessions = 0,
                                    Unattended = false
                                });
                                json = "{\"ok\":true,\"sessionsClosed\":0}";
                            } else if (idx >= 0 && action == "deny") {
                                _pending.RemoveAt(idx);
                                json = "{\"ok\":true,\"sessionsClosed\":0}";
                            } else {
                                code = 404;
                                json = "{\"error\":\"Unknown pending request.\"}";
                            }
                        } else if (path.StartsWith("/api/access/devices/", StringComparison.Ordinal)) {
                            string rest = path.Substring("/api/access/devices/".Length);
                            int slash = rest.LastIndexOf('/');
                            string id = slash > 0 ? rest.Substring(0, slash) : string.Empty;
                            string action = slash > 0 ? rest.Substring(slash + 1) : string.Empty;
                            int idx = -1;
                            for (int i = 0; i < _devices.Count; i++) {
                                if (_devices[i].Id == id) { idx = i; break; }
                            }
                            if (idx >= 0 && action == "revoke") {
                                _devices.RemoveAt(idx);
                                json = "{\"ok\":true,\"sessionsClosed\":0}";
                            } else {
                                code = 404;
                                json = "{\"error\":\"Unknown device.\"}";
                            }
                        } else if (path.StartsWith("/api/access/", StringComparison.Ordinal)) {
                            json = "{\"ok\":true,\"sessionsClosed\":0}";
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
                string statusText = code == 200 ? "OK" : code == 403 ? "Forbidden" : code == 500 ? "Internal Server Error" : code == 503 ? "Service Unavailable" : "Not Found";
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
        try { _listener.Stop(); } catch { }
        _cts.Dispose();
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

function Assert-ContainsText {
    param([string]$Text, [string]$Needle, [string]$Label)
    if ($Text.IndexOf($Needle, [System.StringComparison]::Ordinal) -lt 0) {
        throw "$Label missing expected text '$Needle'; actual text: $Text"
    }
}

function Wait-PidDialog {
    param([int]$ProcessId, [string]$Title = '', [int]$TimeoutMs = 5000)
    return Wait-Until -Label 'Dialog #32770' -TimeoutMs $TimeoutMs -Condition {
        $d = [WinGuiHarness]::FindWindowForPid($ProcessId, '#32770')
        if ($d -ne [IntPtr]::Zero -and [WinGuiHarness]::IsWindowVisible($d)) {
            if ((-not $Title) -or [WinGuiHarness]::GetWindowTitle($d) -ceq $Title) { return $d }
        }
        return $null
    }
}

function Open-AccessDialog {
    param($Uia, [IntPtr]$PanelHwnd, [int]$ProcessId)
    if (-not $Uia.Invoke($PanelHwnd, 'AccessBtn')) { throw "UIA Invoke(AccessBtn) failed" }
    return Wait-Until -Label 'TailRemote.AccessDialog open' -TimeoutMs 4000 -Condition {
        $a = [WinGuiHarness]::FindWindowForPid($ProcessId, 'TailRemote.AccessDialog')
        if ($a -ne [IntPtr]::Zero -and [WinGuiHarness]::IsWindowVisible($a)) { return $a }
        return $null
    }
}

function Assert-AccessDialogTitle {
    param([IntPtr]$AccessHwnd, [string]$Expected, [int]$TimeoutMs = 4000)
    Wait-Until -Label "Access dialog title '$Expected'" -TimeoutMs $TimeoutMs -Condition {
        return ([WinGuiHarness]::GetWindowTitle($AccessHwnd) -ceq $Expected)
    } | Out-Null
}

function Click-AccessClientDip {
    param([IntPtr]$AccessHwnd, [double]$DipX, [double]$DipY)
    $w = [WinGuiHarness]::GetClientWidth($AccessHwnd)
    if ($w -le 0) { throw "Access dialog has invalid client width $w" }
    $scale = $w / 680.0
    if ($scale -lt 0.5) { throw "Access dialog client width $w is unexpectedly small" }
    $x = [int][math]::Round($DipX * $scale)
    $y = [int][math]::Round($DipY * $scale)
    [WinGuiHarness]::ClickClient($AccessHwnd, $x, $y)
}

function Wait-AccessButtonState {
    param([IntPtr]$AccessHwnd, [int]$Id, [bool]$Visible, [bool]$Enabled, [int]$TimeoutMs = 4000)
    Wait-Until -Label "Access button $Id visible=$Visible enabled=$Enabled" -TimeoutMs $TimeoutMs -Condition {
        $b = [WinGuiHarness]::GetButton($AccessHwnd, $Id)
        return ($b.Exists -and ($b.Visible -eq $Visible) -and ($b.Enabled -eq $Enabled))
    } | Out-Null
}

function Wait-AccessButtonText {
    param([IntPtr]$AccessHwnd, [int]$Id, [string]$Text, [int]$TimeoutMs = 4000)
    Wait-Until -Label "Access button $Id text '$Text'" -TimeoutMs $TimeoutMs -Condition {
        $b = [WinGuiHarness]::GetButton($AccessHwnd, $Id)
        return ($b.Exists -and ($b.Text -ceq $Text))
    } | Out-Null
}

function Wait-AccessIdle {
    param([IntPtr]$AccessHwnd, $Server, [int]$MinGetCount = 0, [int]$TimeoutMs = 5000)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $TimeoutMs) {
        $enroll = [WinGuiHarness]::GetButton($AccessHwnd, 406)
        $refresh = [WinGuiHarness]::GetButton($AccessHwnd, 405)
        if ($enroll.Exists -and $enroll.Visible -and $enroll.Enabled -and
            $refresh.Exists -and $refresh.Visible -and $refresh.Enabled -and
            $Server.CountRequests('GET', '/api/access') -ge $MinGetCount) {
            Start-Sleep -Milliseconds 60
            $enroll2 = [WinGuiHarness]::GetButton($AccessHwnd, 406)
            $refresh2 = [WinGuiHarness]::GetButton($AccessHwnd, 405)
            if ($enroll2.Enabled -and $refresh2.Enabled -and
                $Server.CountRequests('GET', '/api/access') -ge $MinGetCount) {
                return
            }
        }
        Start-Sleep -Milliseconds 15
    }
    throw "Timed out waiting for Access dialog idle (min GET count $MinGetCount)"
}

function Invoke-AccessAction {
    param([IntPtr]$AccessHwnd, [int]$ButtonId, [string]$Path, [int]$TimeoutMs = 6000)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $TimeoutMs) {
        $existing = $server.FindRequest('POST', $Path)
        if ($existing) { return $existing }
        $b = [WinGuiHarness]::GetButton($AccessHwnd, $ButtonId)
        if ($b.Exists -and $b.Visible -and $b.Enabled) {
            [void][WinGuiHarness]::SendCommand($AccessHwnd, $ButtonId)
        }
        $short = [System.Diagnostics.Stopwatch]::StartNew()
        while ($short.ElapsedMilliseconds -lt 250) {
            $req = $server.FindRequest('POST', $Path)
            if ($req) { return $req }
            Start-Sleep -Milliseconds 15
        }
    }
    throw "Access action $ButtonId did not produce POST $Path"
}

function Invoke-AccessRefresh {
    param([IntPtr]$AccessHwnd, $Server, [int]$TimeoutMs = 5000)
    $before = $Server.CountRequests('GET', '/api/access')
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $TimeoutMs) {
        $b = [WinGuiHarness]::GetButton($AccessHwnd, 405)
        if ($b.Exists -and $b.Visible -and $b.Enabled) {
            [void][WinGuiHarness]::SendCommand($AccessHwnd, 405)
        }
        $short = [System.Diagnostics.Stopwatch]::StartNew()
        while ($short.ElapsedMilliseconds -lt 250) {
            if ($Server.CountRequests('GET', '/api/access') -gt $before) { return }
            Start-Sleep -Milliseconds 15
        }
    }
    throw "Access Refresh did not trigger a new GET /api/access"
}

function Close-AccessDialogViaButton {
    param([IntPtr]$AccessHwnd, [int]$ProcessId)
    Wait-Until -Label 'Access Close button enabled' -TimeoutMs 4000 -Condition {
        $b = [WinGuiHarness]::GetButton($AccessHwnd, 404)
        return ($b.Exists -and $b.Visible -and $b.Enabled)
    } | Out-Null
    if (-not [WinGuiHarness]::SendCommand($AccessHwnd, 404)) { throw "SendCommand(Access Close) failed" }
    Wait-Until -Label 'TailRemote.AccessDialog close' -TimeoutMs 3000 -Condition {
        return ([WinGuiHarness]::FindWindowForPid($ProcessId, 'TailRemote.AccessDialog') -eq [IntPtr]::Zero)
    } | Out-Null
}

function Invoke-ServeAccessChecks {
    param($Proc, [IntPtr]$PanelHwnd, $Uia, $Server)

    $expectedOrigin = "http://127.0.0.1:$($Server.Port)"
    $Server.ResetAccess()
    $Server.ClearRequests()

    $accessHwnd = Open-AccessDialog -Uia $Uia -PanelHwnd $PanelHwnd -ProcessId $Proc.Id
    Assert-AccessDialogTitle -AccessHwnd $accessHwnd -Expected 'Device access'
    Wait-AccessIdle -AccessHwnd $accessHwnd -Server $Server

    $expectedLabels = @{
        401 = 'Approve'
        402 = 'Deny'
        403 = 'Revoke'
        404 = 'Close'
        405 = 'Refresh'
        406 = 'Use this browser'
    }
    foreach ($id in 401, 402, 403, 404, 405, 406) {
        $b = [WinGuiHarness]::GetButton($accessHwnd, $id)
        if (-not $b.Exists) { throw "Access button $id is missing" }
        if ($b.Text -cne $expectedLabels[$id]) {
            throw "Access button $id text='$($b.Text)', expected '$($expectedLabels[$id])'"
        }
    }
    foreach ($id in 401, 402, 403) {
        Wait-AccessButtonState -AccessHwnd $accessHwnd -Id $id -Visible $false -Enabled $false
    }
    if ($Server.PendingCount -ne 2 -or $Server.DeviceCount -ne 2) {
        throw "Unexpected initial mock access state: pending=$($Server.PendingCount), devices=$($Server.DeviceCount)"
    }

    # Pending row 0 center: content top 196 + header 24 + half row 25 = 245 dip.
    Click-AccessClientDip -AccessHwnd $accessHwnd -DipX 340 -DipY 245
    Wait-AccessButtonState -AccessHwnd $accessHwnd -Id 401 -Visible $true -Enabled $true
    Wait-AccessButtonState -AccessHwnd $accessHwnd -Id 402 -Visible $true -Enabled $true
    Wait-AccessButtonState -AccessHwnd $accessHwnd -Id 403 -Visible $false -Enabled $false

    $approvePath = '/api/access/pending/11112222333344445555666677778888/approve'
    $getBefore = $Server.CountRequests('GET', '/api/access')
    $approveReq = Invoke-AccessAction -AccessHwnd $accessHwnd -ButtonId 401 -Path $approvePath
    if ($approveReq.Body -cne '{}') { throw "Approve body='$($approveReq.Body)', expected '{}'" }
    if ($approveReq.Origin -cne $expectedOrigin) { throw "Approve Origin='$($approveReq.Origin)', expected '$expectedOrigin'" }
    if ($approveReq.ContentType -cne 'application/json') { throw "Approve Content-Type='$($approveReq.ContentType)', expected 'application/json'" }
    Wait-Until -Label 'Approve updated mock registry' -TimeoutMs 4000 -Condition {
        return ($Server.PendingCount -eq 1 -and $Server.DeviceCount -eq 3 -and $Server.HasDevice('approved-abc123'))
    } | Out-Null
    Wait-AccessButtonState -AccessHwnd $accessHwnd -Id 401 -Visible $false -Enabled $false
    Wait-AccessButtonState -AccessHwnd $accessHwnd -Id 402 -Visible $false -Enabled $false
    Wait-AccessIdle -AccessHwnd $accessHwnd -Server $Server -MinGetCount ($getBefore + 1)

    # The remaining pending request is now row 0; deny it.
    Click-AccessClientDip -AccessHwnd $accessHwnd -DipX 340 -DipY 245
    Wait-AccessButtonState -AccessHwnd $accessHwnd -Id 402 -Visible $true -Enabled $true
    $denyPath = '/api/access/pending/22223333444455556666777788889999/deny'
    $getBefore = $Server.CountRequests('GET', '/api/access')
    $denyReq = Invoke-AccessAction -AccessHwnd $accessHwnd -ButtonId 402 -Path $denyPath
    if ($denyReq.Body -cne '{}' -or $denyReq.Origin -cne $expectedOrigin -or $denyReq.ContentType -cne 'application/json') {
        throw "Deny request metadata mismatch: body='$($denyReq.Body)' origin='$($denyReq.Origin)' type='$($denyReq.ContentType)'"
    }
    Wait-Until -Label 'Deny updated mock registry' -TimeoutMs 4000 -Condition {
        return ($Server.PendingCount -eq 0 -and $Server.DeviceCount -eq 3 -and $Server.HasDevice('approved-abc123'))
    } | Out-Null
    Wait-AccessButtonState -AccessHwnd $accessHwnd -Id 401 -Visible $false -Enabled $false
    Wait-AccessButtonState -AccessHwnd $accessHwnd -Id 402 -Visible $false -Enabled $false
    Wait-AccessIdle -AccessHwnd $accessHwnd -Server $Server -MinGetCount ($getBefore + 1)

    # With no pending rows, device row 0 center is 196 + 24 + 28 + 12 + 24 + 25 = 309 dip.
    $firstDeviceId = $Server.FirstDeviceId()
    if (-not $firstDeviceId) { throw "Mock access state has no first device" }
    Click-AccessClientDip -AccessHwnd $accessHwnd -DipX 340 -DipY 309
    Wait-AccessButtonState -AccessHwnd $accessHwnd -Id 403 -Visible $true -Enabled $true
    Wait-AccessButtonState -AccessHwnd $accessHwnd -Id 401 -Visible $false -Enabled $false
    $revokePath = "/api/access/devices/$firstDeviceId/revoke"
    $getBefore = $Server.CountRequests('GET', '/api/access')
    $revokeReq = Invoke-AccessAction -AccessHwnd $accessHwnd -ButtonId 403 -Path $revokePath
    if ($revokeReq.Body -cne '{}' -or $revokeReq.Origin -cne $expectedOrigin -or $revokeReq.ContentType -cne 'application/json') {
        throw "Revoke request metadata mismatch: body='$($revokeReq.Body)' origin='$($revokeReq.Origin)' type='$($revokeReq.ContentType)'"
    }
    Wait-Until -Label 'Revoke updated mock registry' -TimeoutMs 4000 -Condition {
        return ($Server.DeviceCount -eq 2 -and (-not $Server.HasDevice($firstDeviceId)))
    } | Out-Null
    Wait-AccessButtonState -AccessHwnd $accessHwnd -Id 403 -Visible $false -Enabled $false
    Wait-AccessIdle -AccessHwnd $accessHwnd -Server $Server -MinGetCount ($getBefore + 1)

    # Refresh issues a new GET /api/access.
    Invoke-AccessRefresh -AccessHwnd $accessHwnd -Server $Server
    Wait-AccessIdle -AccessHwnd $accessHwnd -Server $Server

    # Self-enroll cancel path: the mock reports an active enrollment, so the
    # button reads "Cancel enrollment" and POSTs the cancel endpoint.
    $Server.SelfEnrollActive = $true
    Invoke-AccessRefresh -AccessHwnd $accessHwnd -Server $Server
    Wait-AccessButtonText -AccessHwnd $accessHwnd -Id 406 -Text 'Cancel enrollment'
    Wait-AccessIdle -AccessHwnd $accessHwnd -Server $Server
    $getBefore = $Server.CountRequests('GET', '/api/access')
    $cancelPath = '/api/access/self-enroll/cancel'
    $cancelReq = Invoke-AccessAction -AccessHwnd $accessHwnd -ButtonId 406 -Path $cancelPath
    if ($cancelReq.Body -cne '{}' -or $cancelReq.Origin -cne $expectedOrigin -or $cancelReq.ContentType -cne 'application/json') {
        throw "Enroll cancel request metadata mismatch: body='$($cancelReq.Body)' origin='$($cancelReq.Origin)' type='$($cancelReq.ContentType)'"
    }
    Wait-Until -Label 'Enroll cancel cleared mock state' -TimeoutMs 4000 -Condition {
        return (-not $Server.SelfEnrollActive)
    } | Out-Null
    Wait-AccessButtonText -AccessHwnd $accessHwnd -Id 406 -Text 'Use this browser'
    Wait-AccessIdle -AccessHwnd $accessHwnd -Server $Server -MinGetCount ($getBefore + 1)

    # Self-enroll start error path: the mock returns 500 so the panel shows its
    # error MessageBox instead of launching a real browser.
    $Server.FailEnrollStart = $true
    $getBefore = $Server.CountRequests('GET', '/api/access')
    $startPath = '/api/access/self-enroll/start'
    $startReq = Invoke-AccessAction -AccessHwnd $accessHwnd -ButtonId 406 -Path $startPath
    if ($startReq.Body -cne '{}' -or $startReq.Origin -cne $expectedOrigin -or $startReq.ContentType -cne 'application/json') {
        throw "Enroll start request metadata mismatch: body='$($startReq.Body)' origin='$($startReq.Origin)' type='$($startReq.ContentType)'"
    }
    $errDialog = Wait-PidDialog -ProcessId $Proc.Id -Title 'Device access' -TimeoutMs 5000
    $errBody = [WinGuiHarness]::GetDialogBody($errDialog)
    Assert-ContainsText -Text $errBody -Needle 'Enrollment failed.' -Label 'Enroll failure MessageBox'
    Assert-ContainsText -Text $errBody -Needle 'Serve is not available for enrollment.' -Label 'Enroll failure MessageBox'
    [void][WinGuiHarness]::PostMessageW($errDialog, [WinGuiHarness]::WM_CLOSE, [IntPtr]::Zero, [IntPtr]::Zero)
    Wait-Until -Label 'Enroll failure MessageBox close' -TimeoutMs 3000 -Condition {
        return ([WinGuiHarness]::FindWindowForPid($Proc.Id, '#32770') -eq [IntPtr]::Zero)
    } | Out-Null
    Wait-AccessIdle -AccessHwnd $accessHwnd -Server $Server -MinGetCount ($getBefore + 1)

    Close-AccessDialogViaButton -AccessHwnd $accessHwnd -ProcessId $Proc.Id
    if ($Proc.HasExited -or -not [WinGuiHarness]::IsWindow($PanelHwnd)) {
        throw "Panel died after closing the Serve-mode Access dialog"
    }
    $Server.ResetAccess()
    $Server.ClearRequests()
}

function Invoke-DirectAccessChecks {
    param($Proc, [IntPtr]$PanelHwnd, $Uia, $Server)

    $expectedOrigin = "http://127.0.0.1:$($Server.Port)"
    $Server.ResetAccess()
    $Server.ClearRequests()

    $accessHwnd = Open-AccessDialog -Uia $Uia -PanelHwnd $PanelHwnd -ProcessId $Proc.Id
    Assert-AccessDialogTitle -AccessHwnd $accessHwnd -Expected 'Device access'
    Wait-AccessIdle -AccessHwnd $accessHwnd -Server $Server
    Wait-AccessButtonText -AccessHwnd $accessHwnd -Id 406 -Text 'Use this browser'
    foreach ($id in 401, 402, 403) {
        Wait-AccessButtonState -AccessHwnd $accessHwnd -Id $id -Visible $false -Enabled $false
    }
    if ($Server.PendingCount -ne 2 -or $Server.DeviceCount -ne 2) {
        throw "Unexpected Direct-mode mock access state: pending=$($Server.PendingCount), devices=$($Server.DeviceCount)"
    }

    Click-AccessClientDip -AccessHwnd $accessHwnd -DipX 340 -DipY 245
    Wait-AccessButtonState -AccessHwnd $accessHwnd -Id 401 -Visible $true -Enabled $true
    $approvePath = '/api/access/pending/11112222333344445555666677778888/approve'
    $getBefore = $Server.CountRequests('GET', '/api/access')
    $approveReq = Invoke-AccessAction -AccessHwnd $accessHwnd -ButtonId 401 -Path $approvePath
    if ($approveReq.Body -cne '{}' -or $approveReq.Origin -cne $expectedOrigin -or $approveReq.ContentType -cne 'application/json') {
        throw "Direct-mode approve request metadata mismatch: body='$($approveReq.Body)' origin='$($approveReq.Origin)' type='$($approveReq.ContentType)'"
    }
    Wait-Until -Label 'Direct-mode approve updated mock registry' -TimeoutMs 4000 -Condition {
        return ($Server.PendingCount -eq 1 -and $Server.DeviceCount -eq 3 -and $Server.HasDevice('approved-abc123'))
    } | Out-Null
    Wait-AccessIdle -AccessHwnd $accessHwnd -Server $Server -MinGetCount ($getBefore + 1)

    Close-AccessDialogViaButton -AccessHwnd $accessHwnd -ProcessId $Proc.Id
    if ($Proc.HasExited -or -not [WinGuiHarness]::IsWindow($PanelHwnd)) {
        throw "Panel died after closing the Direct-mode Access dialog"
    }
    $Server.ResetAccess()
    $Server.ClearRequests()
}

$totalTimer = [System.Diagnostics.Stopwatch]::StartNew()
$server = [MockHostServer]::new()
$uia = [UiaBridge]::new()
$activeSession = $null

try {
    Write-Host "[L1] Starting Windows Release GUI Smoke against $ExePath (isolated port $($server.Port))"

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
    # Direct is off in the default Serve-only configuration, but the Access
    # window must still be reachable from the default tab (My Devices header).
    if (-not $snap.ContainsKey('AccessBtn') -or -not $snap['AccessBtn'].Enabled) {
        throw "AccessBtn must be present and enabled while Direct is off"
    }

    # Deep Access checks in the default Serve-only mode: rendering/selection
    # hit-tests, approve/deny/revoke request paths and bodies, refresh, and
    # self-enroll cancel/error states against the mock admin endpoint.
    Invoke-ServeAccessChecks -Proc $proc -PanelHwnd $hwnd -Uia $uia -Server $server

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
        return $server.DirectEnabled -and $s.ContainsKey('DirCopyBtn') -and $s.ContainsKey('AccessBtn') -and
            (-not $s.ContainsKey('DirResetBtn')) -and $s.ContainsKey('DirPortPill')
    } | Out-Null

    # Direct is HTTPS-only: the Connection security card shows the current
    # self-signed leaf fingerprint, short code, and save/trust actions.
    Wait-Until -Label 'TLS security card visible' -TimeoutMs 6000 -Condition {
        $s = $uia.Snapshot($hwnd)
        return $s.ContainsKey('TlsCopyShaBtn') -and $s['TlsCopyShaBtn'].Enabled -and
            $s.ContainsKey('TlsCopyCodeBtn') -and $s['TlsCopyCodeBtn'].Enabled -and
            $s.ContainsKey('TlsSaveBtn') -and $s['TlsSaveBtn'].Enabled -and
            $s.ContainsKey('TlsTrustBtn') -and $s['TlsTrustBtn'].Enabled
    } | Out-Null

    # TLS action labels and enabled states. Text assertions assume the runner's
    # UI language is English (GitHub Windows images); control IDs/states are
    # locale-independent.
    $ellipsis = [char]0x2026
    $tlsLabels = @{
        TlsCopyShaBtn = 'Copy SHA-256'
        TlsCopyCodeBtn = 'Copy code'
        TlsSaveBtn = ('Save certificate' + $ellipsis)
        TlsTrustBtn = ('How to trust' + $ellipsis)
    }
    Wait-Until -Label 'TLS control labels' -TimeoutMs 4000 -Condition {
        $s = $uia.Snapshot($hwnd)
        foreach ($k in $tlsLabels.Keys) {
            if (-not $s.ContainsKey($k) -or $s[$k].Name -cne $tlsLabels[$k] -or (-not $s[$k].Enabled)) {
                return $false
            }
        }
        return $true
    } | Out-Null

    # Copy actions: the transient "Copied" label is painted only in the custom
    # surface (UIA exposes the stable action name), so verify the clipboard data.
    $expectedShaDisplay = '3F:1F:D4:B3:4F:BC:EA:D6:15:65:BD:9C:67:FF:FC:84:DA:34:76:E9:D7:DC:C9:B6:68:8C:E1:00:CD:8E:9B:41'
    $expectedShortCode = '7WFX-9CTF'
    if (-not [WinGuiHarness]::ClearClipboard()) { throw "Could not clear clipboard for SHA-256 copy check" }
    if (-not $uia.Invoke($hwnd, 'TlsCopyShaBtn')) { throw "UIA Invoke(TlsCopyShaBtn) failed" }
    Wait-Until -Label 'TLS SHA-256 clipboard value' -TimeoutMs 3000 -Condition {
        return ([WinGuiHarness]::GetClipboardText() -ceq $expectedShaDisplay)
    } | Out-Null
    if (-not [WinGuiHarness]::ClearClipboard()) { throw "Could not clear clipboard for code copy check" }
    if (-not $uia.Invoke($hwnd, 'TlsCopyCodeBtn')) { throw "UIA Invoke(TlsCopyCodeBtn) failed" }
    Wait-Until -Label 'TLS short-code clipboard value' -TimeoutMs 3000 -Condition {
        return ([WinGuiHarness]::GetClipboardText() -ceq $expectedShortCode)
    } | Out-Null

    # Save opens the standard certificate save dialog; cancel it so nothing is
    # written. This also proves the parsed certPem reached the panel.
    if (-not $uia.Invoke($hwnd, 'TlsSaveBtn')) { throw "UIA Invoke(TlsSaveBtn) failed" }
    $saveDlg = Wait-PidDialog -ProcessId $proc.Id -TimeoutMs 6000
    [void][WinGuiHarness]::PostMessageW($saveDlg, [WinGuiHarness]::WM_CLOSE, [IntPtr]::Zero, [IntPtr]::Zero)
    Wait-Until -Label 'Certificate save dialog close' -TimeoutMs 3000 -Condition {
        return ([WinGuiHarness]::FindWindowForPid($proc.Id, '#32770') -eq [IntPtr]::Zero)
    } | Out-Null
    if (-not [WinGuiHarness]::PingWindow($hwnd, 3000)) { throw "Panel unresponsive after cancelling certificate save" }

    # Trust guidance content.
    if (-not $uia.Invoke($hwnd, 'TlsTrustBtn')) { throw "UIA Invoke(TlsTrustBtn) failed" }
    $trustDlg = Wait-PidDialog -ProcessId $proc.Id -Title 'Trust the TailRemote certificate' -TimeoutMs 5000
    $trustBody = [WinGuiHarness]::GetDialogBody($trustDlg)
    Assert-ContainsText -Text $trustBody -Needle 'To trust this self-signed certificate:' -Label 'Trust guidance'
    Assert-ContainsText -Text $trustBody -Needle '1. Save the certificate (.crt) with the button on the Connection security card.' -Label 'Trust guidance'
    Assert-ContainsText -Text $trustBody -Needle 'certutil -user -addstore Root' -Label 'Trust guidance'
    Assert-ContainsText -Text $trustBody -Needle 'Only trust the certificate if the SHA-256 fingerprint matches' -Label 'Trust guidance'
    Assert-ContainsText -Text $trustBody -Needle 'never installs certificates automatically' -Label 'Trust guidance'
    [void][WinGuiHarness]::PostMessageW($trustDlg, [WinGuiHarness]::WM_CLOSE, [IntPtr]::Zero, [IntPtr]::Zero)
    Wait-Until -Label 'Trust guidance MessageBox close' -TimeoutMs 3000 -Condition {
        return ([WinGuiHarness]::FindWindowForPid($proc.Id, '#32770') -eq [IntPtr]::Zero)
    } | Out-Null

    # Device approval is always on: Access is present and the retired reset control is gone.
    Wait-Until -Label 'Access controls visible' -TimeoutMs 5000 -Condition {
        $s = $uia.Snapshot($hwnd)
        return $s.ContainsKey('AccessBtn') -and $s['AccessBtn'].Enabled -and $s.ContainsKey('DirCopyBtn') -and
            (-not $s.ContainsKey('DirResetBtn'))
    } | Out-Null

    # Access must also open and operate when Direct mode is active.
    Invoke-DirectAccessChecks -Proc $proc -PanelHwnd $hwnd -Uia $uia -Server $server

    if (-not $uia.Invoke($hwnd, 'TabTailscale')) { throw "UIA Invoke(TabTailscale) failed" }
    Wait-Until -Label 'Tailscale tab active' -TimeoutMs 4000 -Condition {
        $s = $uia.Snapshot($hwnd)
        return $s.ContainsKey('Copy') -and (-not $s.ContainsKey('DirToggle'))
    } | Out-Null

    [void][WinGuiHarness]::MoveWindow($hwnd, 80, 80, 520, 460, $true)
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
    $safeClickTargets = @('TabTailscale', 'TabDirect', 'Login', 'DirToggle', 'DirCopyBtn')

    for ($i = 1; $i -le $FuzzActions; $i++) {
        $proc = $activeSession.Proc
        $hwnd = $activeSession.Hwnd
        if ($proc.HasExited) {
            throw "Panel exited unexpectedly before fuzz action $i (exit=0x$($proc.ExitCode.ToString('X8')))"
        }
        $action = & $nextRand 13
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
                $s = $uia.Snapshot($hwnd)
                if ($s.ContainsKey('DirCopyBtn') -and $s['DirCopyBtn'].Enabled) {
                    [void]$uia.Invoke($hwnd, 'DirCopyBtn')
                }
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
            12 {
                $access = [WinGuiHarness]::FindWindowForPid($proc.Id, 'TailRemote.AccessDialog')
                if ($access -ne [IntPtr]::Zero) {
                    [void][WinGuiHarness]::PostMessageW($access, [WinGuiHarness]::WM_CLOSE, [IntPtr]::Zero, [IntPtr]::Zero)
                } else {
                    [void]$uia.Invoke($hwnd, 'AccessBtn')
                }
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
            if (-not [WinGuiHarness]::PingWindow($activeSession.Hwnd, 3000)) {
                throw "Panel hung at fuzz action $i (Seed=$Seed)"
            }
        }
    }

    $pop = [WinGuiHarness]::FindWindowForPid($activeSession.Proc.Id, 'TailRemote.PortPopover')
    if ($pop -ne [IntPtr]::Zero) {
        [void][WinGuiHarness]::PostMessageW($pop, [WinGuiHarness]::WM_CLOSE, [IntPtr]::Zero, [IntPtr]::Zero)
    }
    $access = [WinGuiHarness]::FindWindowForPid($activeSession.Proc.Id, 'TailRemote.AccessDialog')
    if ($access -ne [IntPtr]::Zero) {
        [void][WinGuiHarness]::PostMessageW($access, [WinGuiHarness]::WM_CLOSE, [IntPtr]::Zero, [IntPtr]::Zero)
        Wait-Until -Label 'L2 AccessDialog close' -TimeoutMs 3000 -Condition {
            return [WinGuiHarness]::FindWindowForPid($activeSession.Proc.Id, 'TailRemote.AccessDialog') -eq [IntPtr]::Zero
        } | Out-Null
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
}
