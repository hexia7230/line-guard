// 回線ガード (LineGuard)
// Starlink (Wi-Fi) を主に使い、途切れたら即 Smart (有線) へ VPN の道を移し、戻ったら Starlink へ戻す。
// VPN は NordVPN のサーバーへ WireGuard (NordLynx と同じ方式) で直接つなぐ。外から見える IP は変わらない。
// Virtual Desktop 用の有線 LAN の経路には触らない。
// ビルド: build.cmd (Windows 付属の csc.exe、C# 5)
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;

namespace LineGuard
{
    static class Program
    {
        public const string TaskName = "LineGuard";
        public const string AppTitle = "回線ガード";

        [STAThread]
        static void Main(string[] args)
        {
            bool tray = args.Contains("--tray");
            bool isAdmin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);

            bool created = false;
            Mutex mutex = null;
            try { mutex = new Mutex(true, "Local\\LineGuardApp", out created); }
            catch (UnauthorizedAccessException) { created = false; }
            if (!created)
            {
                try { EventWaitHandle.OpenExisting("Local\\LineGuardShow").Set(); } catch { }
                return;
            }

            if (!isAdmin)
            {
                // 管理者で動かす必要がある。自動起動のタスクがあれば UAC なしで起動できる。
                mutex.ReleaseMutex(); mutex.Dispose();
                if (!tray) { try { Registry.SetValue(@"HKEY_CURRENT_USER\Software\LineGuard", "ShowOnStart", 1); } catch { } }
                if (Util.Run("schtasks.exe", "/Run /TN " + TaskName).Exit == 0) return;
                try
                {
                    var psi = new ProcessStartInfo(Application.ExecutablePath, string.Join(" ", args));
                    psi.Verb = "runas"; psi.UseShellExecute = true;
                    Process.Start(psi);
                }
                catch { }
                return;
            }

            bool show = !tray;
            try
            {
                object v = Registry.GetValue(@"HKEY_CURRENT_USER\Software\LineGuard", "ShowOnStart", 0);
                if (v is int && (int)v == 1) show = true;
                Registry.SetValue(@"HKEY_CURRENT_USER\Software\LineGuard", "ShowOnStart", 0);
            }
            catch { }

            var sec = new EventWaitHandleSecurity();
            sec.AddAccessRule(new EventWaitHandleAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                EventWaitHandleRights.Synchronize | EventWaitHandleRights.Modify, AccessControlType.Allow));
            bool c2;
            var showEv = new EventWaitHandle(false, EventResetMode.AutoReset, "Local\\LineGuardShow", out c2, sec);

            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            var form = new MainForm(show, showEv);
            Application.Run(form);
            GC.KeepAlive(mutex);
        }
    }

    // ---------------------------------------------------------------- 小道具
    class RunResult { public int Exit; public string Out; }

    static class Util
    {
        public static RunResult Run(string exe, string a)
        {
            var r = new RunResult { Exit = -1, Out = "" };
            try
            {
                var psi = new ProcessStartInfo(exe, a);
                psi.UseShellExecute = false; psi.CreateNoWindow = true;
                psi.RedirectStandardOutput = true; psi.RedirectStandardError = true;
                using (var p = Process.Start(psi))
                {
                    var err = p.StandardError.ReadToEndAsync();
                    string o = p.StandardOutput.ReadToEnd();
                    p.WaitForExit();
                    r.Exit = p.ExitCode; r.Out = o + err.Result;
                }
            }
            catch (Exception e) { r.Out = e.Message; }
            return r;
        }

        public static string DataDir
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "LineGuard"); }
        }

        // 秘密の鍵を置くので、管理者と SYSTEM だけが読めるフォルダーにする
        public static void EnsureDataDir()
        {
            string dir = DataDir;
            Directory.CreateDirectory(dir);
            var ds = new DirectorySecurity();
            ds.SetAccessRuleProtection(true, false);
            var inh = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            ds.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
            ds.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
            try { Directory.SetAccessControl(dir, ds); } catch { }
        }

        public static string Protect(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            return Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(s), null, DataProtectionScope.CurrentUser));
        }

        public static string Unprotect(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            try { return Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(s), null, DataProtectionScope.CurrentUser)); }
            catch { return ""; }
        }

        public static NetworkInterface FindNic(string name)
        {
            foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
                if (string.Equals(n.Name, name, StringComparison.OrdinalIgnoreCase)) return n;
            return null;
        }

        public static int IfIndex(string name)
        {
            var n = FindNic(name);
            if (n == null) return -1;
            try { return n.GetIPProperties().GetIPv4Properties().Index; } catch { return -1; }
        }

        public static long NicBytes(string name)
        {
            var n = FindNic(name);
            if (n == null) return 0;
            try { var s = n.GetIPStatistics(); return s.BytesReceived + s.BytesSent; } catch { return 0; }
        }

        public static string HttpGet(string url, string user, string pass)
        {
            using (var wc = new WebClient())
            {
                wc.Encoding = Encoding.UTF8;
                wc.Headers[HttpRequestHeader.UserAgent] = "LineGuard/1.0";
                if (user != null)
                    wc.Headers[HttpRequestHeader.Authorization] = "Basic " + Convert.ToBase64String(Encoding.ASCII.GetBytes(user + ":" + pass));
                return wc.DownloadString(url);
            }
        }
    }

    // ---------------------------------------------------------------- 設定
    class Settings
    {
        public string WifiName = "Wi-Fi";
        public string EthName = "Ethernet";
        public string Gateway = "192.168.1.1";
        public string Country = "Japan";
        public int FailMs = 250;
        public int SmartDelayMinMs = 60;    // Smart の写しを遅らせる時間の下限。長いと Starlink で欠けた声の穴埋めが間に合わない
        public bool AutoVpn = true;
        public bool AutoStart = true;
        public bool Hotspot = true;       // VPN の開始に合わせて Windows のモバイル ホットスポットを出し、携帯も回線ガード経由にする
        public string Mode = "dup";        // dup (両方に送る) / starlink / smart
        public string TokenEnc = "";
        public string KeyEnc = "";
        public string ServerHost = "";
        public string ServerIp = "";
        public string ServerKey = "";
        public string ServerCountry = "";
        public long SmartBytesTotal = 0;
        public long SmartMsTotal = 0;
        public int SwitchCountTotal = 0;
        public bool FirstRunDone = false;

        static string FilePath { get { return Path.Combine(Util.DataDir, "settings.ini"); } }

        public static Settings Load()
        {
            var s = new Settings();
            try
            {
                if (!File.Exists(FilePath)) return s;
                foreach (var line in File.ReadAllLines(FilePath, Encoding.UTF8))
                {
                    int i = line.IndexOf('=');
                    if (i <= 0) continue;
                    string k = line.Substring(0, i).Trim(), v = line.Substring(i + 1).Trim();
                    var f = typeof(Settings).GetField(k);
                    if (f == null) continue;
                    if (f.FieldType == typeof(string)) f.SetValue(s, v);
                    else if (f.FieldType == typeof(int)) { int n; if (int.TryParse(v, out n)) f.SetValue(s, n); }
                    else if (f.FieldType == typeof(long)) { long n; if (long.TryParse(v, out n)) f.SetValue(s, n); }
                    else if (f.FieldType == typeof(bool)) f.SetValue(s, v == "1" || v.ToLower() == "true");
                }
            }
            catch { }
            return s;
        }

        public void Save()
        {
            try
            {
                var sb = new StringBuilder();
                foreach (var f in typeof(Settings).GetFields())
                {
                    if (f.IsStatic) continue;
                    object v = f.GetValue(this);
                    if (v is bool) v = ((bool)v) ? "1" : "0";
                    sb.AppendLine(f.Name + "=" + v);
                }
                File.WriteAllText(FilePath, sb.ToString(), new UTF8Encoding(false));
            }
            catch { }
        }
    }

    // ---------------------------------------------------------------- 計測
    class Sample { public long T; public bool Ok; public long Rtt; }

    class LineStats
    {
        readonly Queue<Sample> q = new Queue<Sample>();
        readonly object lk = new object();
        public long LastOk = -1;
        public void Add(long now, bool ok, long rtt)
        {
            lock (lk)
            {
                q.Enqueue(new Sample { T = now, Ok = ok, Rtt = rtt });
                while (q.Count > 0 && now - q.Peek().T > 30000) q.Dequeue();
                if (ok) LastOk = now;
            }
        }
        // 直近 30 秒の遅延の遅い側 (95 番目) と最小。数がそろっていなければ -1
        public void RttSpread(out long p95, out long min)
        {
            lock (lk)
            {
                var v = new List<long>();
                foreach (var s in q) if (s.Ok) v.Add(s.Rtt);
                if (v.Count < 20) { p95 = -1; min = -1; return; }
                v.Sort();
                p95 = v[(int)Math.Floor((v.Count - 1) * 0.95)];
                min = v[0];
            }
        }

        // 直近 ms の損失の割合。数がそろっていなければ -1
        public int RecentLoss(long now, long ms, int need)
        {
            lock (lk)
            {
                int c = 0, ng = 0;
                foreach (var s in q) if (now - s.T <= ms) { c++; if (!s.Ok) ng++; }
                return c < need ? -1 : (int)Math.Round(100.0 * ng / c);
            }
        }

        public void Get(out int lossPct, out long avgRtt, out int count)
        {
            lock (lk)
            {
                count = q.Count;
                if (count == 0) { lossPct = 0; avgRtt = -1; return; }
                int okc = 0; long sum = 0;
                foreach (var s in q) if (s.Ok) { okc++; sum += s.Rtt; }
                lossPct = (int)Math.Round(100.0 * (count - okc) / count);
                avgRtt = okc > 0 ? sum / okc : -1;
            }
        }
    }

    enum PathKind { Starlink, Smart }

    // 写しを少し待たせてから送る列。待つ理由がなくなったら、たまっている分をすぐ送る
    class DelayLine
    {
        readonly Queue<KeyValuePair<long, byte[]>> q = new Queue<KeyValuePair<long, byte[]>>();
        readonly AutoResetEvent ev = new AutoResetEvent(false);
        readonly Func<long> clock; readonly Func<long, bool> hold; readonly Action<byte[], int> send;
        volatile bool on = true;

        public DelayLine(Func<long> clock, Func<long, bool> hold, Action<byte[], int> send)
        {
            this.clock = clock; this.hold = hold; this.send = send;
            new Thread(Loop) { IsBackground = true, Priority = ThreadPriority.AboveNormal }.Start();
        }

        public void Add(long due, byte[] buf, int n)
        {
            var copy = new byte[n]; Buffer.BlockCopy(buf, 0, copy, 0, n);
            lock (q) q.Enqueue(new KeyValuePair<long, byte[]>(due, copy));
            ev.Set();
        }

        public void Stop() { on = false; ev.Set(); }

        void Loop()
        {
            while (on)
            {
                KeyValuePair<long, byte[]> item;
                bool has;
                lock (q) { has = q.Count > 0; item = has ? q.Peek() : default(KeyValuePair<long, byte[]>); }
                if (!has) { ev.WaitOne(200); continue; }
                long now = clock();
                if (item.Key > now && hold(now)) { ev.WaitOne((int)Math.Min(item.Key - now, 50)); continue; }
                lock (q) q.Dequeue();
                send(item.Value, item.Value.Length);
            }
        }
    }

    // ---------------------------------------------------------------- 中継役
    // WireGuard は 127.0.0.1:51821 へ送る。ここで受けて、同じ通信を Starlink と Smart の両方から VPN サーバーへ送る。
    // サーバーは同じ通信の 2 つ目を捨てる (WireGuard の再送の防止)。下りは先に届いた側の回線へ返ってくる。
    // Smart の写しを少し遅らせるので、ふだんは Starlink が先に届き、下りは Starlink に寄る。
    // Starlink が弱い (つながっていても欠ける) 間は逆に Starlink の写しを遅らせ、上りも下りも Smart に寄せる。
    class Relay
    {
        public const int LocalPort = 51821;
        readonly Engine eng;
        Socket loc;
        Socket sw, se;
        string swIp = "", seIp = "";
        volatile IPEndPoint wgEp;
        IPEndPoint server;
        volatile bool on;
        const int WeakStarDelayMs = 150;
        DelayLine smartLine, starLine;
        public long BytesStarUp, BytesStarDown, BytesSmartUp, BytesSmartDown;
        public long LastDownStar = -1, LastDownSmart = -1;

        [System.Runtime.InteropServices.DllImport("winmm.dll")] static extern uint timeBeginPeriod(uint p);

        public Relay(Engine e) { eng = e; }

        public static Socket NewUdp()
        {
            var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            try { s.IOControl(-1744830452, new byte[] { 0, 0, 0, 0 }, null); } catch { }   // ICMP の到達不能で受信が止まらないように
            s.ReceiveBufferSize = 4 * 1024 * 1024; s.SendBufferSize = 4 * 1024 * 1024;
            return s;
        }

        public void Start(string serverIp)
        {
            timeBeginPeriod(1);
            server = new IPEndPoint(IPAddress.Parse(serverIp), 51820);
            loc = NewUdp();
            loc.Bind(new IPEndPoint(IPAddress.Loopback, LocalPort));
            on = true;
            Rebind();
            smartLine = new DelayLine(() => eng.Now, t => eng.StarHealthy(t) && !eng.StarWeak, SendSmart);
            starLine = new DelayLine(() => eng.Now, t => eng.StarWeak && eng.SmartHealthy(t), SendStar);
            new Thread(LocalLoop) { IsBackground = true, Priority = ThreadPriority.AboveNormal }.Start();
            new Thread(() => { while (on) { Thread.Sleep(2000); try { Unstick(); Rebind(); } catch { } } }) { IsBackground = true }.Start();
        }

        public void Stop()
        {
            on = false;
            if (smartLine != null) smartLine.Stop();
            if (starLine != null) starLine.Stop();
            try { if (loc != null) loc.Close(); } catch { }
            try { if (sw != null) sw.Close(); } catch { }
            try { if (se != null) se.Close(); } catch { }
            sw = se = null; swIp = seIp = "";
        }

        public static string NicIp(string name)
        {
            var n = Util.FindNic(name);
            if (n == null || n.OperationalStatus != OperationalStatus.Up) return "";
            foreach (var a in n.GetIPProperties().UnicastAddresses)
                if (a.Address.AddressFamily == AddressFamily.InterNetwork) return a.Address.ToString();
            return "";
        }

        // 回線ごとの送り口を、その回線の IP に結びつける (Windows はその回線の道から出す)。IP が変わったら作り直す。
        void Rebind()
        {
            string wi = NicIp(eng.S.WifiName), ei = NicIp(eng.S.EthName);
            if (wi != swIp)
            {
                try { if (sw != null) sw.Close(); } catch { }
                sw = null; swIp = wi;
                if (wi != "") { var s = NewUdp(); s.Bind(new IPEndPoint(IPAddress.Parse(wi), 0)); sw = s; StartRecv(s, false); }
            }
            if (ei != seIp)
            {
                try { if (se != null) se.Close(); } catch { }
                se = null; seIp = ei;
                if (ei != "") { var s = NewUdp(); s.Bind(new IPEndPoint(IPAddress.Parse(ei), 0)); se = s; StartRecv(s, true); }
            }
        }

        void StartRecv(Socket s, bool smart)
        {
            new Thread(() =>
            {
                var buf = new byte[65536];
                EndPoint from = new IPEndPoint(IPAddress.Any, 0);
                while (on)
                {
                    int n;
                    try { n = s.ReceiveFrom(buf, ref from); }
                    catch (ObjectDisposedException) { return; }
                    catch (SocketException) { if (!on) return; Thread.Sleep(5); continue; }
                    var f = (IPEndPoint)from;
                    if (!f.Address.Equals(server.Address)) continue;
                    var ep = wgEp;
                    if (ep == null) continue;
                    try { loc.SendTo(buf, n, SocketFlags.None, ep); } catch { }
                    long now = eng.Now;
                    if (smart) { LastDownSmart = now; Interlocked.Add(ref BytesSmartDown, n); }
                    else { LastDownStar = now; Interlocked.Add(ref BytesStarDown, n); }
                }
            }) { IsBackground = true, Priority = ThreadPriority.AboveNormal }.Start();
        }

        // Starlink は返事をするのに VPN の下りが戻らないときは、送り口が途中の機器で詰まっている。作り直すと新しい通り道になる
        const int StuckMs = 15000;
        long lastUnstick;

        void Unstick()
        {
            long now = eng.Now;
            if (eng.S.Mode != "dup" || sw == null) return;
            if (eng.StarWeak) { lastUnstick = now; return; }   // わざと Smart に寄せている間は詰まりではない
            if (LastDownSmart < 0 || now - LastDownSmart > 5000) return;
            if (now - Math.Max(LastDownStar, 0) < StuckMs || now - lastUnstick < StuckMs) return;
            if (!eng.StarHealthy(now)) return;
            lastUnstick = now;
            eng.Log("Starlink の送り口を作り直します（返事が戻らないため）");
            try { sw.Close(); } catch { }
            sw = null; swIp = "";
        }

        void SendStar(byte[] p, int n)
        {
            var s = sw; if (s == null) return;
            try { s.SendTo(p, n, SocketFlags.None, server); Interlocked.Add(ref BytesStarUp, n); } catch { }
        }

        void SendSmart(byte[] p, int n)
        {
            var s = se; if (s == null) return;
            try { s.SendTo(p, n, SocketFlags.None, server); Interlocked.Add(ref BytesSmartUp, n); } catch { }
        }

        void LocalLoop()
        {
            var buf = new byte[65536];
            EndPoint from = new IPEndPoint(IPAddress.Any, 0);
            while (on)
            {
                int n;
                try { n = loc.ReceiveFrom(buf, ref from); }
                catch (ObjectDisposedException) { return; }
                catch (SocketException) { if (!on) return; continue; }
                var f = (IPEndPoint)from;
                if (!IPAddress.IsLoopback(f.Address)) continue;
                wgEp = f;
                string mode = eng.S.Mode;
                long now = eng.Now;
                if (mode == "smart") { SendSmart(buf, n); continue; }
                if (mode == "starlink") { SendStar(buf, n); continue; }
                if (eng.StarWeak)
                {
                    SendSmart(buf, n);
                    if (eng.SmartHealthy(now)) starLine.Add(now + WeakStarDelayMs, buf, n); else SendStar(buf, n);
                    continue;
                }
                SendStar(buf, n);
                int delay = eng.CurrentDelayMs;
                if (delay <= 0 || !eng.StarHealthy(now)) SendSmart(buf, n);
                else smartLine.Add(now + delay, buf, n);
            }
        }
    }

    // ---------------------------------------------------------------- 本体
    class Engine
    {
        public const string TunnelName = "LineGuard";
        static readonly string WgDir = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WireGuard");
        static readonly string[] StarProbes = { "1.0.0.1", "9.9.9.9" };
        const string SmartProbe = "8.8.4.4";
        const string VpnProbe = "103.86.96.100";   // NordVPN の DNS。トンネルの中を通る

        public readonly Settings S;
        public readonly LineStats Star = new LineStats(), Smart = new LineStats(), Vpn = new LineStats();
        readonly Stopwatch clock = Stopwatch.StartNew();
        public long Now { get { return clock.ElapsedMilliseconds; } }

        readonly object lk = new object();
        volatile bool alive = true;
        public volatile bool Running = false;
        public volatile bool Busy = false;
        public PathKind Path = PathKind.Starlink;     // 下りがいまどちらから届いているか
        long smartSince = -1;
        long smartBytesBase = 0;                      // 前回までの Smart の使用量 (起動ごとの中継役の数え始め)
        Relay relay;
        public long HandshakeAgeSec = -1;
        public string Status = "停止中";
        public volatile int CurrentDelayMs = 80;      // Smart の写しを遅らせる時間 (自動で決める。設定の値が下限)

        public volatile bool StarWeak = false;        // Starlink がつながっていても欠けている
        long weakOkSince = -1;

        // 欠けの割合は UDP で測る。Starlink では ping だけが 1 割ほど捨てられ、本物の通信は欠けていないことがあるため (12/26 実測)
        // 宛先ごとに数えて少ない方をとる。片方の宛先が返事を絞っても、回線のせいにしないため
        public readonly LineStats[] StarUdp = { new LineStats(), new LineStats() };
        public int StarLoss(long now, long ms, int need)
        {
            int a = StarUdp[0].RecentLoss(now, ms, need), b = StarUdp[1].RecentLoss(now, ms, need);
            return a < 0 || b < 0 ? -1 : Math.Min(a, b);
        }

        // 5 秒で 10% 以上欠けたら弱い、5% 以下が 5 秒続いたら回復。境目で行き来しないように差をつける
        public void UpdateWeak(long now)
        {
            int loss = StarLoss(now, 5000, 15);
            if (loss < 0) return;
            if (!StarWeak)
            {
                if (loss >= 10 && SmartHealthy(now)) { StarWeak = true; weakOkSince = -1; Log("Starlink が弱いので Smart に寄せます（損失 " + loss + "%）"); }
                return;
            }
            if (loss > 5) { weakOkSince = -1; return; }
            if (weakOkSince < 0) weakOkSince = now;
            if (now - weakOkSince >= 5000) { StarWeak = false; Log("Starlink が安定したので戻します"); }
        }

        public event Action<string> OnLog;

        // Starlink の遅延のばらつきに合わせて、Smart の写しを遅らせる時間を決める。
        // Starlink の便が (遅い側でも) Smart の便より先に着くようにして、サーバーが下りの返し先を行き来しないようにする。
        void DelayLoop()
        {
            while (alive)
            {
                Thread.Sleep(1000);
                int min = S.SmartDelayMinMs;
                if (min <= 0) { CurrentDelayMs = 0; continue; }
                long p95, smin, sp95, smmin;
                Star.RttSpread(out p95, out smin);
                Smart.RttSpread(out sp95, out smmin);
                int d = min;
                if (p95 >= 0 && smmin >= 0) d = (int)Math.Max(min, Math.Min(300, p95 - smmin + 30));
                CurrentDelayMs = d;
            }
        }

        public Engine(Settings s) { S = s; if (S.Mode == "auto") S.Mode = "dup"; }

        public void Log(string m)
        {
            string line = DateTime.Now.ToString("MM/dd HH:mm:ss") + "  " + m;
            try
            {
                string lp = System.IO.Path.Combine(Util.DataDir, "log.txt");
                var fi = new FileInfo(lp);
                if (fi.Exists && fi.Length > 2 * 1024 * 1024)   // 2MB を超えたら古い分を削る (新しい 1000 行だけ残す)
                {
                    var keep = File.ReadAllLines(lp, Encoding.UTF8);
                    File.WriteAllLines(lp, keep.Skip(Math.Max(0, keep.Length - 1000)).ToArray(), Encoding.UTF8);
                }
                File.AppendAllText(lp, line + Environment.NewLine, Encoding.UTF8);
            }
            catch { }
            var h = OnLog; if (h != null) h(line);
        }

        public void StartProbes()
        {
            // 前回の残りのトンネルがあると、中継役なしでネットが止まるので先に外す
            if (ServiceExists() && !TryAdopt())
            {
                Log("前回のトンネルが残っていたので外しました");
                RemoveTunnelService(System.IO.Path.Combine(WgDir, "wireguard.exe"));
            }
            AddProbeRoutes();
            UpdateNics();
            new Thread(() => { while (alive) { Thread.Sleep(500); try { if (alive) UpdateNics(); } catch { } } }) { IsBackground = true }.Start();
            // 起動直後は Wi-Fi がまだつながっていないことがあるので、見張りの道を置き直し続ける
            new Thread(() => { while (alive) { Thread.Sleep(10000); try { if (alive) AddProbeRoutes(); } catch { } } }) { IsBackground = true }.Start();
            foreach (var t in StarProbes) { string tt = t; new Thread(() => FastProbeLoop(tt, 100, 600, Star)) { IsBackground = true }.Start(); }
            for (int i = 0; i < StarProbes.Length; i++) { int k = i; new Thread(() => UdpProbeLoop(StarProbes[k], 53, 200, 600, StarUdp[k])) { IsBackground = true }.Start(); }
            new Thread(() => ProbeLoop(SmartProbe, 1000, 1000, Smart)) { IsBackground = true }.Start();
            new Thread(() => ProbeLoop(VpnProbe, 1000, 1500, Vpn)) { IsBackground = true }.Start();
            new Thread(PathLoop) { IsBackground = true }.Start();
            new Thread(HandshakeLoop) { IsBackground = true }.Start();
            new Thread(DelayLoop) { IsBackground = true }.Start();
            new Thread(() => { while (alive) { Thread.Sleep(200); UpdateWeak(Now); } }) { IsBackground = true }.Start();
        }

        // 入れ替えや異常終了のあとでトンネルが生きていれば、切らずに中継役だけ引き継ぐ (通信が途切れる時間を短くするため)
        bool TryAdopt()
        {
            if (!S.AutoVpn || string.IsNullOrEmpty(S.ServerIp) || !WaitService(true, 500)) return false;
            var r = new Relay(this);
            try { r.Start(S.ServerIp); }
            catch (Exception e) { r.Stop(); Log("トンネルを引き継げませんでした: " + e.Message); return false; }
            relay = r; Running = true; Status = "動作中";
            Log("動いているトンネルを引き継ぎました: " + S.ServerHost);
            return true;
        }

        void AddProbeRoutes()
        {
            int wifi = Util.IfIndex(S.WifiName), eth = Util.IfIndex(S.EthName);
            foreach (var t in StarProbes) RouteAdd(t, wifi);
            RouteAdd(SmartProbe, eth);
        }

        void RemoveProbeRoutes()
        {
            int wifi = Util.IfIndex(S.WifiName), eth = Util.IfIndex(S.EthName);
            foreach (var t in StarProbes) RouteDel(t, wifi);
            RouteDel(SmartProbe, eth);
        }

        void RouteAdd(string ip, int ifIdx)
        {
            if (ifIdx < 0) return;
            Util.Run("netsh.exe", string.Format("interface ipv4 add route {0}/32 {1} {2} metric=1 store=active", ip, ifIdx, S.Gateway));
        }

        void RouteDel(string ip, int ifIdx)
        {
            if (ifIdx < 0) return;
            Util.Run("netsh.exe", string.Format("interface ipv4 delete route {0}/32 {1} {2} store=active", ip, ifIdx, S.Gateway));
        }

        // 回線が切れていると見張りの道も消え、確認が VPN の中を通って「元気」に見えてしまう。切れている間は送らずに失敗と数える
        volatile bool starUp = false, smartUp = false;

        void UpdateNics()
        {
            bool w = Relay.NicIp(S.WifiName) != "", e = Relay.NicIp(S.EthName) != "";
            if ((w && !starUp) || (e && !smartUp)) AddProbeRoutes();   // 道を置いてから見張りを再開する
            starUp = w; smartUp = e;
        }

        // 返事を待たずに一定の間隔で送り続ける。途切れを短い時間で見つけるため (待つ形だと 1 回の損失で間があく)
        void FastProbeLoop(string target, int everyMs, int timeoutMs, LineStats st)
        {
            var buf = new byte[16];
            while (alive)
            {
                if (!starUp) { st.Add(Now, false, 0); Thread.Sleep(everyMs); continue; }
                try
                {
                    var ping = new Ping();
                    ping.PingCompleted += (s, e) =>
                    {
                        bool ok = e.Error == null && e.Reply != null && e.Reply.Status == IPStatus.Success;
                        st.Add(Now, ok, ok ? e.Reply.RoundtripTime : 0);
                        ((Ping)s).Dispose();
                    };
                    ping.SendAsync(target, timeoutMs, buf, null);
                }
                catch { st.Add(Now, false, 0); }
                Thread.Sleep(everyMs);
            }
        }

        // DNS の問い合わせを Wi-Fi の口から送り、返ってこない割合を数える
        void UdpProbeLoop(string target, int port, int everyMs, int timeoutMs, LineStats st)
        {
            var pending = new Dictionary<int, long>();
            var buf = new byte[2048];
            Socket s = null; string bound = ""; int id = 0;
            while (alive)
            {
                long now = Now;
                string ip = starUp ? Relay.NicIp(S.WifiName) : "";
                if (ip != bound || (s == null && ip != ""))
                {
                    if (s != null) s.Close();
                    s = null; bound = ip; pending.Clear();
                    if (ip != "") try { var n = Relay.NewUdp(); n.Bind(new IPEndPoint(IPAddress.Parse(ip), 0)); n.Connect(IPAddress.Parse(target), port); s = n; } catch { }
                }
                if (s == null) { st.Add(now, false, 0); Thread.Sleep(everyMs); continue; }
                id = (id + 1) & 0xffff;
                var q = new byte[] { (byte)(id >> 8), (byte)id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 6, 103, 111, 111, 103, 108, 101, 3, 99, 111, 109, 0, 0, 1, 0, 1 };
                pending[id] = now;
                try { s.Send(q); } catch { }
                while (alive && Now - now < everyMs)
                {
                    try
                    {
                        if (!s.Poll((int)Math.Max(1, everyMs - (Now - now)) * 1000, SelectMode.SelectRead)) break;
                        int n = s.Receive(buf); long at;
                        if (n < 2) continue;
                        int got = buf[0] << 8 | buf[1];
                        if (pending.TryGetValue(got, out at)) { pending.Remove(got); st.Add(Now, true, Now - at); }
                    }
                    catch { Thread.Sleep(5); }
                }
                foreach (var k in pending.Where(x => Now - x.Value > timeoutMs).Select(x => x.Key).ToList()) { pending.Remove(k); st.Add(Now, false, 0); }
            }
            if (s != null) s.Close();
        }

        void ProbeLoop(string target, int everyMs, int timeoutMs, LineStats st)
        {
            var ping = new Ping();
            var buf = new byte[16];
            while (alive)
            {
                long t0 = Now;
                if (st != Vpn || Running)
                {
                    bool ok = false; long rtt = 0;
                    if (st != Smart || smartUp) try { var r = ping.Send(target, timeoutMs, buf); ok = r.Status == IPStatus.Success; rtt = r.RoundtripTime; }
                    catch { }
                    st.Add(Now, ok, rtt);
                }
                long el = Now - t0;
                if (el < everyMs) Thread.Sleep((int)(everyMs - el));
            }
        }

        public bool StarHealthy(long now) { return Star.LastOk >= 0 && now - Star.LastOk < S.FailMs; }
        public bool SmartHealthy(long now) { return Smart.LastOk >= 0 && now - Smart.LastOk < 3000; }

        // 下りがどちらの回線から届いているかを見て、移ったら記録する
        const int PathHoldMs = 1500;   // 移った状態がこれだけ続いたときだけ「移った」と数える (行き来するゆれは無視)

        void PathLoop()
        {
            PathKind cand = PathKind.Starlink;
            long candSince = 0;
            while (alive)
            {
                Thread.Sleep(100);
                var r = relay;
                if (!Running || r == null) continue;
                long ls = r.LastDownStar, lm = r.LastDownSmart;
                if (ls < 0 && lm < 0) continue;
                long t = Now;
                PathKind now = lm > ls ? PathKind.Smart : PathKind.Starlink;
                if (now != cand) { cand = now; candSince = t; }
                if (cand == Path || t - candSince < PathHoldMs) continue;
                now = cand;
                lock (lk)
                {
                    if (now == PathKind.Smart) { smartSince = t; S.SwitchCountTotal++; }
                    else if (smartSince >= 0) { S.SmartMsTotal += t - smartSince; smartSince = -1; }
                    Path = now;
                }
                Log(now == PathKind.Smart ? "下りが Smart に移りました" : "下りが Starlink に戻りました");
            }
        }

        public long SmartMsNow()
        {
            lock (lk) return S.SmartMsTotal + (smartSince >= 0 ? Now - smartSince : 0);
        }

        // Smart を通った VPN の通信量 (上り + 下り)。VD の通信は含まない。
        public long SmartBytesNow()
        {
            var r = relay;
            long cur = r == null ? 0 : Interlocked.Read(ref r.BytesSmartUp) + Interlocked.Read(ref r.BytesSmartDown);
            return smartBytesBase + cur;
        }

        void HandshakeLoop()
        {
            string wg = System.IO.Path.Combine(WgDir, "wg.exe");
            while (alive)
            {
                Thread.Sleep(3000);
                if (!Running || !File.Exists(wg)) { HandshakeAgeSec = -1; continue; }
                var r = Util.Run(wg, "show " + TunnelName + " latest-handshakes");
                long best = 0;
                foreach (var line in r.Out.Split('\n'))
                {
                    var parts = line.Trim().Split('\t');
                    long t; if (parts.Length == 2 && long.TryParse(parts[1], out t)) best = Math.Max(best, t);
                }
                HandshakeAgeSec = best > 0 ? DateTimeOffset.UtcNow.ToUnixTimeSeconds() - best : -1;
            }
        }

        // ------------------------------------------------ VPN の開始と停止
        public void StartVpn()
        {
            if (Running || Busy) return;
            Busy = true;
            try
            {
                Status = "開始の準備中";
                string wgExe = System.IO.Path.Combine(WgDir, "wireguard.exe");
                if (!File.Exists(wgExe)) { Status = "WireGuard が入っていません"; Log("WireGuard が見つかりません。wireguard.com から入れてください"); return; }

                DisconnectNordApp();

                string key = Util.Unprotect(S.KeyEnc);
                if (key == "")
                {
                    string token = Util.Unprotect(S.TokenEnc);
                    if (token == "") { Status = "アクセストークンが未設定です"; Log("設定のタブで NordVPN のアクセストークンを入れてください"); return; }
                    try
                    {
                        string json = Util.HttpGet("https://api.nordvpn.com/v1/users/services/credentials", "token", token);
                        var d = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(json);
                        object k; d.TryGetValue("nordlynx_private_key", out k);
                        key = k as string ?? "";
                    }
                    catch (Exception e) { Status = "鍵の取得に失敗"; Log("NordVPN から鍵を取れませんでした: " + e.Message); return; }
                    if (key == "") { Status = "鍵の取得に失敗"; Log("NordVPN の応答に鍵がありませんでした"); return; }
                    S.KeyEnc = Util.Protect(key); S.Save();
                    Log("NordVPN から NordLynx の鍵を受け取りました");
                }

                RemoveTunnelService(wgExe);   // 前回の残りがあれば消す (トンネルが残るとネットが止まるため)

                if (!PickServer() && string.IsNullOrEmpty(S.ServerIp)) { Status = "サーバーが決まりません"; return; }

                string conf = System.IO.Path.Combine(Util.DataDir, TunnelName + ".conf");
                File.WriteAllText(conf,
                    "[Interface]\r\nPrivateKey = " + key + "\r\nAddress = 10.5.0.2/32\r\nDNS = 103.86.96.100, 103.86.99.100\r\nMTU = 1380\r\n\r\n" +
                    "[Peer]\r\nPublicKey = " + S.ServerKey + "\r\nAllowedIPs = 0.0.0.0/1, 128.0.0.0/1\r\nEndpoint = 127.0.0.1:" + Relay.LocalPort + "\r\nPersistentKeepalive = 15\r\n",
                    new UTF8Encoding(false));

                relay = new Relay(this);
                try { relay.Start(S.ServerIp); }
                catch (Exception e) { Status = "中継役を起動できません"; Log("中継役を起動できませんでした: " + e.Message); relay = null; return; }
                lock (lk) { Path = PathKind.Starlink; smartSince = -1; }

                // NordVPN のアプリの NordLynx アダプターに同じ 10.5.0.2 が残っていると、トンネルに IP を付けられない
                Util.Run("powershell.exe", "-NoProfile -Command \"Get-NetIPAddress -IPAddress 10.5.0.2 -ErrorAction SilentlyContinue | Where-Object InterfaceAlias -ne '" + TunnelName + "' | Remove-NetIPAddress -Confirm:$false\"");

                var r = Util.Run(wgExe, "/installtunnelservice \"" + conf + "\"");
                if (r.Exit != 0) { Status = "VPN を起動できません"; Log("WireGuard のトンネルを起動できませんでした: " + r.Out.Trim()); LogWgTail(wgExe); StopRelay(); return; }
                if (!WaitService(true, 15000)) { Status = "VPN を起動できません"; Log("トンネルが動き出しませんでした"); LogWgTail(wgExe); RemoveTunnelService(wgExe); StopRelay(); return; }
                // PC の起動時にトンネルだけが先に立ち上がると、中継役がいないのでネットが止まる。開始は回線ガードだけがする。
                Util.Run("sc.exe", "config \"WireGuardTunnel$" + TunnelName + "\" start= demand");
                Thread.Sleep(1500);
                if (!ServiceExists()) { Status = "VPN を起動できません"; Log("トンネルがすぐ止まりました"); LogWgTail(wgExe); StopRelay(); return; }

                Running = true;
                Status = "動作中";
                Log(string.Format("VPN 開始: {0}（{1}）、上りは {2}", S.ServerHost, S.ServerCountry,
                    S.Mode == "dup" ? "Starlink と Smart の両方" : S.Mode == "smart" ? "Smart だけ" : "Starlink だけ"));
                if (S.Hotspot) ApplyHotspot();
            }
            catch (Exception e) { Status = "エラー"; Log("開始のエラー: " + e.Message); }
            finally { Busy = false; }
        }

        // WireGuard の記録から、このトンネルの最後の数行を回線ガードの記録に写す
        void LogWgTail(string wgExe)
        {
            var r = Util.Run(wgExe, "/dumplog");
            var lines = r.Out.Split('\n').Select(l => l.Trim()).Where(l => l.Contains("[" + TunnelName + "]")).ToList();
            foreach (var l in lines.Skip(Math.Max(0, lines.Count - 6))) Log("WireGuard: " + l.Substring(Math.Max(0, l.IndexOf("] [") + 2)));
        }

        // 携帯をつなぐためのアクセスポイント。Windows のモバイル ホットスポットに回線ガードの接続を配らせる
        const string HotspotScript = @"
$ErrorActionPreference = 'Stop'
try {
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]
$null = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]
$p = $null
for ($i = 0; $i -lt 30 -and -not $p; $i++) {
  $p = [Windows.Networking.Connectivity.NetworkInformation]::GetConnectionProfiles() | Where-Object { $_.ProfileName -eq 'LineGuard' } | Select-Object -First 1
  if (-not $p) { Start-Sleep 1 }
}
if (-not $p) { 'NG: no LineGuard connection'; exit }
$m = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($p)
$asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0].MakeGenericMethod([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
function Invoke-Tether($op) { $t = $asTask.Invoke($null, @($op)); $null = $t.Wait(30000); $t.Result.Status }
if ([string]$m.TetheringOperationalState -ne 'Off') { $null = Invoke-Tether ($m.StopTetheringAsync()) }
Remove-NetNat -Name LineGuardHotspot -Confirm:$false -ErrorAction SilentlyContinue
if ($on) {
  # 携帯への名前解決が返事をしなくなることがあるので、共有のサービスを起動し直してから出す
  Restart-Service SharedAccess -Force -ErrorAction SilentlyContinue
  Start-Sleep 3
  try { [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::DisableNoConnectionsTimeout() } catch { }
  $r = [string](Invoke-Tether ($m.StartTetheringAsync()))
  if ($r -ne 'Success') { 'NG: ' + $r; exit }
  New-NetNat -Name LineGuardHotspot -InternalIPInterfaceAddressPrefix 192.168.137.0/24 | Out-Null
  'OK'
} else { 'OK' }
} catch { 'NG: ' + $_.Exception.Message }
";

        void SetHotspot(bool on)
        {
            try
            {
                string script = "$on = " + (on ? "$true" : "$false") + "\n" + HotspotScript;
                var r = Util.Run("powershell.exe", "-NoProfile -NonInteractive -EncodedCommand " + Convert.ToBase64String(Encoding.Unicode.GetBytes(script)));
                if (r.Out.Split('\n').Any(l => l.Trim() == "OK")) Log(on ? "携帯用のアクセスポイントを出しました" : "携帯用のアクセスポイントを止めました");
                else Log("アクセスポイントの切り替えに失敗しました: " + r.Out.Trim());
            }
            catch (Exception e) { Log("アクセスポイントのエラー: " + e.Message); }
        }

        public void ApplyHotspot()
        {
            new Thread(() => { if (Running) SetHotspot(S.Hotspot); }) { IsBackground = true }.Start();
        }

        void StopRelay()
        {
            var r = relay;
            if (r == null) return;
            smartBytesBase += Interlocked.Read(ref r.BytesSmartUp) + Interlocked.Read(ref r.BytesSmartDown);
            S.SmartBytesTotal = smartBytesBase;
            r.Stop();
            relay = null;
        }

        public void StopVpn()
        {
            if (Busy) return;
            Busy = true;
            try
            {
                bool was = Running;
                Running = false;
                if (was && S.Hotspot) SetHotspot(false);
                RemoveTunnelService(System.IO.Path.Combine(WgDir, "wireguard.exe"));
                StopRelay();
                lock (lk)
                {
                    if (smartSince >= 0) { S.SmartMsTotal += Now - smartSince; smartSince = -1; }
                    Path = PathKind.Starlink;
                }
                S.Save();
                Status = "停止中";
                if (was) Log("VPN を止めました");
            }
            finally { Busy = false; }
        }

        public void LoadTotals() { smartBytesBase = S.SmartBytesTotal; }

        public void Shutdown()
        {
            StopVpn();
            alive = false;
            RemoveProbeRoutes();
        }

        // 異常終了のときの後始末 (トンネルだけでも必ず外す)
        public void EmergencyCleanup()
        {
            try { Util.Run(System.IO.Path.Combine(WgDir, "wireguard.exe"), "/uninstalltunnelservice " + TunnelName); } catch { }
        }

        void RemoveTunnelService(string wgExe)
        {
            if (ServiceExists()) { Util.Run(wgExe, "/uninstalltunnelservice " + TunnelName); WaitService(false, 10000); }
        }

        static bool ServiceExists()
        {
            return ServiceController.GetServices().Any(s => s.ServiceName == "WireGuardTunnel$" + TunnelName);
        }

        static bool WaitService(bool running, int ms)
        {
            var sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < ms)
            {
                try
                {
                    var svc = ServiceController.GetServices().FirstOrDefault(s => s.ServiceName == "WireGuardTunnel$" + TunnelName);
                    if (running && svc != null && svc.Status == ServiceControllerStatus.Running) return true;
                    if (!running && svc == null) return true;
                }
                catch { }
                Thread.Sleep(300);
            }
            return false;
        }

        // 国の名前から、負荷の低い WireGuard のサーバーを 1 台選ぶ。失敗したら前回のサーバーを使う。
        bool PickServer()
        {
            try
            {
                var js = new JavaScriptSerializer { MaxJsonLength = 64 * 1024 * 1024 };
                var countries = js.Deserialize<object[]>(Util.HttpGet("https://api.nordvpn.com/v1/servers/countries", null, null));
                int cid = -1;
                foreach (Dictionary<string, object> c in countries)
                    if (string.Equals(c["name"] as string, S.Country, StringComparison.OrdinalIgnoreCase)) cid = Convert.ToInt32(c["id"]);
                if (cid < 0) { Log("国が見つかりません: " + S.Country); return false; }
                string url = "https://api.nordvpn.com/v1/servers/recommendations?filters%5Bcountry_id%5D=" + cid +
                             "&filters%5Bservers_technologies%5D%5Bidentifier%5D=wireguard_udp&limit=1";
                var list = js.Deserialize<object[]>(Util.HttpGet(url, null, null));
                if (list.Length == 0) { Log("サーバーの候補がありません"); return false; }
                var sv = (Dictionary<string, object>)list[0];
                string pub = null;
                foreach (Dictionary<string, object> t in (object[])sv["technologies"])
                {
                    if ((t["identifier"] as string) != "wireguard_udp") continue;
                    foreach (Dictionary<string, object> m in (object[])t["metadata"])
                        if ((m["name"] as string) == "public_key") pub = m["value"] as string;
                }
                if (string.IsNullOrEmpty(pub)) { Log("サーバーの公開鍵がありません"); return false; }
                S.ServerHost = sv["hostname"] as string;
                S.ServerIp = sv["station"] as string;
                S.ServerKey = pub;
                S.ServerCountry = S.Country;
                S.Save();
                return true;
            }
            catch (Exception e)
            {
                Log("サーバーの取得に失敗、前回のサーバーを使います: " + e.Message);
                return false;
            }
        }

        // NordVPN のアプリがつないでいると二重になるので切る
        static bool NordUp()
        {
            return NetworkInterface.GetAllNetworkInterfaces().Any(n =>
                n.OperationalStatus == OperationalStatus.Up &&
                (n.Name.IndexOf("Nord", StringComparison.OrdinalIgnoreCase) >= 0 || n.Description.IndexOf("NordVPN", StringComparison.OrdinalIgnoreCase) >= 0 || n.Description.IndexOf("NordLynx", StringComparison.OrdinalIgnoreCase) >= 0));
        }

        void DisconnectNordApp()
        {
            string nord = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "NordVPN", "NordVPN.exe");
            if (!File.Exists(nord) || !NordUp()) return;
            Log("NordVPN のアプリの接続を切ります（二重につながないため）");
            try { Process.Start(nord, "-d"); } catch { }
            for (int i = 0; i < 20 && NordUp(); i++) Thread.Sleep(500);
        }

        // ------------------------------------------------ 自動起動 (タスク スケジューラー、管理者で、UAC なし)
        public static bool SetAutoStart(bool on, out string err)
        {
            err = "";
            if (!on)
            {
                Util.Run("schtasks.exe", "/Delete /TN " + Program.TaskName + " /F");
                return true;
            }
            string user = WindowsIdentity.GetCurrent().Name;
            string exe = Application.ExecutablePath;
            string xml =
                "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n" +
                "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n" +
                " <RegistrationInfo><Description>回線ガードを管理者で起動する</Description></RegistrationInfo>\r\n" +
                " <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>" + Esc(user) + "</UserId></LogonTrigger></Triggers>\r\n" +
                " <Principals><Principal id=\"Author\"><UserId>" + Esc(user) + "</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\r\n" +
                " <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>" +
                "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><AllowHardTerminate>true</AllowHardTerminate>" +
                "<StartWhenAvailable>true</StartWhenAvailable><Priority>5</Priority></Settings>\r\n" +
                " <Actions Context=\"Author\"><Exec><Command>" + Esc(exe) + "</Command><Arguments>--tray</Arguments></Exec></Actions>\r\n" +
                "</Task>\r\n";
            string tmp = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "LineGuardTask.xml");
            File.WriteAllText(tmp, xml, Encoding.Unicode);
            var r = Util.Run("schtasks.exe", "/Create /TN " + Program.TaskName + " /XML \"" + tmp + "\" /F");
            try { File.Delete(tmp); } catch { }
            if (r.Exit != 0) { err = r.Out.Trim(); return false; }
            return true;
        }

        static string Esc(string s) { return System.Security.SecurityElement.Escape(s); }
    }

    // ---------------------------------------------------------------- 速度のグラフ（直近 60 秒の下り）
    class RateGraph : Panel
    {
        const int N = 120;
        readonly double[] a = new double[N], b = new double[N], c = new double[N];
        int head = 0;
        public RateGraph() { DoubleBuffered = true; BackColor = Color.White; BorderStyle = BorderStyle.FixedSingle; }
        public void Push(double wifi, double eth, double vpn)
        {
            a[head] = wifi; b[head] = eth; c[head] = vpn; head = (head + 1) % N; Invalidate();
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            double max = 1;
            for (int i = 0; i < N; i++) max = Math.Max(max, Math.Max(a[i], Math.Max(b[i], c[i])));
            max = Math.Ceiling(max / 5) * 5;
            float w = ClientSize.Width, h = ClientSize.Height - 4;
            Draw(g, b, Color.FromArgb(239, 108, 0), w, h, max);
            Draw(g, a, Color.FromArgb(30, 136, 229), w, h, max);
            using (var pen = new Pen(Color.FromArgb(90, 90, 90), 1f) { DashStyle = System.Drawing.Drawing2D.DashStyle.Dash }) DrawPen(g, c, pen, w, h, max);
            using (var f = new Font("Yu Gothic UI", 8f))
            {
                g.DrawString(max + " Mbps", f, Brushes.DimGray, 4, 2);
                string legend = "青 無線　橙 有線　点線 VPN の中（下り・60 秒）";
                g.DrawString(legend, f, Brushes.DimGray, w - g.MeasureString(legend, f).Width - 4, 2);
            }
        }
        void Draw(Graphics g, double[] d, Color col, float w, float h, double max) { using (var pen = new Pen(col, 2f)) DrawPen(g, d, pen, w, h, max); }
        void DrawPen(Graphics g, double[] d, Pen pen, float w, float h, double max)
        {
            var pts = new PointF[N];
            for (int i = 0; i < N; i++)
            {
                double v = d[(head + i) % N];
                pts[i] = new PointF(w * i / (N - 1), (float)(h - 2 - (h - 18) * v / max));
            }
            g.DrawLines(pen, pts);
        }
    }

    // ---------------------------------------------------------------- 画面
    class MainForm : Form
    {
        readonly Engine eng;
        readonly NotifyIcon tray = new NotifyIcon();
        readonly EventWaitHandle showEv;
        bool reallyExit = false;
        bool showAtStart;

        Label lblPath, lblPathSub, lblStar, lblSmart, lblVpn, lblUse, lblStatus, lblRateWifi, lblRateEth, lblRateVpn;
        RateGraph graph;
        readonly Dictionary<string, long[]> prevBytes = new Dictionary<string, long[]>();
        long prevRateT = -1;
        Button btnStart, btnStop;
        RadioButton rbAuto, rbStar, rbSmart;
        CheckBox cbAutoStart, cbAutoVpn;
        TextBox tbToken; ComboBox cbCountry; NumericUpDown nuFail, nuRecover;
        ListBox lbLog;
        readonly Icon icoStar, icoSmart, icoOff;
        readonly System.Windows.Forms.Timer ui = new System.Windows.Forms.Timer();

        static readonly Color CStar = Color.FromArgb(30, 136, 229);
        static readonly Color CSmart = Color.FromArgb(239, 108, 0);
        static readonly Color COff = Color.FromArgb(120, 120, 120);

        public MainForm(bool show, EventWaitHandle ev)
        {
            showAtStart = show; showEv = ev;
            Util.EnsureDataDir();
            eng = new Engine(Settings.Load());
            eng.LoadTotals();
            Application.ThreadException += (s, e) => { eng.Log("想定外のエラー: " + e.Exception.Message); };
            AppDomain.CurrentDomain.UnhandledException += (s, e) => { eng.EmergencyCleanup(); };

            Text = Program.AppTitle;
            Font = new Font("Yu Gothic UI", 10f);
            FormBorderStyle = FormBorderStyle.FixedSingle; MaximizeBox = false;
            ClientSize = new Size(560, 790);
            StartPosition = FormStartPosition.CenterScreen;

            icoStar = MakeIcon(CStar); icoSmart = MakeIcon(CSmart); icoOff = MakeIcon(COff);
            Icon = icoOff;

            var tabs = new TabControl { Dock = DockStyle.Fill };
            var tState = new TabPage("状態"); var tSet = new TabPage("設定"); var tLog = new TabPage("記録");
            tabs.TabPages.AddRange(new[] { tState, tSet, tLog });
            Controls.Add(tabs);

            // 状態
            int y = 16;
            tState.Controls.Add(new Label { Text = "いまの出口", Left = 20, Top = y, AutoSize = true, ForeColor = Color.DimGray });
            y += 24;
            lblPath = new Label { Left = 18, Top = y, AutoSize = true, Font = new Font("Yu Gothic UI", 26f) };
            tState.Controls.Add(lblPath);
            y += 52;
            lblPathSub = new Label { Left = 20, Top = y, Width = 500, Height = 22, ForeColor = Color.DimGray };
            tState.Controls.Add(lblPathSub);
            y += 36;
            lblStar = Row(tState, "Starlink（無線）", ref y);
            lblSmart = Row(tState, "Smart（有線）", ref y);
            lblVpn = Row(tState, "VPN", ref y);
            lblUse = Row(tState, "Smart を使った分", ref y);
            y += 6;
            tState.Controls.Add(new Label { Text = "いまの通信速度（↓下り ↑上り）", Left = 20, Top = y, AutoSize = true, ForeColor = Color.DimGray });
            y += 26;
            lblRateWifi = Row(tState, "無線（Starlink）", ref y);
            lblRateEth = Row(tState, "有線（VD も含む）", ref y);
            lblRateVpn = Row(tState, "VPN の中", ref y);
            graph = new RateGraph { Left = 20, Top = y, Width = 510, Height = 90 };
            tState.Controls.Add(graph);
            y += 100;
            btnStart = new Button { Text = "VPN を開始", Left = 20, Top = y, Width = 150, Height = 36 };
            btnStop = new Button { Text = "VPN を止める", Left = 180, Top = y, Width = 150, Height = 36 };
            btnStart.Click += (s, e) => StartAsync();
            btnStop.Click += (s, e) => new Thread(() => eng.StopVpn()) { IsBackground = true }.Start();
            tState.Controls.Add(btnStart); tState.Controls.Add(btnStop);
            y += 52;
            tState.Controls.Add(new Label { Text = "出口の選び方", Left = 20, Top = y, AutoSize = true, ForeColor = Color.DimGray });
            y += 26;
            rbAuto = new RadioButton { Text = "両方に送る（途切れない）", Left = 20, Top = y, AutoSize = true };
            y += 28;
            rbStar = new RadioButton { Text = "Starlink だけ", Left = 20, Top = y, AutoSize = true };
            rbSmart = new RadioButton { Text = "Smart だけ", Left = 180, Top = y, AutoSize = true };
            tState.Controls.AddRange(new Control[] { rbAuto, rbStar, rbSmart });
            if (eng.S.Mode == "starlink") rbStar.Checked = true; else if (eng.S.Mode == "smart") rbSmart.Checked = true; else rbAuto.Checked = true;
            EventHandler modeCh = (s, e) =>
            {
                var rb = (RadioButton)s; if (!rb.Checked) return;
                eng.S.Mode = rbStar.Checked ? "starlink" : rbSmart.Checked ? "smart" : "dup"; eng.S.Save();
                eng.Log("出口の選び方: " + rb.Text);
            };
            rbAuto.CheckedChanged += modeCh; rbStar.CheckedChanged += modeCh; rbSmart.CheckedChanged += modeCh;
            y += 40;
            lblStatus = new Label { Left = 20, Top = y, Width = 510, Height = 44, ForeColor = Color.DimGray };
            tState.Controls.Add(lblStatus);

            // 設定
            y = 16;
            tSet.Controls.Add(new Label { Text = "NordVPN のアクセストークン（最初の 1 回だけ。鍵を受け取ったら使いません）", Left = 20, Top = y, Width = 510, Height = 22 });
            y += 26;
            tbToken = new TextBox { Left = 20, Top = y, Width = 390, UseSystemPasswordChar = true };
            var btnTok = new Button { Text = "保存", Left = 420, Top = y - 2, Width = 100, Height = 30 };
            btnTok.Click += (s, e) =>
            {
                string t = tbToken.Text.Trim(); if (t == "") return;
                eng.S.TokenEnc = Util.Protect(t); eng.S.KeyEnc = ""; eng.S.Save(); tbToken.Text = "";
                eng.Log("アクセストークンを保存しました（暗号化して保存）");
                MessageBox.Show(this, "保存しました。", Program.AppTitle);
            };
            tSet.Controls.Add(tbToken); tSet.Controls.Add(btnTok);
            y += 44;
            tSet.Controls.Add(new Label { Text = "VPN の国", Left = 20, Top = y + 4, AutoSize = true });
            cbCountry = new ComboBox { Left = 120, Top = y, Width = 200, DropDownStyle = ComboBoxStyle.DropDown };
            cbCountry.Items.AddRange(new object[] { "Japan", "Singapore", "Hong Kong", "Taiwan", "South Korea", "Philippines", "United States" });
            cbCountry.Text = eng.S.Country;
            cbCountry.TextChanged += (s, e) => { eng.S.Country = cbCountry.Text.Trim(); eng.S.Save(); };
            tSet.Controls.Add(cbCountry);
            y += 44;
            tSet.Controls.Add(new Label { Text = "Starlink が何ミリ秒途切れたら Smart を待たせずに送るか", Left = 20, Top = y + 4, AutoSize = true });
            nuFail = new NumericUpDown { Left = 400, Top = y, Width = 110, Minimum = 200, Maximum = 10000, Increment = 50, Value = Clamp(eng.S.FailMs, 200, 10000) };
            nuFail.ValueChanged += (s, e) => { eng.S.FailMs = (int)nuFail.Value; eng.S.Save(); };
            tSet.Controls.Add(nuFail);
            y += 40;
            tSet.Controls.Add(new Label { Text = "Smart の写しを遅らせる時間の下限（ミリ秒）", Left = 20, Top = y + 4, AutoSize = true });
            nuRecover = new NumericUpDown { Left = 400, Top = y + 26, Width = 110, Minimum = 0, Maximum = 300, Increment = 10, Value = Clamp(eng.S.SmartDelayMinMs, 0, 300) };
            nuRecover.ValueChanged += (s, e) => { eng.S.SmartDelayMinMs = (int)nuRecover.Value; eng.S.Save(); };
            y += 26;
            tSet.Controls.Add(nuRecover);
            y += 48;
            cbAutoStart = new CheckBox { Text = "Windows の起動時に自動で立ち上げる", Left = 20, Top = y, AutoSize = true, Checked = eng.S.AutoStart };
            y += 30;
            cbAutoVpn = new CheckBox { Text = "立ち上げたら VPN を自動で開始する", Left = 20, Top = y, AutoSize = true, Checked = eng.S.AutoVpn };
            y += 30;
            var cbHotspot = new CheckBox { Text = "携帯用の Wi-Fi（アクセスポイント）を出す", Left = 20, Top = y, AutoSize = true, Checked = eng.S.Hotspot };
            cbHotspot.CheckedChanged += (s, e) => { eng.S.Hotspot = cbHotspot.Checked; eng.S.Save(); eng.ApplyHotspot(); };
            tSet.Controls.Add(cbHotspot);
            cbAutoStart.CheckedChanged += (s, e) =>
            {
                string err;
                if (!Engine.SetAutoStart(cbAutoStart.Checked, out err)) { MessageBox.Show(this, "自動起動を設定できませんでした: " + err, Program.AppTitle); return; }
                eng.S.AutoStart = cbAutoStart.Checked; eng.S.Save();
                eng.Log(cbAutoStart.Checked ? "自動起動を有効にしました" : "自動起動を無効にしました");
            };
            cbAutoVpn.CheckedChanged += (s, e) => { eng.S.AutoVpn = cbAutoVpn.Checked; eng.S.Save(); };
            tSet.Controls.Add(cbAutoStart); tSet.Controls.Add(cbAutoVpn);
            y += 44;
            tSet.Controls.Add(new Label { Text = string.Format("回線: 無線 {0} ／ 有線 {1} ／ ルーター {2}\r\n設定と記録の場所: {3}", eng.S.WifiName, eng.S.EthName, eng.S.Gateway, Util.DataDir),
                Left = 20, Top = y, Width = 510, Height = 60, ForeColor = Color.DimGray });

            // 記録
            lbLog = new ListBox { Dock = DockStyle.Fill, IntegralHeight = false, HorizontalScrollbar = true };
            tLog.Controls.Add(lbLog);
            try
            {
                string lp = Path.Combine(Util.DataDir, "log.txt");
                if (File.Exists(lp)) foreach (var l in File.ReadAllLines(lp, Encoding.UTF8).Reverse().Take(300)) lbLog.Items.Add(l);
            }
            catch { }
            eng.OnLog += line => { try { BeginInvoke(new Action(() => { lbLog.Items.Insert(0, line); while (lbLog.Items.Count > 1000) lbLog.Items.RemoveAt(lbLog.Items.Count - 1); })); } catch { } };

            // トレイ
            tray.Icon = icoOff; tray.Text = Program.AppTitle; tray.Visible = true;
            var menu = new ContextMenuStrip();
            menu.Items.Add("開く", null, (s, e) => ShowMain());
            menu.Items.Add("VPN を開始", null, (s, e) => StartAsync());
            menu.Items.Add("VPN を止める", null, (s, e) => new Thread(() => eng.StopVpn()) { IsBackground = true }.Start());
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("終了", null, (s, e) => ExitApp());
            tray.ContextMenuStrip = menu;
            tray.DoubleClick += (s, e) => ShowMain();

            new Thread(() => { while (true) { showEv.WaitOne(); try { BeginInvoke(new Action(ShowMain)); } catch { } } }) { IsBackground = true }.Start();

            // 管理者で動くとタスクバーからの「作り直された」の知らせが届かないので受け取れるようにする。
            // ログオン直後はタスクバーより先に起動してアイコンが出ないことがあるため、タスクバーが現れたら出し直す
            ChangeWindowMessageFilter(RegisterWindowMessage("TaskbarCreated"), 1);
            ui.Interval = 500; ui.Tick += (s, e) => { ShowTrayIfTaskbarChanged(); RefreshUi(); }; ui.Start();

            eng.StartProbes();
            eng.Log("回線ガードを起動しました");

            if (!eng.S.FirstRunDone)
            {
                eng.S.FirstRunDone = true; eng.S.Save();
                string err;
                if (eng.S.AutoStart && !Engine.SetAutoStart(true, out err)) eng.Log("自動起動を設定できませんでした: " + err);
            }
            else if (eng.S.AutoStart)
            {
                string err; Engine.SetAutoStart(true, out err);   // exe を動かしても追従させる
            }

            if (eng.S.AutoVpn)
            {
                // 見張りの数字がそろうまで少し待ってから開始
                new Thread(() => { Thread.Sleep(2500); eng.StartVpn(); }) { IsBackground = true }.Start();
            }
            RefreshUi();
        }

        static decimal Clamp(int v, int lo, int hi) { return Math.Max(lo, Math.Min(hi, v)); }

        Label Row(Control parent, string title, ref int y)
        {
            parent.Controls.Add(new Label { Text = title, Left = 20, Top = y, Width = 150, Height = 24 });
            var l = new Label { Left = 170, Top = y, Width = 360, Height = 24 };
            parent.Controls.Add(l);
            y += 30;
            return l;
        }

        void StartAsync() { new Thread(() => eng.StartVpn()) { IsBackground = true }.Start(); }

        [System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)] static extern uint RegisterWindowMessage(string name);
        [System.Runtime.InteropServices.DllImport("user32.dll")] static extern bool ChangeWindowMessageFilter(uint msg, uint flag);
        [System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)] static extern IntPtr FindWindow(string cls, string title);
        IntPtr taskbar;
        int trayRetry;

        void ShowTrayIfTaskbarChanged()
        {
            IntPtr h = FindWindow("Shell_TrayWnd", null);
            if (h != taskbar) { taskbar = h; trayRetry = 20; }                       // 10 秒後
            if (trayRetry > 0 && --trayRetry == 0 && h != IntPtr.Zero) { tray.Visible = false; tray.Visible = true; }
        }

        protected override void SetVisibleCore(bool value)
        {
            if (!showAtStart && !IsHandleCreated) { CreateHandle(); value = false; }
            base.SetVisibleCore(value);
        }

        void ShowMain()
        {
            showAtStart = true;
            Show(); WindowState = FormWindowState.Normal; Activate();
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (!reallyExit && e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; Hide(); return; }
            base.OnFormClosing(e);
        }

        void ExitApp()
        {
            if (eng.Running && MessageBox.Show(this, "終了すると VPN も止まり、Starlink への直結に戻ります。終了しますか？", Program.AppTitle, MessageBoxButtons.YesNo) != DialogResult.Yes) return;
            reallyExit = true;
            ui.Stop();
            try { eng.Shutdown(); } catch { }
            tray.Visible = false;
            Application.Exit();
        }

        static string Ms(long v) { return v < 0 ? "—" : v + " ms"; }

        void RefreshUi()
        {
            long now = eng.Now;
            int loss; long rtt; int cnt;

            bool starOk = eng.StarHealthy(now), smartOk = eng.SmartHealthy(now);
            eng.Star.Get(out loss, out rtt, out cnt);
            loss = Math.Max(0, eng.StarLoss(now, 30000, 15));
            lblStar.Text = string.Format("{0}　遅延 {1}　損失 {2}%", !starOk ? "途切れている" : eng.StarWeak ? "弱い" : "つながっている", Ms(rtt), loss);
            lblStar.ForeColor = starOk && !eng.StarWeak ? Color.Black : Color.Firebrick;
            eng.Smart.Get(out loss, out rtt, out cnt);
            lblSmart.Text = string.Format("{0}　遅延 {1}　損失 {2}%", smartOk ? "つながっている" : "途切れている", Ms(rtt), loss);
            lblSmart.ForeColor = smartOk ? Color.Black : Color.Firebrick;

            if (eng.Running)
            {
                eng.Vpn.Get(out loss, out rtt, out cnt);
                string hs = eng.HandshakeAgeSec < 0 ? "確認中" : eng.HandshakeAgeSec + " 秒前";
                lblVpn.Text = string.Format("{0}　遅延 {1}　損失 {2}%　鍵の交換 {3}", eng.S.ServerHost.Replace(".nordvpn.com", ""), Ms(rtt), loss, hs);
            }
            else lblVpn.Text = eng.Busy ? "準備中…" : "止まっています";

            long b = eng.SmartBytesNow();
            lblUse.Text = string.Format("{0} 回　{1}　約 {2:N1} MB　写しの遅れ {3} ms", eng.S.SwitchCountTotal, Dur(eng.SmartMsNow()), b / 1048576.0, eng.CurrentDelayMs);

            string pathText; Color c; Icon ico;
            if (!eng.Running) { pathText = "VPN なし"; c = COff; ico = icoOff; lblPathSub.Text = "ふつうの Starlink 直結です（切り替えは VPN 中だけ）"; }
            else if (eng.Path == PathKind.Smart) { pathText = "Smart"; c = CSmart; ico = icoSmart; lblPathSub.Text = "下りは Smart から届いています（上りは両方に送っています）"; }
            else { pathText = "Starlink"; c = CStar; ico = icoStar; lblPathSub.Text = "下りは Starlink から届いています（上りは両方に送っています）"; }
            if (eng.S.Mode != "dup" && eng.Running) lblPathSub.Text = eng.S.Mode == "smart" ? "Smart だけで送っています" : "Starlink だけで送っています";
            lblPath.Text = pathText; lblPath.ForeColor = c;
            if (tray.Icon != ico) { tray.Icon = ico; Icon = ico; }
            string tip = Program.AppTitle + " - " + pathText;
            tray.Text = tip.Length > 63 ? tip.Substring(0, 63) : tip;

            // 通信速度
            double wd, wu, ed, eu, vd, vu;
            Rate(eng.S.WifiName, now, out wd, out wu);
            Rate(eng.S.EthName, now, out ed, out eu);
            Rate(Engine.TunnelName, now, out vd, out vu);
            prevRateT = now;
            lblRateWifi.Text = string.Format("↓ {0:N1} Mbps　↑ {1:N1} Mbps", wd, wu);
            lblRateEth.Text = string.Format("↓ {0:N1} Mbps　↑ {1:N1} Mbps", ed, eu);
            lblRateVpn.Text = eng.Running ? string.Format("↓ {0:N1} Mbps　↑ {1:N1} Mbps", vd, vu) : "—";
            graph.Push(wd, ed, eng.Running ? vd : 0);

            lblStatus.Text = "状態: " + eng.Status;
            btnStart.Enabled = !eng.Running && !eng.Busy;
            btnStop.Enabled = eng.Running && !eng.Busy;
        }

        void Rate(string nic, long now, out double downMbps, out double upMbps)
        {
            downMbps = 0; upMbps = 0;
            var n = Util.FindNic(nic);
            long rx = 0, tx = 0;
            if (n != null) { try { var s = n.GetIPStatistics(); rx = s.BytesReceived; tx = s.BytesSent; } catch { } }
            long[] p;
            if (prevBytes.TryGetValue(nic, out p) && prevRateT >= 0 && now > prevRateT && rx >= p[0] && tx >= p[1])
            {
                double sec = (now - prevRateT) / 1000.0;
                downMbps = (rx - p[0]) * 8 / sec / 1e6;
                upMbps = (tx - p[1]) * 8 / sec / 1e6;
            }
            prevBytes[nic] = new[] { rx, tx };
        }

        static string Dur(long ms)
        {
            long s = ms / 1000;
            if (s < 60) return s + " 秒";
            if (s < 3600) return (s / 60) + " 分 " + (s % 60) + " 秒";
            return (s / 3600) + " 時間 " + (s % 3600 / 60) + " 分";
        }

        static Icon MakeIcon(Color c)
        {
            var bmp = new Bitmap(32, 32);
            using (var g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);
                using (var br = new SolidBrush(c)) g.FillEllipse(br, 3, 3, 26, 26);
                using (var pen = new Pen(Color.White, 3f))
                {
                    g.DrawArc(pen, 9, 10, 14, 14, 200, 140);
                    g.DrawArc(pen, 13, 15, 6, 6, 200, 140);
                }
            }
            return Icon.FromHandle(bmp.GetHicon());
        }
    }
}
