// ETIS.exe: starts the local services, opens the console and manages phone access (docs/design/apps-v1.md).
// Built by desktop/build.py with the C# compiler that is part of Windows (C# 5, .NET Framework 4.8).
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

static class Program
{
    public const string MutexName = "Local\\ETIS-Desktop";
    [DllImport("user32.dll")] static extern bool SetProcessDPIAware();

    [STAThread]
    static int Main(string[] args)
    {
        SetProcessDPIAware();
        // --self-test: start the services, check them, start and check the phone gateway, stop. Used by the build.
        if (args.Contains("--self-test")) return SelfTest();
        bool first;
        using (var mutex = new Mutex(true, MutexName, out first))
        {
            if (!first) { Services.OpenConsole(); return 0; }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm(args.Contains("--background")));
            return 0;
        }
    }

    static int SelfTest()
    {
        var log = new StringBuilder();
        int code = 1;
        using (var services = new Services())
        {
            try
            {
                services.Start(false);
                log.AppendLine("services ready");
                var pairing = services.StartPhones("127.0.0.1");
                log.AppendLine("phone gateway ready " + pairing.Address + " " + pairing.Code);
                string hold = Environment.GetEnvironmentVariable("ETIS_SELF_TEST_HOLD");
                File.WriteAllText(Path.Combine(services.Var, "self-test.txt"), log.ToString());
                if (hold != null) Thread.Sleep(int.Parse(hold) * 1000);
                code = 0;
            }
            catch (Exception error) { log.AppendLine("failed: " + error.Message); }
            File.WriteAllText(Path.Combine(services.Var, "self-test.txt"), log.ToString());
        }
        return code;
    }
}

class Pairing { public string Address; public string Code; }

/// <summary>Owns every child process. A job object ends them all when ETIS.exe ends, even after a crash.</summary>
class Services : IDisposable
{
    public const int PhonePort = 8443;
    public const string ConsoleUrl = "http://127.0.0.1:5173/scan";
    // No 0, 1, I, O: a person types this code.
    const string Alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    public readonly string Root = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');
    public string Var { get { return Path.Combine(Root, "var"); } }
    string PhoneFolder { get { return Path.Combine(Var, "phone"); } }
    string Python { get { return Path.Combine(Root, "runtime\\python\\python.exe"); } }
    string Node { get { return Path.Combine(Root, "runtime\\node\\node.exe"); } }
    readonly IntPtr job = Job.Create();
    readonly List<Process> running = new List<Process>();
    Process gateway;

    public Services() { Directory.CreateDirectory(Var); }

    public Process Run(string exe, string arguments, string folder, string log, IDictionary<string, string> extra)
    {
        var info = new ProcessStartInfo(exe, arguments) { WorkingDirectory = folder, UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true, StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8 };
        foreach (string name in info.EnvironmentVariables.Keys.Cast<string>().ToArray())
            // A Python or ETIS setting left on the PC must not change the packaged app.
            if (name.StartsWith("PYTHON", StringComparison.OrdinalIgnoreCase) || name.StartsWith("ETIS_", StringComparison.OrdinalIgnoreCase)
                || name.StartsWith("NODE_", StringComparison.OrdinalIgnoreCase) || name.Equals("DATABASE_URL", StringComparison.OrdinalIgnoreCase)
                || name.Equals("PORT", StringComparison.OrdinalIgnoreCase))
                info.EnvironmentVariables.Remove(name);
        info.EnvironmentVariables["PYTHONNOUSERSITE"] = "1";
        info.EnvironmentVariables["PYTHONUTF8"] = "1";
        info.EnvironmentVariables["PYTHONDONTWRITEBYTECODE"] = "1";
        if (extra != null) foreach (var pair in extra) info.EnvironmentVariables[pair.Key] = pair.Value;
        var process = Process.Start(info);
        Job.Add(job, process);
        string file = Path.Combine(Var, log + ".log");
        try { File.WriteAllText(file, ""); } catch (IOException) { }
        var gate = new object();
        DataReceivedEventHandler write = delegate(object s, DataReceivedEventArgs e) {
            if (e.Data == null) return;
            lock (gate) try { File.AppendAllText(file, e.Data + Environment.NewLine); } catch (IOException) { }
        };
        process.OutputDataReceived += write; process.ErrorDataReceived += write;
        process.BeginOutputReadLine(); process.BeginErrorReadLine();
        return process;
    }

    public int RunToEnd(string arguments, string log)
    {
        using (var process = Run(Python, arguments, Root, log, null)) { process.WaitForExit(); return process.ExitCode; }
    }

    public void Start(bool feeds)
    {
        foreach (int port in new[] { 8000, 5173 })
            if (IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(e => e.Port == port))
                throw new InvalidOperationException(Texts.Get("portBusy", port));
        if (RunToEnd("scripts\\initialize.py", "initialize") != 0) throw new InvalidOperationException(Texts.Get("initFailed"));
        running.Add(Run(Python, "-m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000 --no-access-log", Root, "backend", null));
        running.Add(Run(Node, "server.mjs", Path.Combine(Root, "etis-frontend"), "web", null));
        if (feeds) running.Add(Run(Python, "data\\scripts\\manage_intelligence.py --watch", Root, "worker", null));
        for (int attempt = 0; attempt < 240; attempt++)
        {
            if (running[0].HasExited || running[1].HasExited) break;
            if (Answers("http://127.0.0.1:8000/health/live") && Answers(ConsoleUrl)) return;
            Thread.Sleep(250);
        }
        throw new InvalidOperationException(Texts.Get("startFailed"));
    }

    public bool Healthy { get { return running.Count >= 2 && !running[0].HasExited && !running[1].HasExited; } }
    public bool PhonesOn { get { return gateway != null && !gateway.HasExited; } }

    static bool Answers(string url)
    {
        try
        {
            var request = (HttpWebRequest)WebRequest.Create(url); request.Timeout = 1500; request.Proxy = null;
            using (var response = (HttpWebResponse)request.GetResponse()) return response.StatusCode == HttpStatusCode.OK;
        }
        catch (WebException) { return false; }
    }

    public static void OpenConsole()
    {
        // Edge app mode gives ETIS its own window; any other browser works too.
        foreach (string folder in new[] { Environment.GetEnvironmentVariable("ProgramFiles(x86)"), Environment.GetEnvironmentVariable("ProgramFiles") })
        {
            if (folder == null) continue;
            string edge = Path.Combine(folder, "Microsoft\\Edge\\Application\\msedge.exe");
            if (File.Exists(edge)) { Process.Start(new ProcessStartInfo(edge, "--app=" + ConsoleUrl) { UseShellExecute = false }); return; }
        }
        Process.Start(new ProcessStartInfo(ConsoleUrl) { UseShellExecute = true });
    }

    public static string[] LanAddresses()
    {
        return NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            // An adapter with a gateway is the real network; virtual machine adapters have none.
            .OrderByDescending(n => n.GetIPProperties().GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any)))
            .SelectMany(n => n.GetIPProperties().UnicastAddresses).Select(a => a.Address)
            .Where(a => a.AddressFamily == AddressFamily.InterNetwork && IsPrivate(a)).Select(a => a.ToString()).Distinct().ToArray();
    }

    static bool IsPrivate(IPAddress address)
    {
        byte[] b = address.GetAddressBytes();
        return b[0] == 10 || (b[0] == 192 && b[1] == 168) || (b[0] == 172 && b[1] >= 16 && b[1] <= 31);
    }

    public Pairing StartPhones(string address)
    {
        StopPhones();
        Directory.CreateDirectory(PhoneFolder);
        string pfx = Path.Combine(PhoneFolder, "server.pfx"), passFile = Path.Combine(PhoneFolder, "server.pass");
        if (!File.Exists(pfx) || !File.Exists(passFile))
        {
            File.WriteAllText(passFile, Hex(RandomBytes(32)));
            File.WriteAllBytes(pfx, CreateCertificate(File.ReadAllText(passFile)));
            File.Delete(Path.Combine(PhoneFolder, "phones.json")); // phones pinned the old certificate
        }
        string pass = File.ReadAllText(passFile);
        byte[] fingerprint;
        using (var certificate = new X509Certificate2(pfx, pass, X509KeyStorageFlags.EphemeralKeySet)) fingerprint = Sha256(certificate.RawData);

        string secret = Encode(RandomBytes(5), 8);
        long expires = (long)(DateTime.UtcNow.AddMinutes(10) - new DateTime(1970, 1, 1)).TotalMilliseconds;
        File.WriteAllText(Path.Combine(PhoneFolder, "pairing.json"), "{\"sha256\":\"" + Hex(Sha256(Encoding.ASCII.GetBytes(secret))) + "\",\"expires\":" + expires + "}");

        gateway = Run(Node, "phone-gateway.mjs", Path.Combine(Root, "etis-frontend"), "phone", new Dictionary<string, string> {
            { "ETIS_PHONE_FOLDER", PhoneFolder }, { "ETIS_PHONE_HOST", address }, { "ETIS_PHONE_PORT", PhonePort.ToString() }, { "ETIS_PHONE_PASS", pass } });
        for (int attempt = 0; attempt < 40; attempt++)
        {
            if (gateway.HasExited) break;
            try { using (var client = new TcpClient()) { client.Connect(address, PhonePort); } string code = Encode(fingerprint, 12) + secret;
                return new Pairing { Address = address + ":" + PhonePort, Code = string.Join("-", Enumerable.Range(0, 5).Select(i => code.Substring(i * 4, 4))) }; }
            catch (SocketException) { Thread.Sleep(250); }
        }
        StopPhones();
        throw new InvalidOperationException(Texts.Get("phoneFailed"));
    }

    public void StopPhones()
    {
        if (gateway != null && !gateway.HasExited) { gateway.Kill(); gateway.WaitForExit(3000); }
        gateway = null;
        if (Directory.Exists(PhoneFolder)) File.Delete(Path.Combine(PhoneFolder, "pairing.json"));
    }

    public void ForgetPhones() { if (Directory.Exists(PhoneFolder)) File.Delete(Path.Combine(PhoneFolder, "phones.json")); }

    static byte[] CreateCertificate(string password)
    {
        using (var key = new RSACng(3072))
        {
            var request = new CertificateRequest("CN=ETIS on this PC", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
            using (var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5)))
                return certificate.Export(X509ContentType.Pfx, password);
        }
    }

    // 5 bits per character, most significant bit first. The phone apps use the same alphabet and order.
    static string Encode(byte[] data, int characters)
    {
        var text = new StringBuilder();
        for (int i = 0; i < characters; i++)
        {
            int value = 0;
            for (int bit = i * 5; bit < i * 5 + 5; bit++) value = value << 1 | (data[bit / 8] >> (7 - bit % 8) & 1);
            text.Append(Alphabet[value]);
        }
        return text.ToString();
    }
    static byte[] RandomBytes(int count) { var b = new byte[count]; using (var r = RandomNumberGenerator.Create()) r.GetBytes(b); return b; }
    static byte[] Sha256(byte[] data) { using (var h = SHA256.Create()) return h.ComputeHash(data); }
    static string Hex(byte[] data) { return BitConverter.ToString(data).Replace("-", "").ToLowerInvariant(); }

    public void Dispose()
    {
        try { StopPhones(); } catch (Exception) { }
        foreach (var process in running) try { if (!process.HasExited) { process.Kill(); process.WaitForExit(3000); } } catch (Exception) { }
        running.Clear();
        Job.Close(job);
    }
}

static class Job
{
    [StructLayout(LayoutKind.Sequential)] struct Basic { public long PerProcess, PerJob; public uint Flags; public UIntPtr Min, Max; public uint Active; public UIntPtr Affinity; public uint Priority, Scheduling; }
    [StructLayout(LayoutKind.Sequential)] struct Io { public ulong A, B, C, D, E, F; }
    [StructLayout(LayoutKind.Sequential)] struct Extended { public Basic Basic; public Io Io; public UIntPtr A, B, C, D; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern IntPtr CreateJobObject(IntPtr security, string name);
    [DllImport("kernel32.dll")] static extern bool SetInformationJobObject(IntPtr job, int kind, ref Extended info, uint length);
    [DllImport("kernel32.dll")] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    public static IntPtr Create()
    {
        IntPtr job = CreateJobObject(IntPtr.Zero, null);
        var info = new Extended(); info.Basic.Flags = 0x2000; // KILL_ON_JOB_CLOSE
        SetInformationJobObject(job, 9, ref info, (uint)Marshal.SizeOf(typeof(Extended)));
        return job;
    }
    public static void Add(IntPtr job, Process process) { try { AssignProcessToJobObject(job, process.Handle); } catch (InvalidOperationException) { } }
    public static void Close(IntPtr job) { CloseHandle(job); }
}

class MainForm : Form
{
    readonly Services services = new Services();
    readonly NotifyIcon tray = new NotifyIcon();
    readonly Label status = new Label();
    readonly Button open = new Button(), phones = new Button(), scan = new Button(), data = new Button(), language = new Button(), quit = new Button();
    readonly bool background;
    string statusKey = "starting";
    bool ready, busy, quitting;

    public MainForm(bool background)
    {
        this.background = background;
        Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        Font = new Font("Segoe UI", 10f);
        BackColor = Color.FromArgb(245, 237, 220);
        FormBorderStyle = FormBorderStyle.FixedSingle; MaximizeBox = false; StartPosition = FormStartPosition.CenterScreen;
        AutoScaleMode = AutoScaleMode.Dpi; ClientSize = new Size(420, 392);
        var header = new Label { Text = "ETIS", Dock = DockStyle.Top, Height = 64, TextAlign = ContentAlignment.MiddleCenter,
            Font = new Font("Segoe UI Semibold", 20f), BackColor = Color.FromArgb(14, 26, 58), ForeColor = Color.FromArgb(231, 190, 92) };
        status.SetBounds(20, 74, 380, 44); status.TextAlign = ContentAlignment.MiddleCenter;
        int y = 124;
        foreach (var button in new[] { open, phones, scan, data })
        {
            button.SetBounds(40, y, 340, 44); y += 52; Style(button, button == open);
        }
        language.SetBounds(40, 338, 164, 38); quit.SetBounds(216, 338, 164, 38); Style(language, false); Style(quit, false);
        Controls.AddRange(new Control[] { header, status, open, phones, scan, data, language, quit });

        open.Click += delegate { Services.OpenConsole(); };
        phones.Click += delegate { using (var form = new PhoneForm(services)) form.ShowDialog(this); };
        scan.Click += ScanFolder;
        data.Click += DownloadData;
        language.Click += delegate { Texts.Arabic = !Texts.Arabic; Translate(); };
        quit.Click += delegate { quitting = true; Close(); };

        tray.Icon = Icon; tray.Visible = true;
        tray.DoubleClick += delegate { ShowWindow(); };
        Translate(); Refresh(false);
        Shown += delegate { if (background) Hide(); StartServices(); };
        var watch = new System.Windows.Forms.Timer { Interval = 5000, Enabled = true };
        watch.Tick += delegate { if (ready && !services.Healthy) { ready = false; statusKey = "stopped"; Refresh(false); } };
    }

    static void Style(Button button, bool main)
    {
        button.FlatStyle = FlatStyle.Flat; button.FlatAppearance.BorderColor = Color.FromArgb(14, 26, 58);
        button.BackColor = main ? Color.FromArgb(27, 47, 120) : Color.White; button.ForeColor = main ? Color.White : Color.FromArgb(14, 26, 58);
    }

    void ShowWindow() { Show(); WindowState = FormWindowState.Normal; Activate(); }

    void Translate()
    {
        Text = "ETIS";
        RightToLeft = Texts.Arabic ? RightToLeft.Yes : RightToLeft.No;
        open.Text = Texts.Get("open"); phones.Text = Texts.Get("phones"); scan.Text = Texts.Get("scan"); data.Text = Texts.Get("data");
        language.Text = Texts.Arabic ? "English" : "العربية"; quit.Text = Texts.Get("quit");
        status.Text = Texts.Get(statusKey);
        tray.Text = "ETIS";
        tray.ContextMenuStrip = new ContextMenuStrip();
        tray.ContextMenuStrip.Items.Add(Texts.Get("open"), null, delegate { if (ready) Services.OpenConsole(); else ShowWindow(); });
        tray.ContextMenuStrip.Items.Add(Texts.Get("window"), null, delegate { ShowWindow(); });
        tray.ContextMenuStrip.Items.Add(Texts.Get("quit"), null, delegate { quitting = true; Close(); });
    }

    void Refresh(bool isReady)
    {
        ready = isReady || (ready && isReady);
        status.Text = Texts.Get(statusKey);
        open.Enabled = phones.Enabled = isReady;
        open.BackColor = isReady ? Color.FromArgb(27, 47, 120) : Color.FromArgb(214, 208, 192); // grey text stays readable while disabled
        scan.Enabled = data.Enabled = isReady && !busy;
    }

    void StartServices()
    {
        Task.Run(delegate { services.Start(!Environment.GetCommandLineArgs().Contains("--no-feeds")); }).ContinueWith(delegate(Task task) {
            if (task.IsFaulted)
            {
                statusKey = "stopped"; Refresh(false); ShowWindow();
                MessageBox.Show(this, task.Exception.InnerException.Message, "ETIS", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            statusKey = "running"; Refresh(true);
            if (!background) Services.OpenConsole();
        }, TaskScheduler.FromCurrentSynchronizationContext());
    }

    void Work(string runningKey, string doneKey, string failedKey, Func<bool> action)
    {
        busy = true; statusKey = runningKey; Refresh(true);
        Task.Run(action).ContinueWith(delegate(Task<bool> task) {
            busy = false;
            bool good = !task.IsFaulted && task.Result;
            statusKey = "running"; Refresh(services.Healthy);
            MessageBox.Show(this, Texts.Get(good ? doneKey : failedKey), "ETIS", MessageBoxButtons.OK, good ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }, TaskScheduler.FromCurrentSynchronizationContext());
    }

    void DownloadData(object sender, EventArgs e)
    {
        if (MessageBox.Show(this, Texts.Get("dataAsk"), "ETIS", MessageBoxButtons.OKCancel, MessageBoxIcon.Question) != DialogResult.OK) return;
        Work("dataBusy", "dataDone", "dataFailed", delegate {
            bool good = true;
            foreach (string name in new[] { "fetch_attack", "fetch_yara", "fetch_sigma" })
                good &= services.RunToEnd("data\\scripts\\" + name + ".py", name) == 0;
            return good && services.RunToEnd("scripts\\initialize.py", "initialize") == 0;
        });
    }

    void ScanFolder(object sender, EventArgs e)
    {
        if (!Directory.Exists(Path.Combine(services.Root, "data\\external\\yara")))
        { MessageBox.Show(this, Texts.Get("scanNeedsData"), "ETIS", MessageBoxButtons.OK, MessageBoxIcon.Information); return; }
        using (var picker = new FolderBrowserDialog { Description = Texts.Get("scanPick"), ShowNewFolderButton = false })
        {
            if (picker.ShowDialog(this) != DialogResult.OK) return;
            string folder = picker.SelectedPath.TrimEnd('\\'); if (folder.EndsWith(":")) folder += "\\.";
            Work("scanBusy", "scanDone", "scanFailed", delegate { return services.RunToEnd("data\\scripts\\scan_files.py --recursive --path \"" + folder + "\"", "scan") == 0; });
        }
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        // The X button keeps ETIS running beside the clock; only Quit or Windows shutting down ends it.
        if (!quitting && e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true; Hide();
            tray.ShowBalloonTip(3000, "ETIS", Texts.Get("stillRunning"), ToolTipIcon.Info);
            return;
        }
        tray.Visible = false; services.Dispose();
        base.OnFormClosing(e);
    }
}

class PhoneForm : Form
{
    readonly Services services;
    readonly ComboBox address = new ComboBox();
    readonly TextBox code = new TextBox();
    readonly Label note = new Label();
    readonly Button start = new Button(), stop = new Button(), forget = new Button();

    public PhoneForm(Services services)
    {
        this.services = services;
        Text = Texts.Get("phones"); Font = new Font("Segoe UI", 10f); FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false; StartPosition = FormStartPosition.CenterParent; ClientSize = new Size(460, 372);
        RightToLeft = Texts.Arabic ? RightToLeft.Yes : RightToLeft.No; AutoScaleMode = AutoScaleMode.Dpi;
        var help = new Label { Text = Texts.Get("phoneHelp") }; help.SetBounds(20, 14, 420, 96);
        address.SetBounds(20, 116, 420, 30); address.DropDownStyle = ComboBoxStyle.DropDownList; address.RightToLeft = RightToLeft.No;
        address.Items.AddRange(Services.LanAddresses()); if (address.Items.Count > 0) address.SelectedIndex = 0;
        start.SetBounds(20, 156, 420, 40); start.Text = Texts.Get("phoneStart"); start.Enabled = address.Items.Count > 0;
        code.SetBounds(20, 208, 420, 62); code.Multiline = true; code.ReadOnly = true; code.TextAlign = HorizontalAlignment.Center;
        code.Font = new Font("Consolas", 14f, FontStyle.Bold); code.RightToLeft = RightToLeft.No;
        note.SetBounds(20, 274, 420, 42); note.Text = Texts.Get(address.Items.Count == 0 ? "phoneNoNetwork" : services.PhonesOn ? "phoneOn" : "phoneOff");
        stop.SetBounds(20, 322, 204, 36); stop.Text = Texts.Get("phoneStop"); forget.SetBounds(236, 322, 204, 36); forget.Text = Texts.Get("phoneForget");
        Controls.AddRange(new Control[] { help, address, start, code, note, stop, forget });
        start.Click += delegate {
            string chosen = (string)address.SelectedItem; start.Enabled = false; note.Text = Texts.Get("phoneStarting");
            Task.Run(() => services.StartPhones(chosen)).ContinueWith(delegate(Task<Pairing> task) {
                if (IsDisposed) return;
                start.Enabled = true;
                if (task.IsFaulted) { note.Text = task.Exception.InnerException.Message; return; }
                code.Text = task.Result.Address + Environment.NewLine + task.Result.Code; note.Text = Texts.Get("phoneReady");
            }, TaskScheduler.FromCurrentSynchronizationContext());
        };
        stop.Click += delegate { services.StopPhones(); code.Clear(); note.Text = Texts.Get("phoneOff"); };
        forget.Click += delegate { services.ForgetPhones(); note.Text = Texts.Get("phoneForgot"); };
    }
}

static class Texts
{
    public static bool Arabic = System.Globalization.CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "ar";
    static readonly Dictionary<string, string[]> All = new Dictionary<string, string[]> {
        { "open", new[] { "Open ETIS", "افتح ETIS" } },
        { "window", new[] { "Show this window", "أظهر النافذة" } },
        { "phones", new[] { "Connect a phone", "وصّل موبايل" } },
        { "scan", new[] { "Scan a folder for malware signs", "افحص مجلد بحثًا عن علامات برامج ضارة" } },
        { "data", new[] { "Download detection data", "نزّل بيانات الكشف" } },
        { "quit", new[] { "Quit", "إنهاء" } },
        { "starting", new[] { "Starting. The first start can take a minute.", "جارٍ التشغيل. أول مرة ممكن تاخد دقيقة." } },
        { "running", new[] { "ETIS is running on this PC.", "ETIS شغّال على الجهاز ده." } },
        { "stopped", new[] { "ETIS is not running. Quit and open it again.", "ETIS متوقف. اقفله وافتحه تاني." } },
        { "stillRunning", new[] { "ETIS is still running here. Use Quit to stop it.", "ETIS لسه شغّال هنا. استخدم «إنهاء» لإيقافه." } },
        { "portBusy", new[] { "Port {0} is already in use. Another copy of ETIS may be running. Stop it, then open ETIS again.", "المنفذ {0} مستخدم. ممكن تكون نسخة تانية من ETIS شغّالة. أوقفها وافتح ETIS تاني." } },
        { "initFailed", new[] { "ETIS could not prepare its database. Details are in var\\initialize.log in the ETIS folder.", "تعذّر تجهيز قاعدة البيانات. التفاصيل في var\\initialize.log داخل مجلد ETIS." } },
        { "startFailed", new[] { "ETIS did not start. Details are in the var folder: backend.log and web.log.", "ETIS لم يبدأ. التفاصيل في مجلد var: ملفات backend.log وweb.log." } },
        { "dataAsk", new[] { "ETIS will download about 70 MB of public detection data (MITRE ATT&CK, YARA rules, Sigma rules) from GitHub and check every file. No message, link or file of yours is sent. Continue?", "هينزّل ETIS حوالي 70 ميجابايت من بيانات كشف عامة (MITRE ATT&CK وقواعد YARA وSigma) من GitHub ويتحقق من كل ملف. لن تُرسل أي رسالة أو رابط أو ملف يخصك. نكمل؟" } },
        { "dataBusy", new[] { "Downloading detection data. This can take some minutes.", "جارٍ تنزيل بيانات الكشف. ممكن ياخد دقايق." } },
        { "dataDone", new[] { "The detection data is installed and checked.", "تم تثبيت بيانات الكشف والتحقق منها." } },
        { "dataFailed", new[] { "Some data could not be downloaded or checked. Check your internet connection and try again. Details are in the var folder.", "تعذّر تنزيل بعض البيانات أو التحقق منها. راجع الإنترنت وحاول تاني. التفاصيل في مجلد var." } },
        { "scanNeedsData", new[] { "Use \"Download detection data\" first. File scans need the YARA rules.", "استخدم «نزّل بيانات الكشف» الأول. فحص الملفات محتاج قواعد YARA." } },
        { "scanPick", new[] { "Choose a folder. ETIS reads its program files and changes nothing.", "اختار مجلد. ETIS يقرأ ملفات البرامج فقط ولا يغيّر أي شيء." } },
        { "scanBusy", new[] { "Scanning the folder. ETIS changes nothing in it.", "جارٍ فحص المجلد. ETIS لا يغيّر فيه أي شيء." } },
        { "scanDone", new[] { "The scan is finished. See it under File scans in ETIS.", "انتهى الفحص. النتيجة في صفحة «فحص الملفات»." } },
        { "scanFailed", new[] { "The scan did not finish. Details are in var\\scan.log in the ETIS folder.", "الفحص لم يكتمل. التفاصيل في var\\scan.log داخل مجلد ETIS." } },
        { "phoneHelp", new[] { "The phone and this PC must be on the same Wi-Fi. If Windows asks about network access, allow private networks only. In the ETIS phone app, type the address and code shown here. The code works once, for 10 minutes.", "لازم الموبايل والجهاز على نفس الواي فاي. لو ويندوز سأل عن الشبكة، اسمح بالشبكات الخاصة فقط. في تطبيق ETIS على الموبايل اكتب العنوان والكود الظاهرين هنا. الكود يعمل مرة واحدة ولمدة 10 دقايق." } },
        { "phoneStart", new[] { "Turn on phone access and show a code", "شغّل اتصال الموبايل واعرض كود" } },
        { "phoneStarting", new[] { "Starting phone access.", "جارٍ تشغيل اتصال الموبايل." } },
        { "phoneReady", new[] { "Type both lines in the phone app. You can close this window; phone access stays on.", "اكتب السطرين في تطبيق الموبايل. ممكن تقفل النافذة، والاتصال هيفضل شغّال." } },
        { "phoneOn", new[] { "Phone access is on. Paired phones can check messages.", "اتصال الموبايل شغّال. الموبايلات المقترنة تقدر تفحص الرسائل." } },
        { "phoneOff", new[] { "Phone access is off.", "اتصال الموبايل متوقف." } },
        { "phoneStop", new[] { "Turn off phone access", "أوقف اتصال الموبايل" } },
        { "phoneForget", new[] { "Disconnect all phones", "افصل كل الموبايلات" } },
        { "phoneForgot", new[] { "All phones are disconnected. Each one needs a new code.", "تم فصل كل الموبايلات. كل واحد محتاج كود جديد." } },
        { "phoneNoNetwork", new[] { "This PC is not on a private network. Connect it to Wi-Fi first.", "الجهاز مش على شبكة خاصة. وصّله بالواي فاي الأول." } },
        { "phoneFailed", new[] { "Phone access could not start. Port 8443 may be in use. Details are in var\\phone.log.", "تعذّر تشغيل اتصال الموبايل. ممكن المنفذ 8443 مستخدم. التفاصيل في var\\phone.log." } },
    };
    public static string Get(string key, params object[] values) { return string.Format(All[key][Arabic ? 1 : 0], values); }
}
