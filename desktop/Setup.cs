// ETIS-Setup.exe and Uninstall.exe (compiled with /define:UNINSTALL). Per user, no administrator rights.
// Silent use: ETIS-Setup.exe /S /DIR=C:\folder [/NOSHORTCUTS]    Uninstall.exe /S [/KEEPDATA]
using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

static class Setup
{
    const string Version = "1.0.0";
    const string Marker = "etis-install.txt";
    const string UninstallKey = "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\ETIS";
    // Replaced on every update. Everything else in the folder (.env, var, data\external) belongs to the user and stays.
    static readonly string[] Program = { "runtime", "backend", "etis-frontend", "scripts", "ml", "evaluation", "browser-extension", "data\\scripts" };
    static bool Arabic = System.Globalization.CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "ar";
    static string T(string en, string ar) { return Arabic ? ar : en; }
    [DllImport("user32.dll")] static extern bool SetProcessDPIAware();

    static bool Running()
    {
        Mutex mutex;
        if (!Mutex.TryOpenExisting("Local\\ETIS-Desktop", out mutex)) return false;
        mutex.Dispose(); return true;
    }

    static string StartMenu { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "ETIS.lnk"); } }
    static string Desktop { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "ETIS.lnk"); } }

    [STAThread]
    static int Main(string[] args)
    {
        SetProcessDPIAware(); Application.EnableVisualStyles();
        bool silent = args.Contains("/S");
        try
        {
#if UNINSTALL
            return Uninstall(args, silent);
#else
            string folder = args.Where(a => a.StartsWith("/DIR=")).Select(a => a.Substring(5)).FirstOrDefault()
                ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs\\ETIS");
            if (silent) { if (Running()) return 2; Install(folder, !args.Contains("/NOSHORTCUTS"), delegate { }); return 0; }
            Application.Run(new SetupForm(folder)); return SetupForm.Installed ? 0 : 1;
#endif
        }
        catch (Exception error)
        {
            if (silent) Console.Error.WriteLine(error.Message); else MessageBox.Show(error.Message, "ETIS", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }

#if !UNINSTALL
    class SetupForm : Form
    {
        public static bool Installed;
        public SetupForm(string folder)
        {
            Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            Text = T("Install ETIS", "تثبيت ETIS"); Font = new Font("Segoe UI", 10f); ClientSize = new Size(480, 300);
            FormBorderStyle = FormBorderStyle.FixedDialog; MaximizeBox = false; StartPosition = FormStartPosition.CenterScreen;
            RightToLeft = Arabic ? RightToLeft.Yes : RightToLeft.No; BackColor = Color.FromArgb(245, 237, 220); AutoScaleMode = AutoScaleMode.Dpi;
            var header = new Label { Text = "ETIS", Dock = DockStyle.Top, Height = 64, TextAlign = ContentAlignment.MiddleCenter,
                Font = new Font("Segoe UI Semibold", 20f), BackColor = Color.FromArgb(14, 26, 58), ForeColor = Color.FromArgb(231, 190, 92) };
            var text = new Label { Text = T("ETIS checks suspicious messages and links on this PC, in Arabic and English. Messages stay on this PC.\n\nIt installs for your account only and needs about 450 MB.",
                "ETIS يفحص الرسائل والروابط المشبوهة على الجهاز ده، بالعربي والإنجليزي. الرسائل تفضل على جهازك.\n\nيتثبّت لحسابك فقط ويحتاج حوالي 450 ميجابايت.") };
            text.SetBounds(24, 78, 432, 104);
            var place = new Label { Text = folder, ForeColor = Color.DimGray, RightToLeft = RightToLeft.No, AutoEllipsis = true }; place.SetBounds(24, 184, 432, 24);
            var bar = new ProgressBar { Maximum = 100 }; bar.SetBounds(24, 212, 432, 20);
            var go = new Button { Text = T("Install", "تثبيت") }; go.SetBounds(24, 244, 432, 42);
            go.Click += delegate {
                if (Installed) { Process.Start(new ProcessStartInfo(Path.Combine(folder, "ETIS.exe")) { WorkingDirectory = folder }); Close(); return; }
                if (Running()) { MessageBox.Show(this, T("ETIS is open. Use Quit in ETIS, then press Install again.", "ETIS مفتوح. اختار «إنهاء» في ETIS وبعدها اضغط تثبيت تاني."), "ETIS"); return; }
                go.Enabled = false;
                var progress = new Progress<int>(delegate(int value) { bar.Value = value; });
                Task.Run(delegate { Install(folder, true, ((IProgress<int>)progress).Report); }).ContinueWith(delegate(Task task) {
                    go.Enabled = true;
                    if (task.IsFaulted) { MessageBox.Show(this, task.Exception.InnerException.Message, "ETIS", MessageBoxButtons.OK, MessageBoxIcon.Error); return; }
                    Installed = true; bar.Value = 100; text.Text = T("ETIS is installed.", "تم تثبيت ETIS."); go.Text = T("Open ETIS", "افتح ETIS");
                }, TaskScheduler.FromCurrentSynchronizationContext());
            };
            Controls.AddRange(new Control[] { header, text, place, bar, go });
        }
    }

    static void Install(string folder, bool register, Action<int> report)
    {
        folder = Path.GetFullPath(folder).TrimEnd('\\');
        bool update = File.Exists(Path.Combine(folder, Marker));
        if (!update && Directory.Exists(folder) && Directory.EnumerateFileSystemEntries(folder).Any())
            throw new InvalidOperationException(T("The folder already holds other files: ", "المجلد فيه ملفات أخرى: ") + folder);
        Directory.CreateDirectory(folder);
        File.WriteAllText(Path.Combine(folder, Marker), Version);
        if (update) foreach (string name in Program) { string old = Path.Combine(folder, name); if (Directory.Exists(old)) Directory.Delete(old, true); }
        using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload.zip"))
        using (var zip = new ZipArchive(stream, ZipArchiveMode.Read))
        {
            int done = 0, shown = -1;
            foreach (var entry in zip.Entries)
            {
                string target = Path.GetFullPath(Path.Combine(folder, entry.FullName));
                if (!target.StartsWith(folder + "\\", StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException(entry.FullName);
                if (entry.FullName.EndsWith("/")) { Directory.CreateDirectory(target); continue; }
                Directory.CreateDirectory(Path.GetDirectoryName(target));
                entry.ExtractToFile(target, true);
                int percent = ++done * 99 / zip.Entries.Count; if (percent != shown) report(shown = percent);
            }
        }
        if (!register) return;
        string exe = Path.Combine(folder, "ETIS.exe");
        Shortcut(StartMenu, exe, folder); Shortcut(Desktop, exe, folder);
        using (var key = Registry.CurrentUser.CreateSubKey(UninstallKey))
        {
            key.SetValue("DisplayName", "ETIS"); key.SetValue("DisplayVersion", Version); key.SetValue("Publisher", "ETIS team");
            key.SetValue("DisplayIcon", exe); key.SetValue("InstallLocation", folder);
            key.SetValue("UninstallString", "\"" + Path.Combine(folder, "Uninstall.exe") + "\"");
            key.SetValue("NoModify", 1); key.SetValue("NoRepair", 1); key.SetValue("EstimatedSize", 350 * 1024);
        }
    }

    static void Shortcut(string file, string exe, string folder)
    {
        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
        dynamic link = shell.CreateShortcut(file);
        link.TargetPath = exe; link.WorkingDirectory = folder; link.Description = "ETIS"; link.Save();
    }
#else
    static int Uninstall(string[] args, bool silent)
    {
        string self = Application.ExecutablePath;
        string given = args.Where(a => a.StartsWith("/FROM=")).Select(a => a.Substring(6)).FirstOrDefault();
        if (given == null)
        {
            // A running program cannot delete itself, so a copy in the temporary folder does the work.
            string home = Path.GetDirectoryName(self);
            bool keep = args.Contains("/KEEPDATA");
            if (!File.Exists(Path.Combine(home, Marker))) throw new InvalidOperationException(T("This is not an ETIS folder.", "ده مش مجلد ETIS."));
            if (Running()) { if (!silent) MessageBox.Show(T("ETIS is open. Use Quit in ETIS first.", "ETIS مفتوح. اختار «إنهاء» في ETIS الأول."), "ETIS"); return 2; }
            if (!silent)
            {
                var answer = MessageBox.Show(T("Remove ETIS from this PC?\n\nYes: also delete your scan history and settings. This cannot be undone.\nNo: keep them for a later installation.",
                    "إزالة ETIS من الجهاز؟\n\nنعم: يتمسح كمان سجل الفحص والإعدادات ولا يمكن استرجاعهم.\nلا: نحتفظ بهم لتثبيت لاحق."), "ETIS", MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question, MessageBoxDefaultButton.Button3);
                if (answer == DialogResult.Cancel) return 1;
                keep = answer == DialogResult.No;
            }
            string copy = Path.Combine(Path.GetTempPath(), "ETIS-Uninstall-" + Guid.NewGuid().ToString("N") + ".exe");
            File.Copy(self, copy);
            var child = Process.Start(new ProcessStartInfo(copy, "/FROM=\"" + home + "\"" + (silent ? " /S" : "") + (keep ? " /KEEPDATA" : "")) { UseShellExecute = false, WorkingDirectory = Path.GetTempPath() });
            return child == null ? 1 : 0;
        }
        given = given.TrimEnd('\\');
        if (!File.Exists(Path.Combine(given, Marker))) return 1;
        for (int i = 0; i < 20; i++) try { File.Delete(Path.Combine(given, "Uninstall.exe")); break; } catch (UnauthorizedAccessException) { Thread.Sleep(250); }
        if (args.Contains("/KEEPDATA"))
        {
            foreach (string name in Program) { string old = Path.Combine(given, name); if (Directory.Exists(old)) Directory.Delete(old, true); }
            foreach (string name in new[] { "ETIS.exe" }) File.Delete(Path.Combine(given, name));
        }
        else Directory.Delete(given, true);
        using (var key = Registry.CurrentUser.OpenSubKey(UninstallKey))
            if (key != null && given.Equals(key.GetValue("InstallLocation") as string, StringComparison.OrdinalIgnoreCase))
            {
                key.Close(); Registry.CurrentUser.DeleteSubKeyTree(UninstallKey, false);
                File.Delete(StartMenu); File.Delete(Desktop);
            }
        if (!args.Contains("/S")) MessageBox.Show(T("ETIS was removed.", "تمت إزالة ETIS."), "ETIS");
        Process.Start(new ProcessStartInfo("cmd.exe", "/c ping -n 3 127.0.0.1 >nul & del \"" + self + "\"") { CreateNoWindow = true, UseShellExecute = false });
        return 0;
    }
#endif
}
