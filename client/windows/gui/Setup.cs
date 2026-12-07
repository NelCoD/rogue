using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("Установка Rogue VPN")]
[assembly: AssemblyProduct("Rogue VPN")]
[assembly: AssemblyVersion("0.3.0.0")]

internal static class Setup
{
    private static readonly string Programs = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
    private static readonly string Dest = Path.Combine(Programs, "RogueVPN");
    private static readonly string App = Path.Combine(Dest, "RogueVPN.exe");
    private const string Registration = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\RogueVPN";

    private static void CheckPath(string path)
    {
        if ((File.Exists(path) || Directory.Exists(path)) &&
            (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Обнаружена ссылка вместо файла или папки: " + path);
    }

    private static void Extract(string stage)
    {
        using (Stream data = Assembly.GetExecutingAssembly().GetManifestResourceStream("files.zip"))
        using (var sha = SHA256.Create()) {
            string hash = BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "");
            if (!String.Equals(hash, Payload.Hash, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Установщик повреждён.");
            data.Position = 0;
            using (var zip = new ZipArchive(data, ZipArchiveMode.Read)) {
                foreach (var entry in zip.Entries) {
                    string path = Path.GetFullPath(Path.Combine(stage, entry.FullName));
                    if (!path.StartsWith(stage + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidDataException();
                    Directory.CreateDirectory(Path.GetDirectoryName(path));
                    using (Stream input = entry.Open())
                    using (Stream output = File.Open(path, FileMode.CreateNew, FileAccess.Write))
                        input.CopyTo(output);
                }
            }
        }
    }

    private static void Register()
    {
        string shell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        string remove = "\"" + shell + "\" -NoProfile -ExecutionPolicy Bypass -File \"" +
            Path.Combine(Dest, "setup.ps1") + "\" Remove -ConfirmRemoval";
        using (RegistryKey key = Registry.LocalMachine.CreateSubKey(Registration)) {
            key.SetValue("DisplayName", "Rogue VPN");
            key.SetValue("DisplayIcon", App);
            key.SetValue("InstallLocation", Dest);
            key.SetValue("Publisher", "Rogue VPN");
            key.SetValue("UninstallString", remove);
            key.SetValue("NoModify", 1, RegistryValueKind.DWord);
            key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
        }
    }

    private static void Install()
    {
        foreach (string name in new[] { "RogueVPN", "rogue", "echo-check" })
            if (Process.GetProcessesByName(name).Length > 0)
                throw new IOException("Сначала выключите VPN и закройте окно Rogue VPN и утилиту echo-check.");
        CheckPath(Dest);
        CheckPath(Path.Combine(Dest, "licenses"));
        if (Directory.Exists(Dest) && !File.Exists(Path.Combine(Dest, "rogue.exe")) &&
            Directory.GetFileSystemEntries(Dest).Length > 0)
            throw new IOException("Папка установки уже занята: " + Dest);
        string stage = Path.Combine(Programs, "RogueVPN-setup-" + Guid.NewGuid().ToString("N"));
        string files = Path.Combine(stage, "files");
        Directory.CreateDirectory(files);
        var undo = new Stack<Action>();
        bool clean = true;
        try {
            Extract(files);
            string link = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "Rogue VPN.lnk");
            string stagedLink = Path.Combine(stage, "Rogue VPN.lnk");
            dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell", true));
            dynamic shortcut = shell.CreateShortcut(stagedLink);
            shortcut.TargetPath = App;
            shortcut.WorkingDirectory = Dest;
            shortcut.Save();
            foreach (string source in Directory.GetFiles(files, "*", SearchOption.AllDirectories)) {
                string target = Path.Combine(Dest, source.Substring(files.Length + 1));
                Directory.CreateDirectory(Path.GetDirectoryName(target));
                Replace(source, target, stage, undo);
            }
            Replace(stagedLink, link, stage, undo);
            Register();
        } catch {
            while (undo.Count != 0) {
                try { undo.Pop()(); }
                catch { clean = false; }
            }
            if (!clean) throw new IOException("Восстановление не завершено. Резервные файлы: " + stage);
            throw;
        } finally {
            if (clean) {
                try { Directory.Delete(stage, true); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }

    private static void Replace(string source, string target, string stage, Stack<Action> undo)
    {
        CheckPath(target);
        if (File.Exists(target)) {
            string backup = Path.Combine(stage, Guid.NewGuid().ToString("N"));
            File.Replace(source, target, backup);
            undo.Push(delegate { File.Replace(backup, target, null); });
        } else {
            File.Move(source, target);
            undo.Push(delegate { File.Delete(target); });
        }
    }

    [STAThread]
    private static int Main(string[] args)
    {
        bool quiet = args.Length == 1 && args[0] == "--quiet";
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        try {
            using (var gate = new System.Threading.Mutex(false, @"Local\RogueVPNSetup")) {
                if (!gate.WaitOne(0)) throw new IOException("Установка уже запущена.");
                if (quiet) { Install(); return 0; }
                bool upgrade = File.Exists(Path.Combine(Dest, "rogue.exe"));
                using (var form = new Form {
                    Text = "Установка Rogue VPN", ShowIcon = false, StartPosition = FormStartPosition.CenterScreen,
                    FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false, MinimizeBox = false,
                    AutoScaleDimensions = new SizeF(96,96), AutoScaleMode = AutoScaleMode.Dpi,
                    ClientSize = new Size(432,252), BackColor = Color.FromArgb(248,250,249),
                    Font = new Font("Segoe UI", 10)
                }) {
                    var title = new Label { Text = "Rogue VPN", Font = new Font("Segoe UI", 22, FontStyle.Bold),
                        ForeColor = Color.FromArgb(26,43,41) };
                    title.SetBounds(24,18,380,50);
                    var info = new Label { ForeColor = Color.FromArgb(55,78,73),
                        Text = (upgrade ? "Профили и журналы сохранятся." : "После установки добавьте профиль в окне VPN.") +
                            "\r\n\r\nПапка установки\r\n" + Dest };
                    info.SetBounds(28,78,380,98);
                    var button = new Button { Text = upgrade ? "Обновить и открыть" : "Установить и открыть",
                        ForeColor = Color.White, BackColor = Color.FromArgb(18,99,85), FlatStyle = FlatStyle.Flat,
                        Font = new Font("Segoe UI", 11, FontStyle.Bold), DialogResult = DialogResult.OK };
                    button.FlatAppearance.BorderSize = 0;
                    button.SetBounds(28,182,376,44);
                    form.Controls.AddRange(new Control[] {title, info, button});
                    form.AcceptButton = button;
                    if (form.ShowDialog() != DialogResult.OK) return 0;
                }
                Install();
                Process.Start(new ProcessStartInfo(App) { UseShellExecute = true, WorkingDirectory = Dest });
                return 0;
            }
        } catch (Exception ex) {
            if (!quiet) MessageBox.Show(ex.Message, "Rogue VPN", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }
}
