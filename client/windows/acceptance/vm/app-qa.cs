using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Threading.Tasks;
using System.Windows.Forms;

public static class WindowTest
{
    const BindingFlags Fields = BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Instance;

    static T Read<T>(object instance, string name)
    {
        return (T)instance.GetType().GetField(name, Fields).GetValue(instance);
    }

    static async Task<object> WaitFor(Form form, Button button, string phase)
    {
        var timer = Stopwatch.StartNew();
        while (timer.Elapsed < TimeSpan.FromSeconds(30)) {
            await Task.Delay(50);
            object status = Read<object>(form, "status");
            if (button.Enabled && status != null && Read<string>(status, "Phase") == phase)
                return status;
        }
        throw new Exception("GUI timeout waiting for " + phase + ". " + Read<Label>(form, "detail").Text);
    }

    static async Task Exercise(Form form, string install)
    {
        Button button = Read<Button>(form, "toggle");
        ComboBox combo = Read<ComboBox>(form, "mode");
        await WaitFor(form, button, "stopped");
        foreach (string mode in new[] { "full", "ru-direct" }) {
            combo.SelectedIndex = mode == "full" ? 0 : 1;
            typeof(ComboBox).GetMethod("OnSelectionChangeCommitted", Fields).Invoke(combo, new object[]{ EventArgs.Empty });
            Console.WriteLine("GUI connecting " + mode);
            button.PerformClick();
            object active = await WaitFor(form, button, "connected");
            if (Read<string>(active, "Mode") != mode || Read<int>(active, "BlockCount") != 4 || combo.Enabled)
                throw new Exception("Incorrect active GUI mode or WFP count for " + mode);
            Console.WriteLine("GUI verifying echo " + mode);
            var info = new ProcessStartInfo(Path.Combine(install, "echo-check.exe"), "10.246.3.10 10.246.3.2") {
                UseShellExecute = false, CreateNoWindow = true
            };
            using (Process echo = Process.Start(info)) {
                if (!echo.WaitForExit(50000) || echo.ExitCode != 0)
                    throw new Exception("VPN echo failed for " + mode);
            }
            button.PerformClick();
            object off = await WaitFor(form, button, "stopped");
            if (Read<int>(off, "BlockCount") != 0 || !combo.Enabled)
                throw new Exception("WFP or GUI did not reset");
            Console.WriteLine("GUI " + mode + " connected 4/4, echo verified, stopped 0/4");
        }
    }

    [STAThread]
    public static int Main()
    {
        if (Environment.MachineName != "ROGUE-QA") return 2;
        string install = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "RogueVPN");
        try {
            Run(install);
            return 0;
        } catch (Exception error) {
            Console.WriteLine(error.ToString());
            return 1;
        }
    }

    static void Run(string install)
    {
        Assembly app = Assembly.LoadFrom(Path.Combine(install, "RogueVPN.exe"));
        Type status = app.GetType("VpnStatus", true);
        foreach (string mode in new[] { "full", "ru-direct", "split" }) {
            for (int n = 0; n <= 4; n++) {
                string line = mode + " connected pid=42; persistent WFP block filters installed=" + n + "/4";
                object sample = Activator.CreateInstance(status, line);
                bool expected = n == (mode == "split" ? 0 : 4);
                if ((Read<string>(sample, "Phase") == "connected") != expected ||
                    Read<int>(sample, "BlockCount") != n || !(bool)status.GetProperty("CanDisconnect").GetValue(sample))
                    throw new Exception("Wrong GUI status for " + line);
            }
        }
        Console.WriteLine("GUI checked all 15 mode/filter combinations");
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.ThrowException);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Type window = app.GetType("RogueWindow", true);
        Exception failure = null;
        using (Form form = (Form)Activator.CreateInstance(window, Fields, null, new object[]{install}, null)) {
            form.Shown += async delegate {
                try { await Exercise(form, install); }
                catch (Exception e) { failure = e; }
                finally { form.Close(); }
            };
            Application.Run(form);
        }
        if (failure != null) throw new Exception("Window check failed", failure);
    }
}
