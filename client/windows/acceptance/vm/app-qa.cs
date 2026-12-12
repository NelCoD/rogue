using System;
using System.Diagnostics;
using System.Drawing;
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

    // Exercise an isolated child repaint. Drawing the entire form into one bitmap
    // can mask missing background pixels because the parent was just drawn.
    static void CheckRepaint(Form form, params Button[] buttons)
    {
        using (var scene = new Bitmap(form.ClientSize.Width, form.ClientSize.Height)) {
            using (Graphics canvas = Graphics.FromImage(scene))
                typeof(Control).GetMethod("OnPaintBackground", Fields).Invoke(form,
                    new object[] { new PaintEventArgs(canvas, form.ClientRectangle) });
            foreach (var control in buttons) {
                using (var image = new Bitmap(control.Width, control.Height)) {
                    using (Graphics canvas = Graphics.FromImage(image)) {
                        canvas.Clear(Color.Magenta);
                        typeof(Control).GetMethod("OnPaint", Fields).Invoke(control,
                            new object[] { new PaintEventArgs(canvas, control.ClientRectangle) });
                    }
                    foreach (int x in new[] { 1, image.Width - 2 })
                        foreach (int y in new[] { 1, image.Height - 2 })
                            if (image.GetPixel(x, y) != scene.GetPixel(control.Left + x, control.Top + y))
                                throw new Exception("Stale background on " + control.AccessibleName);
                }
            }
        }
    }

    static async Task Exercise(Form form, string install)
    {
        Button button = Read<Button>(form, "toggle");
        ComboBox combo = Read<ComboBox>(form, "mode");
        await WaitFor(form, button, "stopped");
        var gearField = form.GetType().GetField("gear", Fields);
        Button gear = gearField == null ? null : (Button)gearField.GetValue(form);
        if (gear != null) {
            Button minimize = Read<Button>(form, "minimize");
            Button close = Read<Button>(form, "close");
            foreach (Control control in form.Controls)
                if (control.Visible && control != gear && control != button && control != minimize && control != close)
                    throw new Exception("Unexpected control on the home screen");
            if (!minimize.Visible || !close.Visible || gear.Right >= minimize.Left || minimize.Right > close.Left ||
                form.Region == null || form.Region.IsVisible(0, 0))
                throw new Exception("Window controls or rounded frame missing");
            if (!button.Visible || !gear.Visible || button.Text != "" || gear.Text != "" ||
                Read<object>(button, "State").ToString() != "Off")
                throw new Exception("Invalid idle appearance");
            CheckRepaint(form, button, gear, minimize, close);
            gear.PerformClick();
            if (!combo.Visible || button.Visible || form.AcceptButton != null)
                throw new Exception("The settings view did not replace the home screen");
            CheckRepaint(form, gear, minimize, close);
        }
        var field = form.GetType().GetField("profiles", Fields);
        ComboBox profiles = field == null ? null : (ComboBox)field.GetValue(form);
        if (profiles != null) {
            string first = profiles.Text;
            if (!profiles.Enabled || !first.Contains("rogue-server") || profiles.Items.Count != 2)
                throw new Exception("Expected valid and wrong-name profiles");
            foreach (string expected in new[] { "wrong.invalid", "rogue-server" }) {
                profiles.SelectedIndex = 1;
                typeof(ComboBox).GetMethod("OnSelectionChangeCommitted", Fields).Invoke(profiles, new object[]{ EventArgs.Empty });
                await WaitFor(form, button, "stopped");
                if (!profiles.Enabled || profiles.SelectedIndex != 0 || !profiles.Text.Contains(expected))
                    throw new Exception("Profile selection did not persist");
            }
            Console.WriteLine("GUI profiles switched");
        }
        string exception = Path.Combine(Path.GetTempPath(), "echo-check.exe");
        bool testApps = form.GetType().GetField("apps", Fields) != null;
        if (testApps) {
            File.Copy(Path.Combine(install, "echo-check.exe"), exception);
            RunChecked(Path.Combine(install, "rogue.exe"), "add-direct-app \"" + exception + "\"");
        }
        foreach (string mode in new[] { "full", "ru-direct" }) {
            if (gear != null && !combo.Visible) gear.PerformClick();
            combo.SelectedIndex = mode == "full" ? 0 : 1;
            typeof(ComboBox).GetMethod("OnSelectionChangeCommitted", Fields).Invoke(combo, new object[]{ EventArgs.Empty });
            if (gear != null) gear.PerformClick();
            Console.WriteLine("GUI connecting " + mode);
            button.PerformClick();
            if (gear != null && Read<object>(button, "State").ToString() != "Waiting")
                throw new Exception("Missing connection feedback");
            object active = await WaitFor(form, button, "connected");
            if (gear != null && Read<object>(button, "State").ToString() != "On")
                throw new Exception("Connected appearance missing");
            if (gear != null) CheckRepaint(form, gear, button);
            if (profiles != null && (profiles.Enabled || Read<Button>(form, "addProfile").Enabled))
                throw new Exception("Profile editing enabled while connected");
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
            if (testApps) {
                // Same basename, target and ports. Only the copy in %TEMP% must
                // reach the echo service through the physical router's NAT.
                RunChecked(exception, "10.246.3.10 10.246.3.4");
                Console.WriteLine("GUI app exclusion verified " + mode);
            }
            button.PerformClick();
            object off = await WaitFor(form, button, "stopped");
            if (gear != null && Read<object>(button, "State").ToString() != "Off")
                throw new Exception("The home screen did not return to idle");
            if (Read<int>(off, "BlockCount") != 0 || !combo.Enabled)
                throw new Exception("WFP or GUI did not reset");
            Console.WriteLine("GUI " + mode + " connected 4/4, echo verified, stopped 0/4");
        }
        if (testApps) {
            RunChecked(Path.Combine(install, "rogue.exe"), "remove-direct-app \"" + exception + "\"");
            File.Delete(exception);
        }
    }

    static void RunChecked(string exe, string arguments)
    {
        using (var p = Process.Start(new ProcessStartInfo(exe, arguments) {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true })) {
            if (!p.WaitForExit(50000)) throw new Exception("Timeout running " + Path.GetFileName(exe));
            if (p.ExitCode != 0) throw new Exception(Path.GetFileName(exe) + " failed: " + p.StandardError.ReadToEnd());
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
