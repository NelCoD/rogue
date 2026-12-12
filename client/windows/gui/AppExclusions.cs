using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

internal sealed partial class RogueWindow
{
    private void EnableAppEditing(bool enabled)
    {
        running.Enabled = browse.Enabled = enabled;
        removeApp.Enabled = enabled && apps.SelectedIndex >= 0;
    }

    private static string[] RunningExecutables()
    {
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (Process process in Process.GetProcesses()) {
            using (process) {
                try {
                    var module = process.MainModule;
                    if (module == null) continue;
                    string path = module.FileName;
                    if (String.Equals(Path.GetExtension(path), ".exe", StringComparison.OrdinalIgnoreCase))
                        paths.Add(path);
                } catch (Win32Exception) { } // Windows protects some system processes.
                  catch (InvalidOperationException) { } // The process has already exited.
            }
        }
        return paths.OrderBy(p => Path.GetFileName(p), StringComparer.OrdinalIgnoreCase)
                    .ThenBy(p => p, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    private string PickRunning(string[] paths)
    {
        using (var dialog = new Form { Text = "Запущенные приложения", MinimizeBox = false,
            MaximizeBox = false, ShowInTaskbar = false, StartPosition = FormStartPosition.CenterParent,
            Font = Font, ClientSize = new Size(Px(580), Px(360)) }) {
            var list = new ListView { View = View.Details, FullRowSelect = true, MultiSelect = false,
                HideSelection = false, Dock = DockStyle.Fill, AccessibleName = "Запущенные приложения" };
            list.Columns.Add("Приложение", Px(165));
            list.Columns.Add("Путь к EXE", Px(390));
            foreach (string path in paths)
                list.Items.Add(new ListViewItem(new[] { Path.GetFileName(path), path }));
            var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true,
                FlowDirection = FlowDirection.RightToLeft };
            var cancel = new Button { Text = "Отмена", AutoSize = true, DialogResult = DialogResult.Cancel };
            var select = new Button { Text = "Добавить", AutoSize = true, Enabled = false, DialogResult = DialogResult.OK };
            list.SelectedIndexChanged += delegate { select.Enabled = list.SelectedItems.Count == 1; };
            list.DoubleClick += delegate { if (select.Enabled) dialog.DialogResult = DialogResult.OK; };
            buttons.Controls.AddRange(new Control[] { cancel, select });
            dialog.Controls.Add(list);
            dialog.Controls.Add(buttons);
            dialog.AcceptButton = select;
            dialog.CancelButton = cancel;
            return dialog.ShowDialog(this) == DialogResult.OK && list.SelectedItems.Count == 1
                ? list.SelectedItems[0].SubItems[1].Text : null;
        }
    }

    private async Task ChangeAppAsync(Button action)
    {
        if (actionPending || !action.Enabled || worker != null || status == null || status.CanDisconnect) return;
        actionPending = true;
        EnableAppEditing(false);
        toggle.Enabled = mode.Enabled = profiles.Enabled = addProfile.Enabled = false;
        await commands.WaitAsync();
        try {
            if (IsDisposed) return;
            lastError = null;
            string path = null;
            if (action == running) {
                string[] paths = await Task.Run((Func<string[]>)RunningExecutables);
                if (!IsDisposed) path = PickRunning(paths);
            } else if (action == browse) {
                using (var picker = new OpenFileDialog { Title = "Выберите приложение",
                    Filter = "Приложения (*.exe)|*.exe", CheckFileExists = true, RestoreDirectory = true }) {
                    if (picker.ShowDialog(this) == DialogResult.OK) path = picker.FileName;
                }
            } else {
                path = apps.SelectedItem as string;
            }
            if (path != null) {
                await RunCli((action == removeApp ? "remove-direct-app " : "add-direct-app ") + "\"" + path + "\"");
                appsStamp = null;
            }
        } catch (Exception ex) { lastError = "Не удалось изменить исключения. " + ex.Message; }
        finally {
            actionPending = false;
            commands.Release();
        }
        if (!IsDisposed) await UpdateAsync(false);
    }
}
