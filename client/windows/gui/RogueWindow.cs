using System;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Windows.Forms;

internal sealed class VpnStatus
{
    private static readonly Regex Format = new Regex(
        @"^(?:(stopped|starting)|(split|full|ru-direct) (initializing|starting|connected|retrying|incomplete) pid=\d+); persistent WFP block filters installed=([0-4])/4$");

    public readonly string Mode;
    public readonly string Phase;
    public readonly int BlockCount;
    public bool HasFilters { get { return BlockCount > 0; } }
    public bool CanDisconnect { get { return Phase != "stopped" || HasFilters; } }

    public VpnStatus(string output)
    {
        Match match = Format.Match(output.Trim());
        if (!match.Success)
            throw new InvalidDataException("Клиент вернул неизвестное состояние.");
        Mode = match.Groups[2].Value;
        Phase = match.Groups[1].Success ? match.Groups[1].Value : match.Groups[3].Value;
        BlockCount = Int32.Parse(match.Groups[4].Value);
        bool armed = Phase == "connected" || Phase == "retrying" || (Phase == "starting" && Mode != "");
        if ((Phase == "stopped" && HasFilters && BlockCount != 4) ||
            (armed && BlockCount != (Mode == "split" ? 0 : 4)))
            Phase = "incomplete";
    }
}

internal sealed class RogueWindow : Form
{
    private readonly string cli;
    private readonly string profile;
    private readonly string preference;
    private readonly ComboBox mode = new ComboBox();
    private int preferredMode;
    private readonly Label heading = new Label();
    private readonly Label detail = new Label();
    private readonly Button toggle = new Button();
    private readonly Timer timer = new Timer { Interval = 3000 };
    private VpnStatus status;
    private Task<string> worker;
    private string lastError;
    private readonly System.Threading.SemaphoreSlim commands = new System.Threading.SemaphoreSlim(1, 1);
    private bool actionPending;

    internal RogueWindow(string installDir)
    {
        cli = Path.Combine(installDir, "rogue.exe");
        profile = Path.Combine(installDir, "state", "profile.dpapi");
        preference = Path.Combine(installDir, "state", "gui-mode");
        Text = "Rogue VPN";
        ShowIcon = false;
        StartPosition = FormStartPosition.CenterScreen;
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        BackColor = Color.FromArgb(248, 250, 249);
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(380, 274);

        heading.SetBounds(26, 24, 328, 45);
        heading.Font = new Font("Segoe UI", 21, FontStyle.Bold);
        heading.ForeColor = Color.FromArgb(26, 43, 41);
        heading.Text = "Проверка состояния…";
        detail.SetBounds(28, 79, 324, 58);
        detail.Font = new Font("Segoe UI", 10);
        detail.ForeColor = Color.FromArgb(70, 88, 85);
        detail.AutoEllipsis = true;

        mode.SetBounds(28, 146, 324, 32);
        mode.Font = new Font("Segoe UI", 11);
        mode.AccessibleName = "Режим подключения";
        mode.DropDownStyle = ComboBoxStyle.DropDownList;
        mode.Items.AddRange(new object[] { "Весь трафик через VPN", "Россия напрямую" });
        mode.Enabled = false;
        try { preferredMode = File.Exists(preference) && File.ReadAllText(preference) == "ru-direct" ? 1 : 0; }
        catch (IOException) { preferredMode = 0; }
        catch (UnauthorizedAccessException) { preferredMode = 0; }
        mode.SelectedIndex = preferredMode;
        mode.SelectionChangeCommitted += delegate {
            try {
                File.WriteAllText(preference, mode.SelectedIndex == 1 ? "ru-direct" : "full");
                preferredMode = mode.SelectedIndex;
                lastError = null;
            } catch (Exception ex) {
                lastError = "Не удалось сохранить режим. " + ex.Message;
            }
            RenderStatus();
        };
        toggle.SetBounds(28, 203, 324, 45);
        toggle.Font = new Font("Segoe UI", 11, FontStyle.Bold);
        toggle.FlatStyle = FlatStyle.Flat;
        toggle.FlatAppearance.BorderSize = 0;
        toggle.BackColor = Color.FromArgb(18, 99, 85);
        toggle.ForeColor = Color.White;
        toggle.Image = PowerSymbol();
        toggle.TextImageRelation = TextImageRelation.ImageBeforeText;
        toggle.Text = "Включить";
        toggle.Enabled = false;
        toggle.Click += async delegate { await UpdateAsync(true); };
        Controls.AddRange(new Control[] { heading, detail, mode, toggle });
        AcceptButton = toggle;

        Shown += async delegate { await UpdateAsync(false); };
        timer.Tick += async delegate { await UpdateAsync(false); };
        FormClosed += delegate { timer.Dispose(); };
    }

    private static Image PowerSymbol()
    {
        Bitmap icon = new Bitmap(24, 20);
        using (Graphics canvas = Graphics.FromImage(icon))
        using (Pen pen = new Pen(Color.White, 2))
        {
            canvas.SmoothingMode = SmoothingMode.AntiAlias;
            pen.StartCap = pen.EndCap = LineCap.Round;
            canvas.DrawArc(pen, 2, 3, 14, 14, -52, 284);
            canvas.DrawLine(pen, 9, 2, 9, 9);
        }
        return icon;
    }

    private async Task<string> RunCli(string arguments, TaskCompletionSource<bool> started = null)
    {
        // The CLI uses a fail-fast lock for every control command, including status.
        // This error is returned before the requested action has started.
        for (int attempt = 0; ; attempt++)
        {
            try { return await RunOnce(arguments, started); }
            catch (InvalidOperationException ex)
            {
                if (attempt >= 3 || !ex.Message.StartsWith("another control command or inaccessible state:", StringComparison.Ordinal))
                    throw;
            }
            await Task.Delay(150);
        }
    }

    private Task<string> RunOnce(string arguments, TaskCompletionSource<bool> started)
    {
        return Task.Run(delegate
        {
            var start = new ProcessStartInfo(cli, arguments) {
                WorkingDirectory = Path.GetDirectoryName(cli),
                UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true,
                StandardErrorEncoding = Encoding.UTF8
            };
            using (var process = new Process { StartInfo = start })
            {
                // A reconnecting worker can run for days. Keep only the latest diagnostic.
                string error = null;
                process.ErrorDataReceived += delegate(object sender, DataReceivedEventArgs e) {
                    if (!String.IsNullOrWhiteSpace(e.Data)) error = e.Data;
                };
                if (started != null)
                {
                    process.OutputDataReceived += delegate(object sender, DataReceivedEventArgs e) {
                        if (e.Data != null) started.TrySetResult(true);
                    };
                }
                process.Start();
                process.BeginErrorReadLine();
                string output = "";
                if (started == null) output = process.StandardOutput.ReadToEnd();
                else process.BeginOutputReadLine();
                process.WaitForExit();
                if (process.ExitCode != 0)
                    throw new InvalidOperationException(error ?? "Команда VPN завершилась с ошибкой.");
                return output;
            }
        });
    }

    private async Task RefreshStatus()
    {
        if (worker != null && worker.IsCompleted)
        {
            try { await worker; }
            catch (Exception ex)
            {
                lastError = ex.Message.StartsWith("incompatible gateway:", StringComparison.Ordinal)
                    ? "Несовместимый шлюз. Нужен Rogue с HTTP/2 flows v1."
                    : ex.Message;
            }
            worker = null;
        }
        status = new VpnStatus(await RunCli("status"));
    }

    private async Task ToggleAsync()
    {
        lastError = null;
        if (status.CanDisconnect)
        {
            heading.Text = "Отключение…";
            detail.Text = "";
            await RunCli("disconnect");
            if (worker != null) await worker;
            return;
        }

        if (!File.Exists(profile))
        {
            using (var picker = new OpenFileDialog {
                Title = "Выберите профиль Rogue VPN", Filter = "Профиль VPN (*.json)|*.json",
                CheckFileExists = true, RestoreDirectory = true
            })
            {
                if (picker.ShowDialog(this) != DialogResult.OK) return;
                heading.Text = "Импорт профиля…";
                await RunCli("import \"" + picker.FileName + "\"");
            }
        }
        if (IsDisposed) return;
        heading.Text = "Подключение…";
        detail.Text = "Устанавливаем соединение со шлюзом.";
        var started = new TaskCompletionSource<bool>();
        worker = RunCli(preferredMode == 1 ? "connect ru-direct" : "connect full", started);
        // The first status line means connect holds the lock. A status query
        // issued before that line could win the lock and prevent startup.
        await Task.WhenAny(worker, started.Task);
    }

    private async Task UpdateAsync(bool pressed)
    {
        if (IsDisposed || (pressed && actionPending)) return;
        VpnStatus previous = status;
        if (pressed)
        {
            actionPending = true;
            toggle.Enabled = false;
            mode.Enabled = false;
            await commands.WaitAsync();
        }
        else if (!commands.Wait(0)) return;

        try
        {
            if (IsDisposed) return;
            timer.Stop();
            if (pressed) toggle.Enabled = false;
            await RefreshStatus();
            if (pressed && !IsDisposed && previous != null &&
                previous.CanDisconnect == status.CanDisconnect && (status.CanDisconnect || worker == null))
            {
                try { await ToggleAsync(); }
                catch (Exception ex) { lastError = ex.Message; }
                if (!IsDisposed) await RefreshStatus();
            }
            if (!IsDisposed) RenderStatus();
        }
        catch (Exception ex)
        {
            status = null;
            if (!IsDisposed)
            {
                heading.Text = "Состояние неизвестно";
                mode.Enabled = false;
                detail.Text = File.Exists(cli) ? ex.Message : "Установите консольный клиент Rogue VPN.";
                toggle.Enabled = false;
            }
        }
        finally
        {
            if (pressed) actionPending = false;
            commands.Release();
            if (!IsDisposed) timer.Start();
        }
    }

    private void RenderStatus()
    {
        bool pending = status.Phase == "stopped" && worker != null && !status.HasFilters;
        toggle.Enabled = !pending;
        mode.Enabled = !pending && !status.CanDisconnect;
        mode.Visible = status.Mode != "split";
        mode.SelectedIndex = status.Mode == "ru-direct" ? 1 : status.Mode == "full" ? 0 : preferredMode;
        toggle.Text = status.CanDisconnect ? "Выключить" : "Включить";
        switch (pending ? "starting" : status.Phase)
        {
            case "incomplete":
                heading.Text = "Проверьте защиту";
                detail.Text = "Фильтры WFP: " + status.BlockCount + "/4. Нажмите «Выключить» и подключитесь заново.";
                break;
            case "stopped":
                heading.Text = status.HasFilters ? "Трафик заблокирован" : "VPN выключен";
                detail.Text = status.HasFilters ? "Нажмите «Выключить», чтобы снять фильтры VPN." :
                    preferredMode == 1 ? "Российские IP через провайдера. Остальной IPv4 и системный DNS через VPN." :
                    File.Exists(profile) ? "Полный туннель для IPv4. Внешний IPv6 будет заблокирован." :
                    "При первом включении выберите файл профиля (.json).";
                break;
            case "connected":
                heading.Text = "VPN включён";
                detail.Text = status.Mode == "split" ? "В туннеле только подсеть из профиля." :
                    status.Mode == "ru-direct" ? "Российские IP через провайдера. Остальной IPv4 и системный DNS через VPN." :
                    "Активен полный туннель.";
                break;
            case "retrying":
                heading.Text = "Переподключение…";
                detail.Text = "Связь со шлюзом прервана. Клиент повторяет попытку.";
                break;
            default:
                heading.Text = "Подключение…";
                detail.Text = "Устанавливаем соединение со шлюзом.";
                break;
        }
        if (!String.IsNullOrEmpty(lastError) && status.Phase != "incomplete")
        {
            if (status.HasFilters && status.Phase == "stopped")
                detail.Text = lastError + " Для снятия блокировки нажмите «Выключить».";
            else
                detail.Text = lastError;
        }
    }

    [STAThread]
    private static void Main()
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        string installDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "RogueVPN");
        Application.Run(new RogueWindow(installDir));
    }
}
