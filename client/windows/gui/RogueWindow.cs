using System;
using System.Diagnostics;
using System.Drawing;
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

internal sealed partial class RogueWindow : Form
{
    private readonly string cli;
    private readonly string profile;
    private readonly string preference;
    private readonly ComboBox profiles = new ComboBox();
    private readonly Button addProfile = new Button();
    private readonly System.Collections.Generic.List<string> profileIds = new System.Collections.Generic.List<string>();
    private DateTime? profileStamp;
    private DateTime? appsStamp;
    private readonly ListBox apps = new ListBox { HorizontalScrollbar = true, IntegralHeight = false };
    private readonly Button running = new Button { Text = "Из запущенных…" };
    private readonly Button browse = new Button { Text = "Выбрать EXE…" };
    private readonly Button removeApp = new Button { Text = "Удалить" };
    private readonly ComboBox mode = new ComboBox();
    private int preferredMode;
    private readonly Label heading = new Label();
    private readonly Label detail = new Label();
    private readonly PowerButton toggle = new PowerButton();
    private readonly WindowButton gear = new WindowButton(WindowGlyph.Settings, "Настройки");
    private readonly WindowButton minimize = new WindowButton(WindowGlyph.Minimize, "Свернуть");
    private readonly WindowButton close = new WindowButton(WindowGlyph.Close, "Закрыть окно");
    private readonly Panel settings = new Panel();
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
        InitializeAppearance();
        running.Click += async delegate { await ChangeAppAsync(running); };
        browse.Click += async delegate { await ChangeAppAsync(browse); };
        removeApp.Click += async delegate { await ChangeAppAsync(removeApp); };
        apps.SelectedIndexChanged += delegate { removeApp.Enabled = browse.Enabled && apps.SelectedIndex >= 0; };
        profiles.AccessibleName = "Профиль VPN";
        profiles.DropDownStyle = ComboBoxStyle.DropDownList;
        profiles.DropDownWidth = Px(420);
        profiles.Enabled = false;
        profiles.SelectionChangeCommitted += async delegate {
            int index = profiles.SelectedIndex;
            if (index > 0 && index < profileIds.Count)
                await ChangeProfileAsync(profileIds[index]);
        };
        addProfile.Text = "Добавить…";
        addProfile.Enabled = false;
        addProfile.Click += async delegate { await ChangeProfileAsync(null); };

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
        toggle.Enabled = false;
        toggle.Click += async delegate { await UpdateAsync(true); };
        gear.Click += delegate { ShowSettings(!settings.Visible); };
        AcceptButton = toggle;

        Shown += async delegate { await UpdateAsync(false); };
        timer.Tick += async delegate { await UpdateAsync(false); };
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
                StandardErrorEncoding = Encoding.UTF8, StandardOutputEncoding = Encoding.UTF8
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
        if (IsDisposed) return;
        DateTime appTime = File.GetLastWriteTimeUtc(Path.Combine(Path.GetDirectoryName(profile), "direct-apps.json"));
        if (appsStamp != appTime) {
            try {
                string paths = await RunCli("direct-apps");
                if (IsDisposed) return;
                apps.Items.Clear();
                apps.Items.AddRange(paths.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries));
                appsStamp = appTime;
            } catch (Exception ex) { lastError = ex.Message; }
        }
        DateTime stamp = File.GetLastWriteTimeUtc(profile);
        if (profileStamp == stamp) return;
        string listing;
        try { listing = await RunCli("profiles"); }
        catch (Exception ex) {
            // A damaged profile must never prevent an explicit disconnect.
            if (!status.CanDisconnect) throw;
            lastError = ex.Message;
            return;
        }
        if (IsDisposed) return;
        string[] lines = listing.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
        profiles.BeginUpdate();
        try {
            profiles.Items.Clear();
            profileIds.Clear();
            foreach (string line in lines) {
                if (!Regex.IsMatch(line, @"^[a-f0-9]{64}\t.+$"))
                    throw new InvalidDataException("Некорректный список профилей.");
                string label = line.Substring(65);
                foreach (string other in lines)
                    if (other != line && other.EndsWith("\t" + label, StringComparison.Ordinal)) {
                        label = line.Substring(0, 8) + " · " + label;
                        break;
                    }
                profileIds.Add(line.Substring(0, 64));
                profiles.Items.Add(label);
            }
            if (lines.Length == 0) profiles.Items.Add("Нет сохранённых профилей");
            profiles.SelectedIndex = 0;
            profileStamp = stamp;
        } finally { profiles.EndUpdate(); }
    }

    private async Task<bool> ImportProfileAsync()
    {
        using (var picker = new OpenFileDialog {
            Title = "Выберите профиль Rogue VPN", Filter = "Профиль VPN (*.json)|*.json",
            CheckFileExists = true, RestoreDirectory = true
        }) {
            if (picker.ShowDialog(this) != DialogResult.OK) return false;
            heading.Text = "Импорт профиля…";
            await RunCli("import \"" + picker.FileName + "\"");
            profileStamp = null;
            return true;
        }
    }

    private async Task ChangeProfileAsync(string id)
    {
        if (IsDisposed || actionPending || status == null || status.CanDisconnect || worker != null) return;
        actionPending = true;
        EnableAppEditing(false);
        toggle.Enabled = mode.Enabled = profiles.Enabled = addProfile.Enabled = false;
        await commands.WaitAsync();
        try {
            if (IsDisposed) return;
            timer.Stop();
            lastError = null;
            await RefreshStatus();
            if (!IsDisposed && !status.CanDisconnect && worker == null) {
                if (id == null) await ImportProfileAsync();
                else await RunCli("select-profile " + id);
            }
        } catch (Exception ex) {
            lastError = "Не удалось выбрать профиль. " + ex.Message;
        } finally {
            profileStamp = null;
            actionPending = false;
            commands.Release();
        }
        if (!IsDisposed) await UpdateAsync(false);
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

        if (profileIds.Count == 0 && !await ImportProfileAsync()) return;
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
            EnableAppEditing(false);
            toggle.Enabled = false;
            SetLight(Light.Waiting);
            mode.Enabled = profiles.Enabled = addProfile.Enabled = false;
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
                EnableAppEditing(false);
                mode.Enabled = profiles.Enabled = addProfile.Enabled = false;
                detail.Text = File.Exists(cli) ? ex.Message : "Установите консольный клиент Rogue VPN.";
                toggle.Enabled = false;
                UpdateAppearance(Light.Off, true);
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
        addProfile.Enabled = mode.Enabled && worker == null;
        EnableAppEditing(addProfile.Enabled && appsStamp.HasValue);
        profiles.Enabled = addProfile.Enabled && profileIds.Count > 1;
        mode.Visible = status.Mode != "split";
        mode.SelectedIndex = status.Mode == "ru-direct" ? 1 : status.Mode == "full" ? 0 : preferredMode;
        toggle.AccessibleName = status.CanDisconnect ? "Выключить VPN" : "Включить VPN";
        Light light = Light.Waiting;
        switch (pending ? "starting" : status.Phase)
        {
            case "incomplete":
                light = Light.Off;
                heading.Text = "Проверьте защиту";
                detail.Text = "Фильтры WFP: " + status.BlockCount + "/4. Нажмите кнопку питания и подключитесь заново.";
                break;
            case "stopped":
                light = Light.Off;
                heading.Text = status.HasFilters ? "Трафик заблокирован" : "VPN выключен";
                detail.Text = status.HasFilters ? "Нажмите кнопку питания, чтобы снять фильтры VPN." :
                    profileIds.Count == 0 ? "Нажмите «Добавить…» и выберите файл профиля .json." :
                    preferredMode == 1 ? "Российские IP через провайдера. Остальной IPv4 и системный DNS через VPN." :
                    "Полный туннель для IPv4. Внешний IPv6 будет заблокирован.";
                break;
            case "connected":
                light = Light.On;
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
                detail.Text = lastError + " Для снятия блокировки нажмите кнопку питания.";
            else
                detail.Text = lastError;
        }
        else if (apps.Items.Count > 0 && status.Mode != "split" &&
                 (status.Phase == "connected" || (status.Phase == "stopped" && !status.HasFilters))) {
            detail.Text += " Приложений в исключениях: " + apps.Items.Count + ".";
        }
        UpdateAppearance(light, !String.IsNullOrEmpty(lastError) || status.Phase == "incomplete" ||
                         (status.Phase == "stopped" && status.HasFilters));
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
