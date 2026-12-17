using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;
using Microsoft.Win32;

namespace BettyAdmin;

internal static class Program
{
    [STAThread]
    static int Main(string[] args)
    {
        ApplicationConfiguration.Initialize();
        if (args is ["--self-test"]) return SelfTest.Run();
        using var mutex = new Mutex(true, @"Local\BettyAdmin-v1", out bool first);
        if (!first) { MessageBox.Show("Окно Betty Admin уже открыто.", "Betty Admin"); return 0; }
        Directory.CreateDirectory(Profile.Folder);
        Application.Run(new AdminForm());
        return 0;
    }
}

internal sealed class AdminForm : Form
{
    const string Page = "https://betty-admin.invalid/";
    readonly TextBox password = new() {
        UseSystemPasswordChar = true, AccessibleName = "Пароль root от Cloudrix",
        BackColor = Color.FromArgb(58,54,75), ForeColor = Color.White, BorderStyle = BorderStyle.FixedSingle,
        Font = new Font("Segoe UI", 13), PlaceholderText = "Пароль root от Cloudrix", TabIndex = 0 };
    readonly Button next = new() {
        FlatStyle = FlatStyle.Flat, BackColor = Color.FromArgb(255,171,131), ForeColor = Color.FromArgb(55,33,43),
        Text = "Привязать через Windows Hello", Font = new Font("Segoe UI Semibold", 11), TabIndex = 1 };
    readonly Label caption = new() { Text = "betty admin", Font = new Font("Segoe UI", 24, FontStyle.Bold), ForeColor = Color.FromArgb(255,200,163) };
    readonly Label note = new() { Font = new Font("Segoe UI", 11), ForeColor = Color.FromArgb(239,231,242) };
    readonly System.Windows.Forms.Timer clock = new() { Interval = 1000 };
    readonly WebView2 web = new() { Dock = DockStyle.Fill, Visible = false, DefaultBackgroundColor = Color.FromArgb(39,38,55) };
    Channel? channel;
    readonly PanelActions panel = new();
    long last;
    bool opening, closed, navigated;

    internal AdminForm()
    {
        Text = "Betty Admin";
        Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        FormBorderStyle = FormBorderStyle.FixedSingle;
        StartPosition = FormStartPosition.CenterScreen;
        MaximizeBox = false;
        AutoScaleMode = AutoScaleMode.Dpi;
        AutoScaleDimensions = new SizeF(96,96);
        BackColor = Color.FromArgb(39,38,55);
        ClientSize = new Size(490,340);
        caption.SetBounds(34,22,430,54);
        note.SetBounds(37,84,420,108);
        password.SetBounds(38,194,414,38);
        next.SetBounds(38,250,414,49);
        next.FlatAppearance.BorderSize = 0;
        Controls.AddRange([caption,note,password,next,web]);
        AcceptButton = next;
        next.Click += async (_,_) => await Open();
        password.KeyDown += (_,e) => {
            if (e.Control && e.KeyCode == Keys.V)
            {
                e.SuppressKeyPress = true;
                try {
                    password.SelectAll();
                    password.Paste();
                    if (password.TextLength > 0 && Clipboard.GetText() == password.Text) Clipboard.Clear();
                } catch (System.Runtime.InteropServices.ExternalException) { note.Text = "Буфер обмена занят. Повторите вставку."; }
            }
        };
        Shown += async (_,_) => {
            Status.Record("opened");
            if (File.Exists(Profile.FileName)) await Open();
            else
            {
                note.Text = "Первая привязка к Cloudrix · Санкт-Петербург\n\nПароль нужен один раз для настройки VPS. Он не сохраняется. После вставки Ctrl+V буфер очищается.";
                password.Focus();
            }
        };
        clock.Tick += (_,_) => {
            if (Environment.TickCount64-last >= 900000) { Status.Record("idle-expired"); Close(); }
        };
        SystemEvents.SessionSwitch += OnSessionSwitch;
        FormClosed += (_,_) => {
            closed = true;
            SystemEvents.SessionSwitch -= OnSessionSwitch;
            clock.Dispose();
            password.Clear();
            panel.Clear();
            channel?.Dispose();
            Status.Record("closed");
        };
    }

    void OnSessionSwitch(object sender, SessionSwitchEventArgs e)
    {
        if (e.Reason is SessionSwitchReason.SessionLock or SessionSwitchReason.SessionLogoff or
            SessionSwitchReason.RemoteDisconnect or SessionSwitchReason.ConsoleDisconnect)
            if (IsHandleCreated && !closed) BeginInvoke(Close);
    }

    void Phase(string text) { note.Text = text; note.Refresh(); }

    async Task Open()
    {
        if (opening || closed) return;
        opening = true;
        bool setup = !File.Exists(Profile.FileName);
        if (setup && password.TextLength == 0) { password.Focus(); opening = false; return; }
        var secret = password.Text;
        password.Clear();
        password.Visible = next.Visible = false;
        Profile? profile = null;
        try
        {
            if (!Hello.Available) throw new UserError("Настройте PIN-код Windows Hello в параметрах входа Windows.");
            if (setup)
            {
                if (File.Exists(Profile.Pending)) profile = Profile.Load(Profile.Pending);
                else
                {
                    var target = Target.Read();
                    Phase("Создаём ключ для этого компьютера.\nПодтвердите привязку в Windows Hello.");
                    Status.Record("hello-create");
                    var registration = Hello.Register(Handle);
                    profile = Profile.Create(target, registration.Id, registration.PublicKey);
                    Status.Record("registered");
                }
                Phase("Проверяем панель и настраиваем доступ на VPS.\nОставьте это окно открытым.");
                await Task.Run(() => Setup.Install(profile, secret));
                secret = "";
                if (closed) return;
            }
            else profile = Profile.Load(Profile.FileName);
            Phase("Устанавливаем защищённое соединение с Cloudrix…");
            channel = new Channel(profile);
            var active = channel;
            var challenge = await Task.Run(() => active.Start(profile.Target)).WaitAsync(TimeSpan.FromSeconds(30));
            if (closed) return;
            Phase("Подтвердите вход в Windows Hello.");
            var proof = Hello.Sign(Handle, profile.CredentialId, challenge);
            Phase("Проверяем подпись на VPS…");
            await Task.Run(() => active.Login(proof)).WaitAsync(TimeSpan.FromSeconds(15));
            if (closed) return;
            last = Environment.TickCount64;
            clock.Start();
            await ShowPanel();
        }
        catch (Exception ex)
        {
            if (closed) return;
            channel?.Dispose();
            channel = null;
            Status.Record($"open-error {ex.GetType().Name} {ex.HResult:X8}");
            Phase(ex is UserError ? ex.Message : $"Не удалось открыть панель. Этап остановлен ({ex.GetType().Name}, {ex.HResult:X8}).");
            password.Visible = !File.Exists(Profile.FileName);
            next.Text = "Повторить";
            next.Visible = true;
            if (password.Visible) password.Focus();
        }
        finally
        {
            if (profile != null) CryptographicOperations.ZeroMemory(profile.PrivatePem);
            opening = false;
        }
    }

    internal static string Document() => Resources.Text("panel").Replace("</script></html>", "\n" + Resources.Text("bridge") + "\n</script></html>");

    async Task ShowPanel()
    {
        var env = await CoreWebView2Environment.CreateAsync(null, Path.Combine(Profile.Folder, "WebView"));
        if (closed) return;
        var options = env.CreateCoreWebView2ControllerOptions();
        options.IsInPrivateModeEnabled = true;
        await web.EnsureCoreWebView2Async(env,options);
        if (closed) return;
        var core = web.CoreWebView2;
        core.Settings.AreDevToolsEnabled = false;
        core.Settings.AreHostObjectsAllowed = false;
        core.Settings.AreDefaultContextMenusEnabled = false;
        core.Settings.AreBrowserAcceleratorKeysEnabled = false;
        core.Settings.IsPasswordAutosaveEnabled = false;
        core.Settings.IsGeneralAutofillEnabled = false;
        core.Settings.IsStatusBarEnabled = false;
        web.AllowExternalDrop = false;
        core.PermissionRequested += (_,e) => e.State = CoreWebView2PermissionState.Deny;
        core.NewWindowRequested += (_,e) => e.Handled = true;
        core.DownloadStarting += (_,e) => e.Cancel = true;
        core.NavigationStarting += (_,e) => {
            e.Cancel = navigated || e.Uri != Page;
            if (!e.Cancel) navigated = true;
        };
        core.AddWebResourceRequestedFilter("*",CoreWebView2WebResourceContext.All,CoreWebView2WebResourceRequestSourceKinds.All);
        core.WebResourceRequested += (_, e) => {
            if (e.Request.Uri == Page && e.ResourceContext == CoreWebView2WebResourceContext.Document)
                e.Response = env.CreateWebResourceResponse(new MemoryStream(Encoding.UTF8.GetBytes(Document())),200,"OK",
                    "Content-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
            else e.Response = env.CreateWebResourceResponse(null,404,"Not Found","Cache-Control: no-store");
        };
        core.WebMessageReceived += Message;
        core.ProcessFailed += (_,_) => { if (!closed) Close(); };
        AcceptButton = null;
        caption.Visible = note.Visible = false;
        FormBorderStyle = FormBorderStyle.Sizable;
        MaximizeBox = true;
        MinimumSize = new Size(640,480);
        var bounds = Screen.FromControl(this).WorkingArea;
        Size = new Size(Math.Min(1180,bounds.Width), Math.Min(830,bounds.Height));
        CenterToScreen();
        web.Visible = true;
        web.BringToFront();
        core.Navigate(Page);
    }

    async void Message(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        if (closed || channel == null || e.Source != Page) return;
        try
        {
            using var msg = JsonDocument.Parse(e.WebMessageAsJson);
            var root = msg.RootElement;
            string? op = root.GetProperty("op").GetString();
            if (op == "exit") { Close(); return; }
            if (op == "clear") { panel.Clear(); return; }
            int id = root.GetProperty("id").GetInt32();
            if (Environment.TickCount64-last >= 900000) { Close(); return; }
            JsonElement? value = null;
            string? error;
            switch (op)
            {
                case "manage":
                    string request = root.GetProperty("value").GetRawText();
                    var active = channel;
                    (value, error) = await panel.Manage(() => {
                        last = Environment.TickCount64;
                        return Task.Run(() => active.Request(request)).WaitAsync(TimeSpan.FromSeconds(25));
                    });
                    break;
                case "copy":
                    error = panel.Copy(Clipboard.SetText);
                    break;
                case "save":
                    // Finish the WebView2 callback before starting a modal message loop.
                    await Task.Yield();
                    if (closed) return;
                    error = panel.Save(bytes => {
                        using var dialog = new SaveFileDialog { Filter = "PNG|*.png", FileName = "betty-invite.png" };
                        if (dialog.ShowDialog(this) == DialogResult.OK && !closed) File.WriteAllBytes(dialog.FileName, bytes);
                    });
                    break;
                default: throw new InvalidDataException();
            }
            if (!closed) web.CoreWebView2.PostWebMessageAsJson(JsonSerializer.Serialize(new { id, value, error }));
        }
        catch (Exception ex)
        {
            if (closed) return;
            Status.Record($"panel-error {ex.GetType().Name}");
            channel?.Dispose(); channel = null;
            web.Visible = false;
            MessageBox.Show(this, ex is UserError ? ex.Message : "Сеанс прерван. Перед повтором действия проверьте его результат.", "Betty Admin");
            Close();
        }
    }
}
