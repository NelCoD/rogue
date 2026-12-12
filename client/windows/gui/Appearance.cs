using System;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Windows.Forms;

internal enum Light { Off, Waiting, On }

internal sealed partial class RogueWindow
{
    private readonly Timer animation = new Timer { Interval = 33 };
    private readonly Stopwatch clock = Stopwatch.StartNew();
    private Bitmap colour, grey;
    private GraphicsPath outline;
    private float scale, saturation, target;
    private double lastFrame;

    private int Px(int value) { return (int)Math.Round(value * scale); }

    private void InitializeAppearance()
    {
        Text = "Rogue VPN"; // Task switcher and screen readers only.
        StartPosition = FormStartPosition.CenterScreen;
        FormBorderStyle = FormBorderStyle.None;
        MaximizeBox = false;
        AutoScaleMode = AutoScaleMode.None;
        DoubleBuffered = true;
        BackColor = Color.FromArgb(12, 15, 23);
        ForeColor = Color.WhiteSmoke;
        Rectangle area = Screen.FromPoint(Cursor.Position).WorkingArea;
        using (Graphics g = CreateGraphics())
            scale = Math.Min(g.DpiX / 96f, Math.Min((area.Height - 20) / 630f, (area.Width - 20) / 420f));
        ClientSize = new Size(Px(420), Px(630));
        using (var shape = RoundedFrame(0)) Region = new Region(shape);
        outline = RoundedFrame(Math.Max(1, scale) * .65f);
        Font = new Font("Segoe UI", Px(15), FontStyle.Regular, GraphicsUnit.Pixel);
        LoadScene();

        toggle.SetBounds(Px(24), Px(179), Px(372), Px(372));
        toggle.AccessibleName = "Включить VPN";
        toggle.TabIndex = 0;
        gear.SetBounds(Px(10), Px(9), Px(46), Px(46));
        close.SetBounds(Px(364), Px(9), Px(46), Px(46));
        minimize.SetBounds(close.Left - close.Width, close.Top, close.Width, close.Height);
        gear.TabIndex = 1;
        minimize.TabIndex = 2;
        close.TabIndex = 3;
        settings.TabIndex = 4;
        settings.SetBounds(Px(2), Px(68), ClientSize.Width - Px(4), ClientSize.Height - Px(88));
        settings.Visible = false;

        var title = new Label { Text = "Настройки", Font = new Font("Segoe UI", Px(27), FontStyle.Bold, GraphicsUnit.Pixel) };
        title.SetBounds(Px(60), Px(13), Px(248), Px(44));
        title.Visible = false;
        settings.VisibleChanged += delegate { title.Visible = settings.Visible; };
        heading.Text = "Проверка состояния…";
        heading.Font = new Font("Segoe UI", Px(19), FontStyle.Bold, GraphicsUnit.Pixel);
        heading.SetBounds(Px(28), Px(18), Px(364), Px(34));
        detail.ForeColor = Color.FromArgb(182, 189, 205);
        detail.SetBounds(Px(28), Px(56), Px(364), Px(112));
        detail.AutoEllipsis = true;
        var profileLabel = SectionLabel("Профиль", 186);
        profiles.SetBounds(Px(28), Px(216), Px(238), Px(32));
        addProfile.SetBounds(Px(274), Px(213), Px(118), Px(33));
        StyleButton(addProfile);
        var modeLabel = SectionLabel("Режим подключения", 282);
        mode.SetBounds(Px(28), Px(312), Px(364), Px(32));
        var appsLabel = SectionLabel("Приложения напрямую", 366);
        apps.AccessibleName = appsLabel.Text;
        apps.SetBounds(Px(28), Px(394), Px(364), Px(80));
        running.SetBounds(Px(28), Px(484), Px(142), Px(36));
        browse.SetBounds(Px(175), Px(484), Px(131), Px(36));
        removeApp.SetBounds(Px(311), Px(484), Px(81), Px(36));
        foreach (var button in new[] { running, browse, removeApp }) StyleButton(button);
        EnableAppEditing(false);
        settings.VisibleChanged += delegate { modeLabel.Visible = mode.Visible; };
        mode.VisibleChanged += delegate { modeLabel.Visible = mode.Visible; };
        minimize.Click += delegate { WindowState = FormWindowState.Minimized; };
        close.Click += delegate { Close(); };
        settings.Controls.AddRange(new Control[] { heading, detail, profileLabel, profiles, addProfile,
                                                  modeLabel, mode, appsLabel, apps, running, browse, removeApp });
        Controls.AddRange(new Control[] { toggle, gear, minimize, close, settings, title });
        animation.Tick += Animate;
        Resize += delegate { SyncAnimation(); };
        VisibleChanged += delegate { SyncAnimation(); };
    }

    private GraphicsPath RoundedFrame(float inset)
    {
        float diameter = 2 * (Px(19) - inset);
        float right = ClientSize.Width - inset - diameter;
        float bottom = ClientSize.Height - inset - diameter;
        var path = new GraphicsPath();
        path.AddArc(inset, inset, diameter, diameter, 180, 90);
        path.AddArc(right, inset, diameter, diameter, 270, 90);
        path.AddArc(right, bottom, diameter, diameter, 0, 90);
        path.AddArc(inset, bottom, diameter, diameter, 90, 90);
        path.CloseFigure();
        return path;
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        if (outline == null) return;
        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        e.Graphics.PixelOffsetMode = PixelOffsetMode.Half;
        using (var pen = new Pen(Color.FromArgb(83, Color.White), Math.Max(1, scale)))
            e.Graphics.DrawPath(pen, outline);
    }

    private Label SectionLabel(string text, int top)
    {
        var label = new Label { Text = text, Font = new Font(Font, FontStyle.Bold) };
        label.SetBounds(Px(28), Px(top), Px(364), Px(26));
        return label;
    }

    private static void StyleButton(Button button)
    {
        button.FlatStyle = FlatStyle.Flat;
        button.FlatAppearance.BorderSize = 0;
        button.BackColor = Color.FromArgb(39, 44, 58);
        button.Cursor = Cursors.Hand;
    }

    private void ShowSettings(bool show)
    {
        SuspendLayout();
        gear.Glyph = show ? WindowGlyph.Back : WindowGlyph.Settings;
        settings.Visible = show;
        toggle.Visible = !show;
        AcceptButton = show ? null : toggle;
        gear.AccessibleName = show ? "Вернуться" : "Настройки";
        ResumeLayout();
        if (show || !toggle.Enabled) gear.Focus();
        else toggle.Focus();
        SyncAnimation();
        Invalidate(true);
    }

    protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
    {
        if (keyData == Keys.Escape && settings.Visible && !mode.DroppedDown && !profiles.DroppedDown) {
            ShowSettings(false);
            return true;
        }
        return base.ProcessCmdKey(ref msg, keyData);
    }

    protected override void WndProc(ref Message m)
    {
        base.WndProc(ref m);
        // The unoccupied background acts as a native title bar for dragging.
        if (m.Msg == 0x84 && m.Result == (IntPtr)1) {
            var p = PointToClient(new Point(unchecked((int)m.LParam.ToInt64())));
            if (!gear.Bounds.Contains(p) && !minimize.Bounds.Contains(p) && !close.Bounds.Contains(p) &&
                !(settings.Visible ? settings.Bounds.Contains(p) : toggle.Hit(p)))
                m.Result = (IntPtr)2;
        }
    }

    private void UpdateAppearance(Light light, bool warning)
    {
        if (gear.Warning != warning) { gear.Warning = warning; gear.Invalidate(); }
        toggle.AccessibleDescription = heading.Text + ". " + detail.Text;
        gear.AccessibleDescription = warning ? toggle.AccessibleDescription : null;
        SetLight(light);
    }

    private void SetLight(Light light)
    {
        if (toggle.State == light) return;
        toggle.State = light;
        target = light == Light.On ? 1f : light == Light.Waiting ? .30f : 0f;
        SyncAnimation();
        toggle.Invalidate();
    }

    private void SyncAnimation()
    {
        bool active = Visible && !settings.Visible && WindowState != FormWindowState.Minimized;
        if (!active) saturation = target;
        if (!animation.Enabled) lastFrame = clock.Elapsed.TotalSeconds;
        animation.Enabled = active && (toggle.State != Light.Off || saturation != target);
    }

    private void Animate(object sender, EventArgs args)
    {
        double now = clock.Elapsed.TotalSeconds;
        toggle.Seconds = (float)now;
        if (saturation != target) {
            float step = (float)(now - lastFrame) * 2.6f;
            saturation = Math.Abs(target - saturation) <= step ? target : saturation + Math.Sign(target - saturation) * step;
            Invalidate(true);
            if (saturation == target) SyncAnimation();
        } else toggle.Invalidate();
        lastFrame = now;
    }

    // Scale the artwork once per window. Steady-state frames only repaint the button.
    private void LoadScene()
    {
        colour = new Bitmap(ClientSize.Width, ClientSize.Height, PixelFormat.Format32bppPArgb);
        grey = new Bitmap(colour.Width, colour.Height, PixelFormat.Format32bppPArgb);
        using (var stream = typeof(RogueWindow).Assembly.GetManifestResourceStream("Scene.png"))
        using (var source = Image.FromStream(stream))
        using (Graphics g = Graphics.FromImage(colour)) {
            g.Clear(Color.Black);
            g.InterpolationMode = InterpolationMode.HighQualityBicubic;
            g.DrawImage(source, ClientRectangle);
        }
        var mono = new ColorMatrix(new[] {
            new[] { .16f, .16f, .16f, 0, 0 }, new[] { .50f, .50f, .50f, 0, 0 },
            new[] { .09f, .09f, .09f, 0, 0 }, new[] { 0f, 0, 0, 1, 0 },
            new[] { .018f, .018f, .018f, 0, 1 }
        });
        using (Graphics g = Graphics.FromImage(grey)) DrawLayer(g, ClientRectangle, mono);
    }

    private void DrawLayer(Graphics g, Rectangle source, ColorMatrix matrix)
    {
        using (var attrs = new ImageAttributes()) {
            attrs.SetColorMatrix(matrix);
            g.DrawImage(colour, new Rectangle(Point.Empty, source.Size), source.X, source.Y,
                        source.Width, source.Height, GraphicsUnit.Pixel, attrs);
        }
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
        PaintScene(e.Graphics, ClientRectangle);
    }

    internal void PaintScene(Graphics g, Rectangle source)
    {
        if (settings.Visible || colour == null) { g.Clear(BackColor); return; }
        var destination = new Rectangle(Point.Empty, source.Size);
        g.DrawImage(saturation >= 1 ? colour : grey, destination, source, GraphicsUnit.Pixel);
        if (saturation > 0 && saturation < 1)
            DrawLayer(g, source, new ColorMatrix { Matrix33 = saturation });
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) {
            animation.Dispose();
            timer.Dispose();
            if (outline != null) outline.Dispose();
            if (colour != null) colour.Dispose();
            if (grey != null) grey.Dispose();
        }
        base.Dispose(disposing);
    }
}

internal abstract class IconButton : Button
{
    protected bool Hover, Pressed;

    protected IconButton()
    {
        FlatStyle = FlatStyle.Flat;
        FlatAppearance.BorderSize = 0;
        SetStyle(ControlStyles.Opaque | ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint |
                 ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
        Cursor = Cursors.Hand;
    }

    // Flat buttons may be repainted without a background pass. Reconstruct the
    // matching part of the scene even when only this child HWND is invalidated.
    protected sealed override void OnPaint(PaintEventArgs e)
    {
        var window = Parent as RogueWindow;
        if (window == null) return;
        window.PaintScene(e.Graphics, Bounds);
        GraphicsState state = e.Graphics.Save();
        try { PaintIcon(e.Graphics); }
        finally { e.Graphics.Restore(state); }
    }

    protected abstract void PaintIcon(Graphics g);

    protected override void OnMouseEnter(EventArgs e) { Hover = true; base.OnMouseEnter(e); Invalidate(); }
    protected override void OnMouseLeave(EventArgs e) { Hover = false; base.OnMouseLeave(e); Invalidate(); }
    protected override void OnMouseDown(MouseEventArgs e) { Pressed = e.Button == MouseButtons.Left; base.OnMouseDown(e); Invalidate(); }
    protected override void OnMouseUp(MouseEventArgs e) { Pressed = false; base.OnMouseUp(e); Invalidate(); }
    protected override void OnMouseCaptureChanged(EventArgs e) { Pressed = false; base.OnMouseCaptureChanged(e); }
}

internal enum WindowGlyph { Settings, Back, Minimize, Close }

internal sealed class WindowButton : IconButton
{
    internal WindowGlyph Glyph;
    internal bool Warning;

    public WindowButton(WindowGlyph glyph, string name)
    {
        Glyph = glyph;
        AccessibleName = name;
    }

    protected override void PaintIcon(Graphics g)
    {
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TranslateTransform(Width / 2f, Height / 2f);
        g.ScaleTransform(Width / 48f, Height / 48f);
        if (Hover || Pressed || (Focused && ShowFocusCues))
            using (var b = new SolidBrush(Color.FromArgb(Pressed ? 65 : 36, Color.White))) g.FillEllipse(b, -20, -20, 40, 40);
        using (var pen = new Pen(Color.FromArgb(233, 233, 233), 1.9f)) {
            pen.LineJoin = LineJoin.Round;
            pen.StartCap = pen.EndCap = LineCap.Round;
            if (Glyph == WindowGlyph.Back) {
                g.DrawLines(pen, new[] { new Point(0, -8), new Point(-8, 0), new Point(0, 8) });
                g.DrawLine(pen, -8, 0, 10, 0);
            } else if (Glyph == WindowGlyph.Minimize) {
                g.DrawLine(pen, -8, 3, 8, 3);
            } else if (Glyph == WindowGlyph.Close) {
                g.DrawLine(pen, -7, -7, 7, 7);
                g.DrawLine(pen, -7, 7, 7, -7);
            } else {
                PointF[] points = new PointF[32];
                for (int i = 0; i < points.Length; i++) {
                    double angle = (i - .5) * Math.PI / 16;
                    float r = i % 4 < 2 ? 11.2f : 8.65f;
                    points[i] = new PointF(r * (float)Math.Cos(angle), r * (float)Math.Sin(angle));
                }
                g.DrawPolygon(pen, points);
                g.DrawEllipse(pen, -3.5f, -3.5f, 7, 7);
                if (Warning) g.FillEllipse(Brushes.White, 11, -17, 6, 6);
            }
        }
    }
}

// Keep a real Button for keyboard activation, accessibility and the existing GUI tests.
// The transparent margin is only for the halo, outside the circular hit target.
internal sealed class PowerButton : IconButton
{
    internal Light State;
    internal float Seconds;
    private readonly Bitmap[] discs = new Bitmap[3];
    private Bitmap glint;

    internal bool Hit(Point parentPoint)
    {
        double dx = parentPoint.X - Left - Width / 2.0, dy = parentPoint.Y - Top - Height / 2.0;
        double radius = Width * 125.0 / 372;
        return dx * dx + dy * dy <= radius * radius;
    }

    protected override void WndProc(ref Message m)
    {
        if (m.Msg == 0x84) { // WM_NCHITTEST
            Point p = Parent.PointToClient(new Point(unchecked((int)m.LParam.ToInt64())));
            if (!Hit(p)) {
                m.Result = (IntPtr)(-1); // HTTRANSPARENT
                return;
            }
        }
        base.WndProc(ref m);
    }

    private static double Clamp(double value) { return Math.Max(0, Math.Min(1, value)); }

    private static double Glow(double distance, double width)
    {
        double x = distance / width;
        return Math.Exp(-x * x);
    }

    // Build a premultiplied texture once for each state. The two thin rims and
    // the halo share a continuous falloff, so rotation cannot reveal brush seams.
    private static Bitmap BuildDisc(int size, Light light)
    {
        var disc = new Bitmap(size, size, PixelFormat.Format32bppPArgb);
        int[] pixels = new int[size * size];
        double unit = 372.0 / size;
        bool off = light == Light.Off;
        double brightness = off ? .20 : light == Light.Waiting ? .42 : 1;
        for (int row = 0; row < size; row++) {
            double y = (row + .5) * unit - 186;
            for (int col = 0; col < size; col++) {
                double x = (col + .5) * unit - 186;
                double r = Math.Sqrt(x * x + y * y);
                if (r >= 185) continue;
                double rim = Math.Abs(r - 123);
                double band = Math.Abs(r - 112);
                double edge = Clamp(.5 + (.92 - rim) / unit);
                double line = Clamp(.5 + ((off ? 2.25 : 3.55) - band) / unit);
                double core = Math.Max(edge, line);
                double halo = (.52 * Glow(band, 11) + .33 * Glow(band, 31) + .21 * Glow(rim, 4))
                    * (1 - .75 * Glow(r - 119, 3.6));
                double shine = Glow(x + .28 * y, 44) * (.89 * edge + .75 * Glow(r - 115, 1.7) + .24 * line);
                double t = Clamp(.5 + x / 205);
                t = t * t * (3 - 2 * t);
                double red = .01 + .88 * t * t;
                double green = .055 + .94 * (1 - t);
                double blue = .91 + .09 * t;
                if (off) red = green = blue = .78;
                else if (light == Light.Waiting) {
                    red = .31 + red * .36;
                    green = .31 + green * .36;
                    blue = .31 + blue * .36;
                }
                double body = Clamp(.5 + (123 - r) / unit);
                double energy = brightness * halo * (1 - core) + (off ? .70 : 1) * core;
                double white = shine * brightness * .93;
                double alpha = Math.Max(body, Clamp(energy + white));
                int a = (int)(255 * alpha);
                int cr = (int)(255 * Clamp(red * energy + white + body * (off ? .055 : .014)));
                int cg = (int)(255 * Clamp(green * energy + white + body * (off ? .055 : .041)));
                int cb = (int)(255 * Clamp(blue * energy + white + body * (off ? .055 : .098)));
                pixels[row * size + col] = a << 24 | Math.Min(a, cr) << 16 | Math.Min(a, cg) << 8 | Math.Min(a, cb);
            }
        }
        SetPixels(disc, pixels);
        return disc;
    }

    private static void SetPixels(Bitmap bitmap, int[] pixels)
    {
        var bounds = new Rectangle(Point.Empty, bitmap.Size);
        BitmapData data = bitmap.LockBits(bounds, ImageLockMode.WriteOnly, bitmap.PixelFormat);
        try { System.Runtime.InteropServices.Marshal.Copy(pixels, 0, data.Scan0, pixels.Length); }
        finally { bitmap.UnlockBits(data); }
    }

    // A small, soft reflection travels independently of the colour gradient.
    // Cache just the area around the right-hand edge and rotate it around the centre.
    private static Bitmap BuildGlint(int size)
    {
        int width = Math.Max(1, (int)Math.Round(size * 120.0 / 372));
        var light = new Bitmap(width, 2 * width, PixelFormat.Format32bppPArgb);
        int[] pixels = new int[light.Width * light.Height];
        for (int row = 0; row < light.Height; row++) {
            double y = (row + .5) * 120 / width - 120;
            double trail = Glow(y, y < 0 ? 45 : 23);
            for (int col = 0; col < width; col++) {
                double x = 60 + (col + .5) * 120 / width;
                double r = Math.Sqrt(x * x + y * y);
                double d = r - 123;
                double bloom = .44 * Glow(d, 13) * Glow(y, 25) + .21 * Glow(d, 25) * trail;
                double spark = trail * (.95 * Glow(d, 1.9) + .60 * Glow(r - 112, 3.6));
                int a = (int)(255 * Clamp(bloom + spark));
                int red = (int)(255 * Clamp(bloom * .56 + spark));
                int green = (int)(255 * Clamp(bloom * .86 + spark));
                pixels[row * width + col] = a << 24 | red << 16 | green << 8 | a;
            }
        }
        SetPixels(light, pixels);
        return light;
    }

    private static void Symbol(Graphics g, Color colour, float width)
    {
        using (var pen = new Pen(colour, width)) {
            pen.StartCap = pen.EndCap = LineCap.Round;
            g.DrawArc(pen, -34, -31, 68, 68, -59, 298);
            g.DrawLine(pen, 0, -40, 0, -7);
        }
    }

    protected override void PaintIcon(Graphics g)
    {
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.InterpolationMode = InterpolationMode.HighQualityBilinear;
        g.TranslateTransform(Width / 2f, Height / 2f);
        float scale = Width / 372f * (Pressed ? .965f : Hover && Enabled ? 1.018f : 1f);
        g.ScaleTransform(scale, scale);
        int index = (int)State;
        if (discs[index] == null) discs[index] = BuildDisc(Width, State);
        var saved = g.Save();
        float angle = State == Light.On ? 43f * (float)Math.Sin(Seconds * .78) - 12f :
                      State == Light.Waiting ? Seconds * 25f : -28f;
        g.RotateTransform(angle);
        g.DrawImage(discs[index], -186, -186, 372, 372);
        g.Restore(saved);

        if (State == Light.On) {
            if (glint == null) glint = BuildGlint(Width);
            saved = g.Save();
            g.RotateTransform((Seconds * 60f) % 360f - 90f);
            g.DrawImage(glint, 60, -120, 120, 240);
            g.Restore(saved);
        } else if (State == Light.Waiting) {
            float pulse = (float)(.5 + .5 * Math.Sin(Seconds * 3.8));
            using (var pen = new Pen(Color.FromArgb(224, 216, 252, 255), 3f)) {
                pen.StartCap = pen.EndCap = LineCap.Round;
                g.DrawArc(pen, -123, -123, 246, 246, Seconds * 165, 44 + 46 * pulse);
            }
        }
        if (State != Light.Off) {
            for (int i = 10; i > 0; i--) Symbol(g, Color.FromArgb(State == Light.On ? 9 : 3, 0, 233, 255), 8 + i * 2);
        }
        Symbol(g, State == Light.On ? Color.FromArgb(225, 255, 255) :
            State == Light.Waiting ? Color.FromArgb(191, 219, 224) : Color.FromArgb(213, 213, 213), 8.5f);
        if (Focused && ShowFocusCues) {
            using (var pen = new Pen(Color.White, 1.5f) { DashStyle = DashStyle.Dot })
                g.DrawEllipse(pen, -132, -132, 264, 264);
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) {
            foreach (var disc in discs) if (disc != null) disc.Dispose();
            if (glint != null) glint.Dispose();
        }
        base.Dispose(disposing);
    }
}
