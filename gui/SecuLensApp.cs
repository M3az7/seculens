// SecuLens - endpoint security scanner, modern Windows desktop app (no console window).
// Hosts the read-only PowerShell checks (embedded resource) in a hidden process.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.RegularExpressions;
using System.Windows.Forms;

[assembly: AssemblyTitle("SecuLens")]
[assembly: AssemblyDescription("Endpoint security posture check")]
[assembly: AssemblyCompany("SecuLens")]
[assembly: AssemblyProduct("SecuLens")]
[assembly: AssemblyCopyright("(c) 2026 SecuLens")]
[assembly: AssemblyVersion("1.1.1.0")]
[assembly: AssemblyFileVersion("1.1.1.0")]

namespace SecuLens
{
    // ------------------------------------------------------------------ design tokens
    static class Theme
    {
        public static bool Dark = true;
        static Color C(int dark, int light) { return Color.FromArgb(unchecked((int)0xFF000000) | (Dark ? dark : light)); }
        public static Color Bg        { get { return C(0x121214, 0xF4F6F7); } }
        public static Color Nav       { get { return C(0x161618, 0xE9EDEF); } }
        public static Color Surface   { get { return C(0x1C1C1F, 0xFFFFFF); } }
        public static Color Surface2  { get { return C(0x26262A, 0xE6EAEC); } }
        public static Color Border    { get { return C(0x34343A, 0xCDD4D8); } }
        public static Color Text      { get { return C(0xF5F5F7, 0x1A1D1F); } }
        public static Color Soft      { get { return C(0xC8C8CD, 0x3A4145); } }
        public static Color Muted     { get { return C(0x9898A0, 0x5D666B); } }
        // product colour; red, amber and green are used only for scan results
        public static Color Accent    { get { return C(0x2DD4BF, 0x0F766E); } }
        public static Color Fill      { get { return C(0x0F766E, 0x0F766E); } }
        public static Color FillHover { get { return C(0x12897F, 0x0C5F59); } }
        public static Color AccentSoft { get { return Color.FromArgb(Dark ? 45 : 30, Accent); } }
        public static Color Red       { get { return C(0xFF6161, 0xC8102E); } }
        public static Color Green     { get { return C(0x3DBE74, 0x1B7A43); } }
        public static Color Amber     { get { return C(0xE8A814, 0xD18A00); } }
        /// <summary>Text version of a status colour: amber is darker on light backgrounds so it stays readable.</summary>
        public static Color Ink(Color c) { return !Dark && c == Amber ? Color.FromArgb(0x8F, 0x5D, 0x00) : c; }
        public static Color NavOn     { get { return C(0x26262A, 0xD3DCDF); } }   // selected row and counters in the side menu
        public static Color Badge     { get { return C(0x34343A, 0xC3CED2); } }
        /// <summary>Label background and text for a status; the same in both themes.</summary>
        public static Color StatusFill(string status) { return Color.FromArgb(unchecked((int)0xFF000000) | (status == "Fail" ? 0xC8102E : status == "Warning" ? 0xE8A814 : status == "Pass" ? 0x1B7A43 : 0x5D666B)); }
        public static Color StatusText(string status) { return status == "Warning" ? Color.FromArgb(26, 29, 31) : Color.White; }

        // the last chosen theme is remembered in a small text file of this Windows user
        public static string SettingsFile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SecuLens", "settings.txt");
        public static void Load() { try { if (File.Exists(SettingsFile)) Dark = File.ReadAllText(SettingsFile).Trim() != "theme=light"; } catch { } }
        public static void Save() { try { Directory.CreateDirectory(Path.GetDirectoryName(SettingsFile)); File.WriteAllText(SettingsFile, Dark ? "theme=dark" : "theme=light"); } catch { } }

        static string family;
        public static Font F(float size, FontStyle st = FontStyle.Regular)
        {
            if (family == null)
            {
                family = "Segoe UI";
                using (var fonts = new InstalledFontCollection())
                    foreach (var f in fonts.Families) if (f.Name == "Segoe UI Variable Display") { family = f.Name; break; }
            }
            return new Font(family, size, st, GraphicsUnit.Point);
        }

        public static GraphicsPath Round(RectangleF r, float rad)
        {
            var p = new GraphicsPath(); float d = rad * 2;
            if (rad <= 0) { p.AddRectangle(r); return p; }
            p.AddArc(r.X, r.Y, d, d, 180, 90); p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90); p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            p.CloseFigure(); return p;
        }

        public static void Hq(Graphics g)
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
        }

        public static void DrawLogo(Graphics g, float x, float y, float s)
        {
            Func<float, float, PointF> P = (a, b) => new PointF(x + a * s / 100f, y + b * s / 100f);
            using (var bg = new SolidBrush(Color.FromArgb(12, 12, 14))) using (var path = Round(new RectangleF(x, y, s, s), s * 0.22f)) g.FillPath(bg, path);
            using (var pen = new Pen(Color.FromArgb(52, 52, 58), 1.2f)) using (var path = Round(new RectangleF(x, y, s, s), s * 0.22f)) g.DrawPath(pen, path);
            using (var w = new Pen(Color.White, s * 0.08f)) g.DrawEllipse(w, x + 0.23f * s, y + 0.23f * s, 0.44f * s, 0.44f * s);
            using (var h = new Pen(Color.FromArgb(45, 212, 191), s * 0.10f) { StartCap = LineCap.Round, EndCap = LineCap.Round }) g.DrawLine(h, P(62, 62), P(80, 80));
        }
    }

    // ------------------------------------------------------------------ strings (EN / AR)
    class Str
    {
        public bool Ar;
        public string T(string en, string ar) { return Ar ? ar : en; }
        /// <summary>Arabic line with right-to-left order for controls that draw left to right.</summary>
        public string Line(string x) { return Ar ? "\u202B" + x + "\u202C" : x; }
        /// <summary>Keeps a date or number in order inside Arabic text.</summary>
        public string Num(string x) { return Ar ? "\u202A" + x + "\u202C" : x; }
        /// <summary>Display text of a value stored in the report.</summary>
        public string D(string en) { return Ar ? Arabic.Show(en) : en ?? ""; }
        public string Status(string x) { return x == "Fail" ? T("Fail", "فشل") : x == "Warning" ? T("Warning", "تحذير") : x == "Pass" ? T("Pass", "سليم") : x == "Info" ? T("Info", "معلومة") : x == "Error" ? T("Error", "خطأ") : x; }
        static readonly Dictionary<string, string> cats = new Dictionary<string, string> { { "Updates", "التحديثات" }, { "Antivirus", "مكافحة الفيروسات" }, { "Firewall", "الجدار الناري" }, { "Encryption", "التشفير" },
            { "Accounts", "الحسابات" }, { "Network", "الشبكة" }, { "Hardening", "التقوية" }, { "Software", "البرامج" }, { "Browsers", "المتصفحات" }, { "Office", "أوفيس" },
            { "Logging", "السجلات" }, { "Identity", "الهوية" }, { "EDR", "EDR" }, { "Compromise", "مؤشرات الاختراق" }, { "Ransomware", "الحماية من الفدية" }, { "Data", "البيانات" } };
        public string Cat(string c) { string v; return Ar && cats.TryGetValue(c, out v) ? v : c; }
    }

    // ------------------------------------------------------------------ custom controls
    class FlatButton : Control
    {
        public bool Primary = true;
        bool hover, down;
        public FlatButton()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor, true);
            Cursor = Cursors.Hand; BackColor = Color.Transparent; Font = Theme.F(10.5f, FontStyle.Bold);
        }
        protected override void OnMouseEnter(EventArgs e) { hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { hover = false; down = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnMouseDown(MouseEventArgs e) { down = true; Invalidate(); base.OnMouseDown(e); }
        protected override void OnMouseUp(MouseEventArgs e) { down = false; Invalidate(); base.OnMouseUp(e); }
        protected override void OnEnabledChanged(EventArgs e) { Cursor = Enabled ? Cursors.Hand : Cursors.Default; Invalidate(); base.OnEnabledChanged(e); }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; Theme.Hq(g);
            var r = new RectangleF(0.5f, 0.5f, Width - 1f, Height - 1f);
            Color fill, fore = Theme.Text, border = Color.Empty;
            if (Primary)
            {
                fill = !Enabled ? Theme.Surface2 : (down ? Color.FromArgb(10, 84, 78) : hover ? Theme.FillHover : Theme.Fill);
                fore = Enabled ? Color.White : Theme.Muted;
            }
            else { fill = hover && Enabled ? Theme.Surface2 : Theme.Surface; border = Theme.Border; if (!Enabled) fore = Theme.Muted; }
            using (var p = Theme.Round(r, 10)) using (var b = new SolidBrush(fill)) g.FillPath(b, p);
            if (border != Color.Empty) using (var p = Theme.Round(r, 10)) using (var pen = new Pen(border)) g.DrawPath(pen, p);
            TextRenderer.DrawText(g, Text, Font, Rectangle.Round(r), fore, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
        }
    }

    class ConsentCheck : Control
    {
        bool isChecked; public bool Rtl;
        public event EventHandler CheckedChanged;
        public bool Checked { get { return isChecked; } set { isChecked = value; Invalidate(); if (CheckedChanged != null) CheckedChanged(this, EventArgs.Empty); } }
        public ConsentCheck()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor, true);
            Cursor = Cursors.Hand; BackColor = Color.Transparent; Font = Theme.F(9.5f);
        }
        protected override void OnClick(EventArgs e) { if (Enabled) Checked = !Checked; base.OnClick(e); }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; Theme.Hq(g);
            float box = 20, by = (Height - box) / 2f;
            float bx = Rtl ? Width - box - 2 : 2;
            var r = new RectangleF(bx, by, box, box);
            using (var p = Theme.Round(r, 6))
            {
                using (var b = new SolidBrush(isChecked ? Theme.Fill : Theme.Surface2)) g.FillPath(b, p);
                using (var pen = new Pen(isChecked ? Theme.Fill : Theme.Muted, 1.2f)) g.DrawPath(pen, p);
            }
            if (isChecked)
                using (var pen = new Pen(Color.White, 2.2f) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round })
                    g.DrawLines(pen, new[] { new PointF(bx + 5, by + 10.5f), new PointF(bx + 8.5f, by + 14), new PointF(bx + 15, by + 6.5f) });
            var tr = Rtl ? new Rectangle(0, 0, (int)(Width - box - 14), Height) : new Rectangle((int)(box + 14), 0, (int)(Width - box - 14), Height);
            var flags = TextFormatFlags.VerticalCenter | TextFormatFlags.WordBreak | (Rtl ? TextFormatFlags.Right | TextFormatFlags.RightToLeft : TextFormatFlags.Left);
            TextRenderer.DrawText(g, Text, Font, tr, Enabled ? Theme.Text : Theme.Muted, flags);
        }
    }

    class InputBox : Panel
    {
        public readonly TextBox Box;
        bool focused;
        /// <summary>Hint text while the box is empty (the native one is unreadable on a dark background).</summary>
        public void SetHint(string text, bool rtl)
        {
            var l = new Label { Text = text, Dock = DockStyle.Fill, BackColor = Theme.Surface2, ForeColor = Theme.Muted, Font = Box.Font, Cursor = Cursors.IBeam, Margin = Padding.Empty,
                TextAlign = rtl ? ContentAlignment.TopRight : ContentAlignment.TopLeft };
            l.Click += delegate { Box.Focus(); };
            Action upd = delegate { l.Visible = Box.TextLength == 0; };
            Box.TextChanged += delegate { upd(); };
            Controls.Add(l); l.BringToFront();
        }
        public InputBox()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            BackColor = Theme.Bg; Padding = new Padding(14, 11, 14, 9);
            Box = new TextBox { BorderStyle = BorderStyle.None, BackColor = Theme.Surface2, ForeColor = Theme.Text, Font = Theme.F(10.5f), Dock = DockStyle.Fill };
            Box.GotFocus += delegate { focused = true; Invalidate(); };
            Box.LostFocus += delegate { focused = false; Invalidate(); };
            Controls.Add(Box);
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; Theme.Hq(g);
            var r = new RectangleF(0.5f, 0.5f, Width - 1f, Height - 1f);
            using (var p = Theme.Round(r, 10))
            {
                using (var b = new SolidBrush(Theme.Surface2)) g.FillPath(b, p);
                using (var pen = new Pen(focused ? Theme.Accent : Theme.Border, focused ? 1.5f : 1f)) g.DrawPath(pen, p);
            }
        }
    }

    class Ring : Control
    {
        public float Value; public string Center = "", Sub = ""; public Color Accent = Theme.Accent; public bool Spin;
        float spinAngle; readonly Timer t = new Timer { Interval = 16 };
        public Ring()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor, true);
            BackColor = Color.Transparent;
            t.Tick += delegate { if (Spin) { spinAngle = (spinAngle + 4) % 360; Invalidate(); } };
            t.Start();
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; Theme.Hq(g);
            float th = 10, s = Math.Min(Width, Height) - th - 2;
            var r = new RectangleF((Width - s) / 2f, (Height - s) / 2f, s, s);
            using (var pen = new Pen(Theme.Surface2, th)) g.DrawEllipse(pen, r);
            using (var pen = new Pen(Accent, th) { StartCap = LineCap.Round, EndCap = LineCap.Round })
            {
                float sweep = Math.Max(0.5f, 360f * Math.Min(1f, Value));
                g.DrawArc(pen, r, -90, sweep);
                if (Spin) using (var glow = new Pen(Color.FromArgb(90, Theme.Text), 3) { StartCap = LineCap.Round, EndCap = LineCap.Round })
                    g.DrawArc(glow, RectangleF.Inflate(r, -th - 6, -th - 6), spinAngle, 60);
            }
            using (var f = Theme.F(30f, FontStyle.Bold))
                TextRenderer.DrawText(g, Center, f, new Rectangle(0, (int)(Height / 2f - 34), Width, 50), Theme.Text, TextFormatFlags.HorizontalCenter);
            using (var f = Theme.F(9.5f))
                TextRenderer.DrawText(g, Sub, f, new Rectangle(0, (int)(Height / 2f + 14), Width, 24), Theme.Muted, TextFormatFlags.HorizontalCenter);
        }
    }

    // ------------------------------------------------------------------ program
    static class Program
    {
        [STAThread]
        static void Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            string preview = args.Length > 1 && args[0] == "--preview" ? args[1] : null;   // design preview only

            Theme.Load();
            Application.Run(new MainForm(preview, args.Length > 2 && args[2] == "ar", args.Length > 3 ? args[3] : null));
        }

        static bool IsAdmin()
        {
            try { return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); }
            catch { return false; }
        }
    }

    // ------------------------------------------------------------------ main window
    class MainForm : Form
    {
        const int W = 520, H = 720, Pad = 40;
        const int DashW = 1180, DashH = 740;
        const int ExpectedChecks = 113;

        readonly Str s = new Str();
        readonly string outputDir;
        Panel header, body;
        Label langBtn, themeBtn, closeBtn, minBtn;

        // state
        enum Stage { Welcome, Scanning, Result, History }
        Stage stage = Stage.Welcome;
        string reportLabel = "";
        bool consent, fileScan = true;
        string jsonPath;
        Report report; string dashPage = "overview"; bool exporting;
        int done, analysed; int phase; /* 0 checks, 1 analysis, 2 report */ string current = "";
        int score = -1, nFail, nWarn, nPass; string rating = "";
        string htmlPath, tempScript, logFile;
        FileStream logStream; StreamReader logReader; Timer poll; string partial = "";
        Process proc;
        readonly System.Collections.Generic.List<string> output = new System.Collections.Generic.List<string>(); DateTime started; string failure = "";
        static string ErrorLog { get { return Path.Combine(Path.GetDirectoryName(Theme.SettingsFile), "last-error.log"); } }

        [DllImport("user32.dll")] static extern bool ReleaseCapture();
        [DllImport("user32.dll")] static extern IntPtr SendMessage(IntPtr h, int msg, int wp, int lp);

        protected override CreateParams CreateParams
        {
            get { var cp = base.CreateParams; cp.ClassStyle |= 0x20000; /* CS_DROPSHADOW */ return cp; }
        }

        public MainForm(string preview, bool ar, string previewJsonPath = null)
        {
            s.Ar = ar;
            Text = "SecuLens";
            FormBorderStyle = FormBorderStyle.None;
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(W, H);
            BackColor = Theme.Bg; ForeColor = Theme.Text;
            DoubleBuffered = true;
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

            outputDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "SecuLens Reports");

            BuildHeader();
            body = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Bg };
            Controls.Add(body); body.BringToFront();
            Resize += delegate { ApplyRegion(); };
            ApplyRegion();

            if (preview == "scanning") { stage = Stage.Scanning; done = 19; current = "Credential Guard"; }
            else if (preview == "analysis") { stage = Stage.Scanning; done = 45; phase = 1; analysed = 4; current = "Analysing: Failed logons"; }
            else if (preview == "result") { stage = Stage.Result; score = 62; rating = "Fair"; nFail = 4; nWarn = 11; nPass = 30; }
            else if (preview == "dashboard" && previewJsonPath != null) { stage = Stage.Result; jsonPath = previewJsonPath; score = 1; }
            Render();
            Shown += delegate { ActiveControl = null; };

            FormClosing += delegate { try { if (proc != null && !proc.HasExited) proc.Kill(); } catch { } CleanupTemp(); };
        }

        void ApplyRegion()
        {
            using (var p = Theme.Round(new RectangleF(0, 0, Width, Height), 14)) Region = new Region(p);
        }

        // ---------------- header (custom title bar)
        void BuildHeader()
        {
            header = new Panel { Dock = DockStyle.Top, Height = 64, BackColor = Theme.Bg };
            header.Paint += (o, e) =>
            {
                var g = e.Graphics; Theme.Hq(g);
                Theme.DrawLogo(g, 22, 16, 32);
                using (var f = Theme.F(12f, FontStyle.Bold)) TextRenderer.DrawText(g, "SecuLens", f, new Point(62, 15), Theme.Text);
                using (var f = Theme.F(7.5f)) TextRenderer.DrawText(g, "ENDPOINT SECURITY", f, new Point(64, 36), Theme.Muted);
                using (var pen = new Pen(Theme.Border)) g.DrawLine(pen, 0, 63, header.Width, 63);
                // thin accent line at the top
                using (var b = new LinearGradientBrush(new Rectangle(0, 0, header.Width, 3), Theme.Accent, Color.FromArgb(0, Theme.Accent), 0f)) g.FillRectangle(b, 0, 0, header.Width, 3);
            };
            MouseEventHandler drag = (o, e) => { if (e.Button == MouseButtons.Left) { ReleaseCapture(); SendMessage(Handle, 0xA1, 0x2, 0); } };
            header.MouseDown += drag;

            closeBtn = HeaderIcon("✕", W - 48); closeBtn.Click += delegate { Close(); };
            closeBtn.MouseEnter += delegate { closeBtn.BackColor = Theme.StatusFill("Fail"); closeBtn.ForeColor = Color.White; }; closeBtn.MouseLeave += delegate { closeBtn.BackColor = Theme.Bg; closeBtn.ForeColor = Theme.Muted; };
            minBtn = HeaderIcon("—", W - 88); minBtn.Click += delegate { WindowState = FormWindowState.Minimized; };
            minBtn.MouseEnter += delegate { minBtn.BackColor = Theme.Surface2; }; minBtn.MouseLeave += delegate { minBtn.BackColor = Theme.Bg; };
            langBtn = HeaderIcon("ع", W - 136); langBtn.Width = 40; langBtn.Font = Theme.F(10f, FontStyle.Bold);
            langBtn.Click += delegate { s.Ar = !s.Ar; Render(); };
            langBtn.MouseEnter += delegate { langBtn.BackColor = Theme.Surface2; }; langBtn.MouseLeave += delegate { langBtn.BackColor = Theme.Bg; };
            themeBtn = HeaderIcon("", W - 180); themeBtn.Font = new Font("Segoe UI Symbol", 11f);
            themeBtn.Click += delegate { Theme.Dark = !Theme.Dark; Theme.Save(); ApplyTheme(); Render(); };
            themeBtn.MouseEnter += delegate { themeBtn.BackColor = Theme.Surface2; }; themeBtn.MouseLeave += delegate { themeBtn.BackColor = Theme.Bg; };
            // keep the window buttons pinned to the right edge whatever the window size (welcome, scan, dashboard)
            header.Resize += delegate { PlaceHeaderButtons(); };
            Controls.Add(header);
            PlaceHeaderButtons();
        }

        void ApplyTheme()
        {
            BackColor = Theme.Bg; ForeColor = Theme.Text; header.BackColor = Theme.Bg; body.BackColor = Theme.Bg;
            foreach (Control c in header.Controls) { c.BackColor = Theme.Bg; c.ForeColor = Theme.Muted; }
            header.Invalidate();
        }

        void PlaceHeaderButtons()
        {
            int w = header.ClientSize.Width;
            closeBtn.Left = w - 48; minBtn.Left = w - 88; langBtn.Left = w - 136; themeBtn.Left = w - 178;
            closeBtn.BringToFront(); minBtn.BringToFront(); langBtn.BringToFront(); themeBtn.BringToFront();
        }

        Label HeaderIcon(string text, int x)
        {
            var l = new Label { Text = text, Location = new Point(x, 14), Size = new Size(36, 36), TextAlign = ContentAlignment.MiddleCenter,
                ForeColor = Theme.Muted, BackColor = Theme.Bg, Font = Theme.F(10f), Cursor = Cursors.Hand };
            header.Controls.Add(l); return l;
        }

        // ---------------- rendering per stage
        void Render()
        {
            langBtn.Text = s.Ar ? "EN" : "ع"; themeBtn.Text = Theme.Dark ? "\u2600" : "\u263E";
            body.SuspendLayout();
            foreach (var c in body.Controls.Cast<Control>().ToArray()) c.Dispose();   // also removes them from the form
            body.Controls.Clear();
            body.RightToLeft = s.Ar ? RightToLeft.Yes : RightToLeft.No;
            bool dash = stage == Stage.Result && score >= 0 && LoadReport();
            var want = dash ? new Size(DashW, DashH) : new Size(W, H);
            if (ClientSize != want)
            {
                var scr = Screen.FromControl(this).WorkingArea;
                ClientSize = new Size(Math.Min(want.Width, scr.Width - 20), Math.Min(want.Height, scr.Height - 20));
                Location = new Point(scr.Left + (scr.Width - Width) / 2, scr.Top + (scr.Height - Height) / 2);
            }
            if (dash) { body.RightToLeft = RightToLeft.No; body.Controls.Add(new Dashboard(report, s, dashPage, DashAction, p => dashPage = p)); body.ResumeLayout(); return; }
            if (stage == Stage.Welcome) RenderWelcome();
            else if (stage == Stage.Scanning) RenderScanning();
            else if (stage == Stage.History) RenderHistory();
            else RenderResult();
            body.ResumeLayout();
        }

        Label Text1(string text, int y, float size, FontStyle st, Color c, int h, ContentAlignment align = ContentAlignment.TopCenter)
        {
            var l = new Label { Text = text, Location = new Point(Pad, y), Size = new Size(W - Pad * 2, h), Font = Theme.F(size, st),
                ForeColor = c, BackColor = Color.Transparent, TextAlign = align };
            body.Controls.Add(l); return l;
        }

        void RenderWelcome()
        {
            var hero = new Panel { Location = new Point(0, 24), Size = new Size(W, 96), BackColor = Theme.Bg };
            hero.Paint += (o, e) =>
            {
                var g = e.Graphics; Theme.Hq(g);
                float cx = W / 2f;
                using (var glow = new GraphicsPath())
                {
                    glow.AddEllipse(cx - 70, -10, 140, 120);
                    using (var pb = new PathGradientBrush(glow) { CenterColor = Color.FromArgb(70, Theme.Accent), SurroundColors = new[] { Color.FromArgb(0, Theme.Accent) } })
                        g.FillPath(pb, glow);
                }
                Theme.DrawLogo(g, cx - 36, 12, 72);
            };
            body.Controls.Add(hero);

            Text1(s.T("Security health check", "فحص صحة الأمان"), 132, 19f, FontStyle.Bold, Theme.Text, 40);
            Text1(s.T("A quick, read-only review of this computer's protection.", "مراجعة سريعة للقراءة فقط لحماية هذا الجهاز."), 174, 10f, FontStyle.Regular, Theme.Muted, 24);

            // trust card
            var card = new Panel { Location = new Point(Pad, 216), Size = new Size(W - Pad * 2, 132), BackColor = Theme.Bg };
            string[][] rows = {
                new[] { s.T("Read-only scan", "فحص للقراءة فقط"), s.T("The scan changes nothing on your device", "الفحص لا يغيّر أي شيء في جهازك") },
                new[] { s.T("Nothing installed", "لا يتم تثبيت أي شيء"), s.T("Closes completely when you are done", "يُغلق بالكامل عند الانتهاء") },
                new[] { s.T("Your report stays here", "التقرير يبقى عندك"), s.T("Saved to Documents\\SecuLens Reports", "يُحفظ في Documents\\SecuLens Reports") } };
            card.Paint += (o, e) =>
            {
                var g = e.Graphics; Theme.Hq(g);
                using (var p = Theme.Round(new RectangleF(0.5f, 0.5f, card.Width - 1, card.Height - 1), 14))
                {
                    using (var b = new SolidBrush(Theme.Surface)) g.FillPath(b, p);
                    using (var pen = new Pen(Theme.Border)) g.DrawPath(pen, p);
                }
                for (int i = 0; i < 3; i++)
                {
                    int y = 16 + i * 38;
                    float ix = s.Ar ? card.Width - 40 : 18;
                    using (var b = new SolidBrush(Theme.AccentSoft)) g.FillEllipse(b, ix, y + 2, 22, 22);
                    using (var pen = new Pen(Theme.Accent, 2f) { StartCap = LineCap.Round, EndCap = LineCap.Round })
                        g.DrawLines(pen, new[] { new PointF(ix + 6.5f, y + 13), new PointF(ix + 9.5f, y + 16), new PointF(ix + 15.5f, y + 9) });
                    var tf = TextFormatFlags.Left; var tx = 52;
                    if (s.Ar) { tf = TextFormatFlags.Right | TextFormatFlags.RightToLeft; tx = 16; }
                    using (var f = Theme.F(9.5f, FontStyle.Bold)) TextRenderer.DrawText(g, rows[i][0], f, new Rectangle(tx, y - 1, card.Width - 68, 18), Theme.Text, tf);
                    using (var f = Theme.F(8.5f)) TextRenderer.DrawText(g, rows[i][1], f, new Rectangle(tx, y + 15, card.Width - 68, 16), Theme.Muted, tf);
                }
            };
            body.Controls.Add(card);

            Text1(s.T("Report label (optional)", "عنوان التقرير (اختياري)"), 368, 9f, FontStyle.Bold, Theme.Muted, 20, ContentAlignment.TopLeft);
            var input = new InputBox { Location = new Point(Pad, 390), Size = new Size(W - Pad * 2, 42) };
            input.Box.Text = reportLabel; input.Box.RightToLeft = s.Ar ? RightToLeft.Yes : RightToLeft.No;
            input.Box.TextChanged += delegate { reportLabel = input.Box.Text; };
            body.Controls.Add(input);

            var chk = new ConsentCheck { Location = new Point(Pad, 446), Size = new Size(W - Pad * 2, 40), Rtl = s.Ar,
                Text = s.T("I own this device or I'm authorized to check it.", "أملك هذا الجهاز أو لدي تفويض بفحصه.") };
            body.Controls.Add(chk);
            int y2 = 490;
            var fsChk = new ConsentCheck { Location = new Point(Pad, y2), Size = new Size(W - Pad * 2, 36), Rtl = s.Ar,
                Text = s.T("Also look for exposed secret files (file names only)", "فحص ملفات الأسرار المكشوفة (أسماء الملفات فقط)") };
            fsChk.Checked = fileScan; fsChk.CheckedChanged += delegate { fileScan = fsChk.Checked; };
            body.Controls.Add(fsChk); y2 += 40;

            var start = new FlatButton { Text = s.T("Start scan", "ابدأ الفحص"), Location = new Point(Pad, Math.Max(y2 + 4, 534)), Size = new Size(W - Pad * 2, 48), Enabled = consent };
            chk.Checked = consent;
            chk.CheckedChanged += delegate { consent = chk.Checked; start.Enabled = consent; };
            start.Click += delegate { if (consent) StartScan(); };
            body.Controls.Add(start);

            var prev = new FlatButton { Primary = false, Text = s.T("Previous reports", "التقارير السابقة"), Location = new Point(Pad, start.Bottom + 10), Size = new Size(W - Pad * 2, 42), Enabled = ReportFiles().Any() };
            prev.Click += delegate { stage = Stage.History; Render(); };
            body.Controls.Add(prev);
        }

        // ---------------- previous reports
        IEnumerable<string> ReportFiles()
        {
            try { return Directory.Exists(outputDir) ? Directory.GetFiles(outputDir, "SecuLens-Report-*.json").OrderByDescending(f => Regex.Match(f, "\\d{8}-\\d{4}(?=\\.json$)").Value) : Enumerable.Empty<string>(); }
            catch { return Enumerable.Empty<string>(); }
        }

        void RenderHistory()
        {
            Text1(s.T("Previous reports", "التقارير السابقة"), 24, 18f, FontStyle.Bold, Theme.Text, 36);
            Text1(s.T("Open a saved report without a new scan.", "افتح تقريرًا محفوظًا دون فحص جديد."), 62, 9.5f, FontStyle.Regular, Theme.Muted, 24);
            var clip = new Panel { Location = new Point(Pad, 100), Size = new Size(W - Pad * 2, 480), BackColor = Theme.Bg, RightToLeft = RightToLeft.No };
            var list = new Panel { AutoScroll = true, BackColor = Theme.Bg, Location = Point.Empty, Size = new Size(clip.Width - 14 + SystemInformation.VerticalScrollBarWidth, clip.Height) };
            var view = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Bg }; view.Controls.Add(list);
            clip.Controls.Add(view); clip.Controls.Add(new DarkScroll(list) { Dock = DockStyle.Right });
            int y = 0, rowW = clip.Width - 16;
            foreach (var path in ReportFiles().Take(100))
            {
                string sum, pc, at, rt; int sc;
                try
                {
                    string t = File.ReadAllText(path);
                    at = Regex.Match(t, "\"generatedAt\":\\s*\"([^\"]+)").Groups[1].Value; pc = Regex.Match(t, "\"computerName\":\\s*\"([^\"]*)").Groups[1].Value;
                    sum = Regex.Match(t, "\"summary\":\\s*\\{[^}]*\\}").Value;
                    if (at.Length < 16 || !int.TryParse(Regex.Match(sum, "\"score\":\\s*(\\d+)").Groups[1].Value, out sc)) continue;   // not a complete report
                    rt = Regex.Match(sum, "\"rating\":\\s*\"([^\"]*)").Groups[1].Value;
                }
                catch { continue; }
                string file = path, when = at.Substring(0, 16).Replace("T", "  "); int score1 = sc;
                var col = rt == "Good" ? Theme.Green : rt == "Fair" ? Theme.Amber : Theme.Red;
                var row = new Panel { Location = new Point(0, y), Size = new Size(rowW, 58), BackColor = Theme.Bg, Cursor = Cursors.Hand };
                bool hot = false;
                row.MouseEnter += delegate { hot = true; row.Invalidate(); }; row.MouseLeave += delegate { hot = false; row.Invalidate(); };
                row.Paint += (o, e) =>
                {
                    var g = e.Graphics; Theme.Hq(g);
                    using (var p = Theme.Round(new RectangleF(0.5f, 0.5f, row.Width - 1, row.Height - 1), 12))
                    {
                        using (var b = new SolidBrush(hot ? Theme.Surface2 : Theme.Surface)) g.FillPath(b, p);
                        using (var pen = new Pen(hot ? Theme.Accent : Theme.Border)) g.DrawPath(pen, p);
                    }
                    var tf = (s.Ar ? TextFormatFlags.Right : TextFormatFlags.Left) | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix;
                    int tx = s.Ar ? 90 : 16;
                    using (var f = Theme.F(10f, FontStyle.Bold)) TextRenderer.DrawText(g, when, f, new Rectangle(tx, 9, row.Width - 106, 20), Theme.Text, tf);
                    using (var f = Theme.F(8.5f)) TextRenderer.DrawText(g, pc, f, new Rectangle(tx, 31, row.Width - 106, 18), Theme.Muted, tf);
                    using (var f = Theme.F(16f, FontStyle.Bold)) TextRenderer.DrawText(g, score1.ToString(), f, new Rectangle(s.Ar ? 12 : row.Width - 76, 0, 64, row.Height), Theme.Ink(col), TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
                };
                row.Click += delegate { OpenReport(file); };
                list.Controls.Add(row); y += 66;
            }
            if (y == 0) Text1(s.T("No saved reports were found.", "لا توجد تقارير محفوظة."), 240, 10f, FontStyle.Regular, Theme.Muted, 24);
            else body.Controls.Add(clip);
            var back = new FlatButton { Primary = false, Text = s.T("Back", "رجوع"), Location = new Point(Pad, 596), Size = new Size(W - Pad * 2, 42) };
            back.Click += delegate { stage = Stage.Welcome; Render(); };
            body.Controls.Add(back);
        }

        void OpenReport(string path)
        {
            Report loaded;
            try { loaded = Report.Load(path); }
            catch { MessageBox.Show(s.T("This report could not be opened.", "تعذّر فتح هذا التقرير."), "SecuLens", MessageBoxButtons.OK, MessageBoxIcon.Warning); return; }
            report = loaded; jsonPath = path; string h = Path.ChangeExtension(path, ".html"); htmlPath = File.Exists(h) ? h : null;
            score = report.Score; rating = report.Rating; nFail = report.Fail; nWarn = report.Warn; nPass = report.Pass;
            dashPage = "overview"; stage = Stage.Result; Render();
        }

        Ring ring; Label currentLbl, countLbl;
        void RenderScanning()
        {
            Text1(s.T("Checking your device", "جارٍ فحص جهازك"), 40, 18f, FontStyle.Bold, Theme.Text, 36);
            Text1(s.T("This usually takes under a minute.", "يستغرق عادةً أقل من دقيقة."), 78, 10f, FontStyle.Regular, Theme.Muted, 24);
            ring = new Ring { Location = new Point((W - 240) / 2, 128), Size = new Size(240, 240), Spin = true };
            body.Controls.Add(ring);
            currentLbl = Text1("", 392, 11f, FontStyle.Bold, Theme.Text, 26);
            countLbl = Text1("", 420, 9f, FontStyle.Regular, Theme.Muted, 22);
            var note = new Panel { Location = new Point(Pad, 470), Size = new Size(W - Pad * 2, 64), BackColor = Theme.Bg };
            note.Paint += (o, e) =>
            {
                var g = e.Graphics; Theme.Hq(g);
                using (var p = Theme.Round(new RectangleF(0.5f, 0.5f, note.Width - 1, note.Height - 1), 12)) using (var b = new SolidBrush(Theme.Surface)) g.FillPath(b, p);
                var tf = TextFormatFlags.WordBreak | TextFormatFlags.VerticalCenter | (s.Ar ? TextFormatFlags.Right | TextFormatFlags.RightToLeft : TextFormatFlags.Left);
                using (var f = Theme.F(8.5f)) TextRenderer.DrawText(g, s.T("You can keep working. The scan only reads settings and does not slow down your computer.",
                    "يمكنك مواصلة العمل. الفحص يقرأ الإعدادات فقط ولا يبطئ جهازك."), f, new Rectangle(16, 0, note.Width - 32, note.Height), Theme.Muted, tf);
            };
            body.Controls.Add(note);
            UpdateScanUi();
        }

        void UpdateScanUi()
        {
            if (ring == null || ring.IsDisposed) return;
            // Checks fill 0-80%, root-cause analysis 80-94%, writing the report 95-99%. 100% only when the report is saved.
            float v = phase == 0 ? 0.80f * Math.Min(1f, done / (float)ExpectedChecks)
                    : phase == 1 ? 0.80f + Math.Min(0.14f, analysed * 0.018f)
                    : 0.97f;
            ring.Value = v; ring.Center = ((int)(v * 100)) + "%"; ring.Sub = s.T("complete", "مكتمل"); ring.Invalidate();
            currentLbl.Text = s.D(current);
            countLbl.Text = phase == 0 ? s.T("Step 1 of 3 - check " + Math.Min(done, ExpectedChecks) + " of " + ExpectedChecks, "المرحلة 1 من 3 - الفحص " + Math.Min(done, ExpectedChecks) + " من " + ExpectedChecks)
                          : phase == 1 ? s.T("Step 2 of 3 - finding root causes", "المرحلة 2 من 3 - تحليل الأسباب")
                          : s.T("Step 3 of 3 - writing the report", "المرحلة 3 من 3 - إعداد التقرير");
        }

        void RenderResult()
        {
            if (score < 0)
            {
                Text1(s.T("The scan could not finish", "تعذّر إكمال الفحص"), 120, 18f, FontStyle.Bold, Theme.Text, 36);
                Text1(output.Count > 0 ? s.T("The scan started but stopped because of an error.", "بدأ الفحص ثم توقف بسبب خطأ.") : s.T("Please run the app again and approve the administrator prompt.", "أعد تشغيل التطبيق ووافق على نافذة صلاحيات المدير."), 164, 10f, FontStyle.Regular, Theme.Muted, 48);
                if (failure.Length > 0)
                {
                    body.Controls.Add(new Label { Text = s.T("Error: ", "الخطأ: ") + s.Num(failure), UseMnemonic = false, Font = Theme.F(9.5f), ForeColor = Theme.Ink(Theme.Red), Location = new Point(Pad, 306), Size = new Size(W - Pad * 2, 84), TextAlign = ContentAlignment.TopCenter, RightToLeft = s.Ar ? RightToLeft.Yes : RightToLeft.No });
                    if (File.Exists(ErrorLog))
                    {
                        var log = new FlatButton { Primary = false, Text = s.T("Open error log", "فتح سجل الخطأ"), Location = new Point(Pad, 400), Size = new Size(W - Pad * 2, 42) };
                        log.Click += delegate { try { Process.Start("notepad.exe", "\"" + ErrorLog + "\""); } catch { } };
                        body.Controls.Add(log);
                    }
                }
                var retry = new FlatButton { Text = s.T("Try again", "إعادة المحاولة"), Location = new Point(Pad, 240), Size = new Size(W - Pad * 2, 48) };
                retry.Click += delegate { stage = Stage.Welcome; Render(); };
                body.Controls.Add(retry);
                return;
            }
            Color acc = rating == "Good" ? Theme.Green : rating == "Fair" ? Theme.Amber : Theme.Red;
            string rt = rating == "Good" ? s.T("Good", "جيد") : rating == "Fair" ? s.T("Fair", "متوسط") : rating == "Poor" ? s.T("Poor", "ضعيف") : s.T("Critical", "حرج");
            Text1(s.T("Scan complete", "اكتمل الفحص"), 28, 18f, FontStyle.Bold, Theme.Text, 36);
            var r = new Ring { Location = new Point((W - 220) / 2, 76), Size = new Size(220, 220), Value = score / 100f, Center = score.ToString(), Sub = s.T("out of 100", "من 100"), Accent = acc };
            body.Controls.Add(r);
            Text1(rt, 306, 11f, FontStyle.Bold, Theme.Ink(acc), 26);

            // stat tiles
            var tiles = new Panel { Location = new Point(Pad, 346), Size = new Size(W - Pad * 2, 86), BackColor = Theme.Bg };
            tiles.Paint += (o, e) =>
            {
                var g = e.Graphics; Theme.Hq(g);
                int gap = 12, tw = (tiles.Width - gap * 2) / 3;
                var items = new[] {
                    Tuple.Create(nFail, s.T("Critical", "حرجة"), Theme.Red),
                    Tuple.Create(nWarn, s.T("To improve", "للتحسين"), Theme.Amber),
                    Tuple.Create(nPass, s.T("Passed", "سليمة"), Theme.Green) };
                for (int i = 0; i < 3; i++)
                {
                    int idx = s.Ar ? 2 - i : i;
                    var rr = new RectangleF(i * (tw + gap) + 0.5f, 0.5f, tw - 1, tiles.Height - 1);
                    using (var p = Theme.Round(rr, 12))
                    {
                        using (var b = new SolidBrush(Theme.Surface)) g.FillPath(b, p);
                        using (var pen = new Pen(Theme.Border)) g.DrawPath(pen, p);
                    }
                    using (var b = new SolidBrush(items[idx].Item3)) g.FillEllipse(b, rr.X + tw / 2f - 3, 14, 6, 6);
                    using (var f = Theme.F(18f, FontStyle.Bold)) TextRenderer.DrawText(g, items[idx].Item1.ToString(), f, new Rectangle((int)rr.X, 22, tw, 32), Theme.Text, TextFormatFlags.HorizontalCenter);
                    using (var f = Theme.F(8.5f)) TextRenderer.DrawText(g, items[idx].Item2, f, new Rectangle((int)rr.X, 56, tw, 18), Theme.Muted, TextFormatFlags.HorizontalCenter);
                }
            };
            body.Controls.Add(tiles);

            var open = new FlatButton { Text = s.T("View full report", "عرض التقرير الكامل"), Location = new Point(Pad, 452), Size = new Size(W - Pad * 2, 48), Enabled = htmlPath != null || stage == Stage.Result };
            open.Click += delegate { OpenHtml(); };
            body.Controls.Add(open);
            var folder = new FlatButton { Primary = false, Text = s.T("Open folder", "فتح المجلد"), Location = new Point(Pad, 512), Size = new Size(W - Pad * 2, 44) };
            folder.Click += delegate { try { Process.Start("explorer.exe", "\"" + outputDir + "\""); } catch { } };
            body.Controls.Add(folder);
        }

        bool LoadReport()
        {
            if (report != null) return true;
            if (jsonPath == null || !File.Exists(jsonPath)) return false;
            try { report = Report.Load(jsonPath); return true; } catch { return false; }
        }

        void DashAction(string key)
        {
            if (key == "html") OpenHtml();
            else if (key == "pdf") ExportPdf();
            else if (key == "history") { stage = Stage.History; Render(); }
            else if (key == "folder") { try { Process.Start("explorer.exe", "\"" + outputDir + "\""); } catch { } }
            else if (key == "close") Close();
            else if (key == "rescan") { report = null; jsonPath = null; htmlPath = null; score = -1; dashPage = "overview"; stage = Stage.Welcome; Render(); }
        }

        void OpenHtml()
        {
            string h = htmlPath ?? (jsonPath != null ? Path.ChangeExtension(jsonPath, ".html") : null);
            try
            {
                string page = !s.Ar && h != null && File.Exists(h) ? File.ReadAllText(h) : null;
                var mark = new Regex("(<html lang=\"en\" data-theme=\")(dark|light)\"");
                if (page != null && page.Contains("/*report-css*/") && mark.IsMatch(page))
                {
                    // the scan wrote the English page: only switch its colours to the theme in use
                    string themed = mark.Replace(page, "${1}" + (Theme.Dark ? "dark" : "light") + "\"", 1);
                    if (themed != page) File.WriteAllText(h, themed, new System.Text.UTF8Encoding(false));
                }
                else if (jsonPath != null && LoadReport())
                {
                    // Arabic page, or a report saved by an older version: created here from the saved results
                    h = Path.Combine(Path.GetDirectoryName(jsonPath), Path.GetFileNameWithoutExtension(jsonPath) + (s.Ar ? "-ar" : "-en") + ".html");
                    File.WriteAllText(h, ReportExport.Html(report, s, Theme.Dark), new System.Text.UTF8Encoding(false));
                }
                if (h != null) Process.Start(h);
            }
            catch (Exception ex) { MessageBox.Show(s.T("The report could not be opened: ", "تعذّر فتح التقرير: ") + ex.Message, "SecuLens", MessageBoxButtons.OK, MessageBoxIcon.Warning); }
        }

        void ExportPdf()
        {
            if (report == null || exporting) return;
            string target;
            using (var d = new SaveFileDialog { Filter = "PDF|*.pdf", DefaultExt = "pdf", InitialDirectory = Directory.Exists(outputDir) ? outputDir : "", FileName = Path.GetFileNameWithoutExtension(jsonPath ?? "SecuLens-Report") + (s.Ar ? "-ar" : "") + ".pdf" })
            { if (d.ShowDialog(this) != DialogResult.OK) return; target = d.FileName; }
            exporting = true; UseWaitCursor = true;
            string html = ReportExport.Html(report, s, false, true);   // paper is always light
            System.Threading.ThreadPool.QueueUserWorkItem(delegate
            {
                string err = ReportExport.Pdf(html, target);
                try
                {
                    BeginInvoke((Action)delegate
                    {
                        exporting = false; UseWaitCursor = false;
                        if (err == null) { try { Process.Start(target); } catch { } }
                        else MessageBox.Show(err == "browser" ? s.T("PDF export needs Microsoft Edge or Google Chrome.", "يحتاج تصدير PDF إلى Microsoft Edge أو Google Chrome.")
                            : s.T("The PDF could not be created: ", "تعذّر إنشاء ملف PDF: ") + err, "SecuLens", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    });
                }
                catch (InvalidOperationException) { }   // window closed meanwhile
            });
        }

        // ---------------- scan process
        void StartScan()
        {
            stage = Stage.Scanning; done = 0; analysed = 0; phase = 0; current = s.T("Preparing...", "جارٍ التحضير..."); score = -1; htmlPath = null; jsonPath = null; report = null; dashPage = "overview"; output.Clear(); failure = ""; started = DateTime.Now;
            Render();
            try
            {
                Directory.CreateDirectory(outputDir);
                tempScript = Path.Combine(Path.GetTempPath(), "SecuLens-Agent-" + Guid.NewGuid().ToString("N") + ".ps1");
                using (var rs = Assembly.GetExecutingAssembly().GetManifestResourceStream("agent.ps1"))
                using (var f = File.Create(tempScript)) rs.CopyTo(f);

                string label = reportLabel.Trim().Replace("\"", "'");
                if (label.Length == 0) label = "Not specified";
                logFile = Path.Combine(Path.GetTempPath(), "SecuLens-" + Guid.NewGuid().ToString("N") + ".log");
                File.WriteAllText(logFile, "");
                string q = "'" + tempScript.Replace("'", "''") + "'";
                string cmd = "& " + q + " -Yes -NoOpen -ReportLabel '" + label.Replace("'", "''") + "' -OutputDir '" + outputDir.Replace("'", "''") + "' -Theme " + (Theme.Dark ? "Dark" : "Light");
                // the administrator prompt may be approved with another account: tell the scan whose settings to check
                try { cmd += " -TargetSid " + WindowsIdentity.GetCurrent().User.Value; } catch { }
                if (!fileScan) cmd += " -SkipFileScan";
                cmd += " *> '" + logFile.Replace("'", "''") + "'";
                var psi = new ProcessStartInfo("powershell.exe",
                    "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -Command \"" + cmd + "\"")
                { UseShellExecute = true, Verb = "runas", WindowStyle = ProcessWindowStyle.Hidden };
                proc = Process.Start(psi);   // Windows shows the UAC prompt here
                logStream = new FileStream(logFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                logReader = new StreamReader(logStream, System.Text.Encoding.UTF8, true);
                poll = new Timer { Interval = 150 };
                poll.Tick += delegate { Drain(); if (proc != null && proc.HasExited) { poll.Stop(); Drain(); OnDone(); } };
                poll.Start();
            }
            catch (System.ComponentModel.Win32Exception)
            {
                CleanupTemp(); proc = null; stage = Stage.Welcome; Render();
                MessageBox.Show(s.T("Administrator permission is needed to read this computer's security settings.",
                    "صلاحيات المدير مطلوبة لقراءة إعدادات الأمان في هذا الجهاز."), "SecuLens", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            catch (Exception ex) { output.Add(ex.Message); OnDone(); }
        }

        void OnLine(string line)
        {
            output.Add(line);
            string t = line.Trim(); Match m;
            if (t.StartsWith("[..]")) { done++; current = t.Substring(4).Trim(); UpdateScanUi(); }
            else if (t.StartsWith("[>>]")) { phase = 1; analysed++; current = s.T("Analysing: ", "تحليل: ") + s.D(t.Substring(4).Replace("Investigating:", "").Replace("|", " / ").Trim()); UpdateScanUi(); }
            else if (t.StartsWith("[##]")) { phase = 2; current = s.T("Preparing your report...", "جارٍ إعداد التقرير..."); UpdateScanUi(); }
            else if ((m = Regex.Match(t, @"Score:\s*(\d+)/100\s*\(([^)]+)\)\s*-\s*(\d+) fail,\s*(\d+) warning,\s*(\d+) pass")).Success)
            {
                score = int.Parse(m.Groups[1].Value); rating = m.Groups[2].Value;
                nFail = int.Parse(m.Groups[3].Value); nWarn = int.Parse(m.Groups[4].Value); nPass = int.Parse(m.Groups[5].Value);
            }
            else if (t.EndsWith(".html", StringComparison.OrdinalIgnoreCase) && File.Exists(t)) htmlPath = t;
            else if (t.IndexOf(".json", StringComparison.OrdinalIgnoreCase) > 0 && t.Contains(":\\"))
            { var pth = t.Substring(0, t.IndexOf(".json", StringComparison.OrdinalIgnoreCase) + 5).Trim(); if (File.Exists(pth)) jsonPath = pth; }
        }

        void Drain()
        {
            if (logReader == null) return;
            string chunk = logReader.ReadToEnd();
            if (chunk.Length == 0) return;
            chunk = partial + chunk.Replace("\r", "");
            int last = chunk.LastIndexOf('\n');
            if (last < 0) { partial = chunk; return; }
            partial = chunk.Substring(last + 1);
            foreach (var line in chunk.Substring(0, last).Split('\n')) OnLine(line);
        }

        void OnDone()
        {
            if (partial.Length > 0) { OnLine(partial); partial = ""; }
            proc = null; CleanupTemp();
            if (score < 0) LogFailure();
            if (score < 0 || jsonPath == null) FindSaved();
            stage = Stage.Result; Render();
        }

        /// <summary>The scan ended without a result line: keep the real error.</summary>
        void LogFailure()
        {
            var lines = output.Select(x => x.Trim()).Where(x => x.Length > 0).ToList();
            int at = lines.FindIndex(x => Regex.IsMatch(x, @"^At (line:|[A-Za-z]:\\)"));
            failure = at > 0 ? lines[at - 1] : lines.LastOrDefault(x => !x.StartsWith("[")) ?? s.T("The scan stopped without a message.", "توقف الفحص دون رسالة.");
            if (failure.Length > 220) failure = failure.Substring(0, 220) + "...";
            try { Directory.CreateDirectory(Path.GetDirectoryName(ErrorLog)); File.WriteAllLines(ErrorLog, new[] { "SecuLens " + Assembly.GetExecutingAssembly().GetName().Version.ToString(3) + "  " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") }.Concat(output)); } catch { }
        }

        /// <summary>Shows the results of this scan when they were saved but the output did not say so.</summary>
        void FindSaved()
        {
            try
            {
                var saved = new DirectoryInfo(outputDir).GetFiles("SecuLens-Report-" + Environment.MachineName + "-*.json").Where(f => f.LastWriteTime >= started).OrderByDescending(f => f.LastWriteTime).FirstOrDefault();
                if (saved == null) return;
                var r = Report.Load(saved.FullName); if (r.Summary == null || r.Findings.Count == 0) return;
                report = r; jsonPath = saved.FullName; score = r.Score; rating = r.Rating; nFail = r.Fail; nWarn = r.Warn; nPass = r.Pass;
            }
            catch { }
        }

        void CleanupTemp()
        {
            try { if (logReader != null) { logReader.Dispose(); logReader = null; } } catch { }
            try { if (tempScript != null && File.Exists(tempScript)) File.Delete(tempScript); } catch { }
            try { if (logFile != null && File.Exists(logFile)) File.Delete(logFile); } catch { }
        }
    }
}
