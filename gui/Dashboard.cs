// In-app report dashboard: sidebar navigation + cards, charts and issue details.
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Linq;
using System.Windows.Forms;

namespace SecuLens
{
    // ---------------------------------------------------------------- report model (from the agent JSON)
    static class Txt { public static string E(string s) { return (s ?? "").Replace("&", "&&"); } }

    class Finding
    {
        public string NcaIds = "", CisIds = "";
        public string Category, Check, Status, Severity, Detail, RootCause, Why, Verify, Reference;
        public List<string> Evidence = new List<string>(), Steps = new List<string>();
        public double Weight = 2;
        /// <summary>False when Verify describes a menu or an action instead of a command that can be run.</summary>
        public bool VerifyIsCommand { get { return Verify.Length > 0 && !System.Text.RegularExpressions.Regex.IsMatch(Verify, "^(Run this check|Restore a test|Event ID|File >|Settings >|msinfo32 >)"); } }
    }

    class Report
    {
        public Dictionary<string, object> Raw, SysInfo, Summary;
        public List<Finding> Findings = new List<Finding>();
        public List<string[]> Software = new List<string[]>();
        public List<Ctl> Nca = new List<Ctl>(), Cis = new List<Ctl>();
        public class Ctl { public string Id, Status; public int Pct, P, W, F; }
        public class Chg { public string Check, From, To; public int Days; }
        public class Cmp
        {
            public DateTime BaseDate; public int BaseScore, Delta, Added, SameScore; public bool MethodChanged, AdminMismatch;
            public List<Chg> Fixed = new List<Chg>(), New = new List<Chg>(), Worse = new List<Chg>(), Improved = new List<Chg>(), Open = new List<Chg>();
            public List<string> NewChecks = new List<string>();
            public List<KeyValuePair<DateTime, int>> History = new List<KeyValuePair<DateTime, int>>();
        }
        public Cmp Comparison;
        static DateTime Dt(string v) { DateTime d; return DateTime.TryParse(v, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out d) ? d.ToLocalTime() : DateTime.MinValue; }
        public int Score, Fail, Warn, Pass; public string Rating = "", Label = "", ConsentBy = "", Agent = "", Generated = "";
        public int NcaPct, CisPct;

        static string S(Dictionary<string, object> d, string k) { object v; return d != null && d.TryGetValue(k, out v) && v != null ? Convert.ToString(v, System.Globalization.CultureInfo.InvariantCulture) : ""; }
        static Dictionary<string, object> D(Dictionary<string, object> d, string k) { object v; return d != null && d.TryGetValue(k, out v) ? v as Dictionary<string, object> : null; }
        static IEnumerable<object> A(Dictionary<string, object> d, string k) { object v; if (d != null && d.TryGetValue(k, out v) && v is System.Collections.IEnumerable && !(v is string)) foreach (var x in (System.Collections.IEnumerable)v) yield return x; }
        static int I(Dictionary<string, object> d, string k) { double r; double.TryParse(S(d, k), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out r); return (int)Math.Round(r); }

        public static Report Load(string path)
        {
            var js = new System.Web.Script.Serialization.JavaScriptSerializer { MaxJsonLength = int.MaxValue };
            var text = System.IO.File.ReadAllText(path).TrimStart('﻿');
            var raw = js.DeserializeObject(text) as Dictionary<string, object>;
            var r = new Report { Raw = raw, SysInfo = D(raw, "system"), Summary = D(raw, "summary") };
            r.Score = I(r.Summary, "score"); r.Rating = S(r.Summary, "rating"); r.Fail = I(r.Summary, "fail"); r.Warn = I(r.Summary, "warning"); r.Pass = I(r.Summary, "pass");
            var con = D(raw, "consent"); r.Label = S(con, "label"); r.ConsentBy = S(con, "by"); r.Agent = S(raw, "agent"); r.Generated = S(raw, "generatedAt");
            foreach (var o in A(raw, "findings"))
            {
                var f = o as Dictionary<string, object>; if (f == null) continue;
                var x = new Finding { Category = S(f, "category"), Check = S(f, "check"), Status = S(f, "status"), Severity = S(f, "severity"), Detail = S(f, "detail"),
                    RootCause = S(f, "rootCause"), Why = S(f, "why"), Verify = S(f, "verify"), Reference = S(f, "reference") };
                foreach (var e in A(f, "evidence")) x.Evidence.Add(Convert.ToString(e));
                foreach (var e in A(f, "steps")) x.Steps.Add(Convert.ToString(e));
                var ctl = D(f, "controls"); x.NcaIds = string.Join(", ", A(ctl, "ncaEcc").Select(Convert.ToString).ToArray()); x.CisIds = string.Join(", ", A(ctl, "cis").Select(Convert.ToString).ToArray());
                if (x.Steps.Count == 0 && S(f, "recommendation").Length > 0) x.Steps.Add(S(f, "recommendation"));
                double w; if (double.TryParse(S(f, "weight"), System.Globalization.NumberStyles.Any, System.Globalization.CultureInfo.InvariantCulture, out w)) x.Weight = w;
                r.Findings.Add(x);
            }
            foreach (var o in A(raw, "software")) { var sw = o as Dictionary<string, object>; if (sw != null) r.Software.Add(new[] { S(sw, "name"), S(sw, "version"), S(sw, "publisher") }); }
            var comp = D(raw, "compliance");
            foreach (var pair in new[] { Tuple.Create("ncaEcc", r.Nca), Tuple.Create("cis", r.Cis) })
            {
                var c = D(comp, pair.Item1);
                foreach (var o in A(c, "controls"))
                {
                    var cc = o as Dictionary<string, object>; if (cc == null) continue;
                    bool ok = S(cc, "passed").ToLower() == "true";
                    var st = S(cc, "status"); if (st.Length == 0) st = ok ? "compliant" : "non-compliant";   // reports before 3.0.2
                    pair.Item2.Add(new Ctl { Id = S(cc, "id"), Status = st, Pct = cc.ContainsKey("percent") ? I(cc, "percent") : (ok ? 100 : 0), P = I(cc, "pass"), W = I(cc, "warning"), F = I(cc, "fail") });
                }
                if (pair.Item1 == "ncaEcc") r.NcaPct = I(c, "percent"); else r.CisPct = I(c, "percent");
            }
            var cm = D(raw, "comparison");
            if (cm != null)
            {
                var c = new Cmp(); var bl = D(cm, "baseline");
                c.BaseDate = Dt(S(bl, "generated")); c.BaseScore = I(bl, "score"); c.Delta = I(cm, "scoreDelta"); c.Added = I(cm, "addedChecks"); c.SameScore = I(cm, "comparableScore");
                c.MethodChanged = S(cm, "methodChanged").ToLower() == "true"; c.AdminMismatch = S(cm, "adminMismatch").ToLower() == "true";
                foreach (var pr in new[] { Tuple.Create("fixed", c.Fixed), Tuple.Create("new", c.New), Tuple.Create("worse", c.Worse), Tuple.Create("improved", c.Improved), Tuple.Create("stillOpen", c.Open) })
                    foreach (var o in A(cm, pr.Item1)) { var d = o as Dictionary<string, object>; if (d != null) pr.Item2.Add(new Chg { Check = S(d, "check"), From = S(d, "from"), To = S(d, pr.Item1 == "stillOpen" ? "status" : "to"), Days = I(d, "days") }); }
                foreach (var o in A(cm, "newChecks")) c.NewChecks.Add(Convert.ToString(o));
                foreach (var o in A(cm, "history")) { var d = o as Dictionary<string, object>; if (d != null) c.History.Add(new KeyValuePair<DateTime, int>(Dt(S(d, "generated")), I(d, "score"))); }
                r.Comparison = c;
            }
            return r;
        }

        public string Sys(string k) { return S(SysInfo, k); }

        static readonly Dictionary<string, int> sev = new Dictionary<string, int> { { "Critical", 4 }, { "High", 3 }, { "Medium", 2 }, { "Low", 1 }, { "None", 0 } };
        public static int SevRank(string s) { int v; return sev.TryGetValue(s ?? "", out v) ? v : 0; }
        public IEnumerable<Finding> Issues()
        {
            return Findings.Where(f => f.Status == "Fail" || f.Status == "Warning")
                .OrderBy(f => f.Status == "Fail" ? 0 : 1).ThenByDescending(f => SevRank(f.Severity) * f.Weight);
        }
    }

    // ---------------------------------------------------------------- small painted building blocks
    class Card : Panel
    {
        public string Title = "";
        public Card()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            BackColor = Theme.Bg; Padding = new Padding(18, Title.Length > 0 ? 44 : 16, 18, 16);
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; Theme.Hq(g);
            using (var p = Theme.Round(new RectangleF(0.5f, 0.5f, Width - 1, Height - 1), 14))
            {
                using (var b = new SolidBrush(Theme.Surface)) g.FillPath(b, p);
                using (var pen = new Pen(Theme.Border)) g.DrawPath(pen, p);
            }
            if (Title.Length > 0)
            {
                bool rtl = RightToLeft == RightToLeft.Yes;
                using (var f = Theme.F(10.5f, FontStyle.Bold))
                    TextRenderer.DrawText(g, Title, f, new Rectangle(18, 14, Width - 36, 22), Theme.Text, rtl ? TextFormatFlags.Right | TextFormatFlags.RightToLeft : TextFormatFlags.Left);
            }
            base.OnPaint(e);
        }
    }

    // ---------------------------------------------------------------- dashboard
    class Dashboard : Panel
    {
        readonly Report r; readonly Str s; readonly Action<string> act, onPage;
        Panel nav, content, clip; DarkScroll bar; string page = "overview";
        readonly Dictionary<string, Label> navItems = new Dictionary<string, Label>();
        const int NavW = 210;

        public Dashboard(Report report, Str str, string startPage, Action<string> action, Action<string> pageChanged)
        {
            r = report; s = str; act = action; onPage = pageChanged;
            BackColor = Theme.Bg; Dock = DockStyle.Fill;
            // The native Windows scrollbar is pushed outside a clipping panel and replaced by DarkScroll (themed).
            content = new Panel { AutoScroll = true, BackColor = Theme.Bg, Padding = new Padding(24, 18, 24, 24), Location = Point.Empty };
            clip = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Bg };
            clip.Controls.Add(content);
            clip.Resize += delegate { content.Size = new Size(clip.Width + SystemInformation.VerticalScrollBarWidth, clip.Height + SystemInformation.HorizontalScrollBarHeight); };
            bar = new DarkScroll(content) { Dock = DockStyle.Right };
            var host = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Bg };
            host.Controls.Add(clip); host.Controls.Add(bar);
            nav = new Panel { Dock = DockStyle.Right, Width = NavW, BackColor = Theme.Nav };
            if (!s.Ar) nav.Dock = DockStyle.Left;
            Controls.Add(host); Controls.Add(nav);
            BuildNav(); Show(Environment.GetEnvironmentVariable("SECULENS_PREVIEW_PAGE") ?? startPage);
        }

        // ---- navigation
        void BuildNav()
        {
            nav.Paint += (o, e) => { using (var pen = new Pen(Theme.Border)) e.Graphics.DrawLine(pen, s.Ar ? 0 : nav.Width - 1, 0, s.Ar ? 0 : nav.Width - 1, nav.Height); };
            int compFails = r.Findings.Count(f => f.Category == "Compromise" && f.Status == "Fail");
            var items = new[] {
                Tuple.Create("overview", s.T("Dashboard", "لوحة المعلومات"), ""),
                Tuple.Create("issues", s.T("Issues & fixes", "المشاكل والحلول"), (r.Fail + r.Warn).ToString()),
                Tuple.Create("compromise", s.T("Compromise signs", "مؤشرات الاختراق"), compFails > 0 ? compFails.ToString() : ""),
                Tuple.Create("compliance", s.T("Compliance", "الامتثال"), ""),
                Tuple.Create("changes", s.T("Changes", "المقارنة"), r.Comparison == null ? "" : (r.Comparison.Delta > 0 ? "+" : "") + r.Comparison.Delta),
                Tuple.Create("software", s.T("Software", "البرامج"), r.Software.Count.ToString()),
                Tuple.Create("device", s.T("Device", "الجهاز"), "") };
            int y = 18;
            AddNavHeader(s.T("REPORT", "التقرير"), ref y);
            foreach (var it in items) AddNavItem(it.Item1, it.Item2, it.Item3, ref y);
            y += 14; AddNavHeader(s.T("ACTIONS", "إجراءات"), ref y);
            AddNavAction(s.T("Full report (HTML)", "التقرير الكامل (HTML)"), "html", ref y);
            AddNavAction(s.T("Export PDF", "تصدير PDF"), "pdf", ref y);
            AddNavAction(s.T("Previous reports", "التقارير السابقة"), "history", ref y);
            AddNavAction(s.T("Open folder", "فتح المجلد"), "folder", ref y);
            AddNavAction(s.T("New scan", "فحص جديد"), "rescan", ref y);
            AddNavAction(s.T("Close", "إغلاق"), "close", ref y);
            var ver = new Label { Text = r.Agent, Font = Theme.F(7.5f), ForeColor = Theme.Muted, AutoSize = false, Size = new Size(NavW - 32, 18),
                Location = new Point(16, 600), TextAlign = s.Ar ? ContentAlignment.MiddleRight : ContentAlignment.MiddleLeft, Anchor = AnchorStyles.Bottom | AnchorStyles.Left };
            nav.Controls.Add(ver);
        }

        void AddNavHeader(string text, ref int y)
        {
            nav.Controls.Add(new Label { Text = text, Font = Theme.F(7.5f, FontStyle.Bold), ForeColor = Theme.Muted, Location = new Point(16, y), Size = new Size(NavW - 32, 18),
                TextAlign = s.Ar ? ContentAlignment.MiddleRight : ContentAlignment.MiddleLeft });
            y += 22;
        }

        void AddNavItem(string key, string text, string badge, ref int y)
        {
            var l = new Label { Text = "", Location = new Point(10, y), Size = new Size(NavW - 20, 36), Cursor = Cursors.Hand, BackColor = Color.Transparent };
            l.Paint += (o, e) =>
            {
                var g = e.Graphics; Theme.Hq(g); bool on = page == key;
                if (on) using (var p = Theme.Round(new RectangleF(0, 0, l.Width - 1, l.Height - 1), 9)) using (var b = new SolidBrush(Theme.NavOn)) g.FillPath(b, p);
                if (on) using (var b = new SolidBrush(Theme.Accent)) g.FillRectangle(b, s.Ar ? l.Width - 3 : 0, 8, 3, l.Height - 16);
                var tf = TextFormatFlags.VerticalCenter | (s.Ar ? TextFormatFlags.Right | TextFormatFlags.RightToLeft : TextFormatFlags.Left);
                using (var f = Theme.F(9.5f, on ? FontStyle.Bold : FontStyle.Regular)) TextRenderer.DrawText(g, text, f, new Rectangle(14, 0, l.Width - 28, l.Height), on ? Theme.Text : Theme.Soft, tf | TextFormatFlags.NoPrefix);
                if (badge.Length > 0)
                {
                    var bc = key == "compromise" ? Theme.StatusFill("Fail") : Theme.NavOn;
                    var bx = s.Ar ? 10 : l.Width - 42;
                    using (var p = Theme.Round(new RectangleF(bx, 9, 32, 18), 9)) using (var b = new SolidBrush(on && key != "compromise" ? Theme.Badge : bc)) g.FillPath(b, p);
                    using (var f = Theme.F(7.5f, FontStyle.Bold)) TextRenderer.DrawText(g, badge, f, new Rectangle(bx, 9, 32, 18), key == "compromise" ? Color.White : Theme.Text, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
                }
            };
            l.Click += delegate { Show(key); };
            navItems[key] = l; nav.Controls.Add(l); y += 38;
        }

        void AddNavAction(string text, string key, ref int y)
        {
            var l = new Label { Text = s.Line(text), UseMnemonic = false, Location = new Point(10, y), Size = new Size(NavW - 20, 30), Cursor = Cursors.Hand, ForeColor = Theme.Soft,
                Font = Theme.F(9f), TextAlign = s.Ar ? ContentAlignment.MiddleRight : ContentAlignment.MiddleLeft, Padding = new Padding(14, 0, 14, 0) };
            l.MouseEnter += delegate { l.ForeColor = Theme.Accent; }; l.MouseLeave += delegate { l.ForeColor = Theme.Soft; };
            l.Click += delegate { act(key); };
            nav.Controls.Add(l); y += 30;
        }

        void Show(string key)
        {
            page = key; onPage(key); foreach (var l in navItems.Values) l.Invalidate();
            content.SuspendLayout();
            foreach (var c in content.Controls.Cast<Control>().ToArray()) c.Dispose();
            content.Controls.Clear(); content.AutoScrollPosition = new Point(0, 0);
            int w = clip.ClientSize.Width - 48; if (w < 400) w = 860;
            int y = 18;
            switch (key)
            {
                case "overview": Overview(w, ref y); break;
                case "issues": IssueList(r.Issues().ToList(), s.T("Issues and how to fix them", "المشاكل وطريقة حلها"), w, ref y, true); break;
                case "compromise": IssueList(r.Findings.Where(f => f.Category == "Compromise").OrderBy(f => f.Status == "Fail" ? 0 : f.Status == "Warning" ? 1 : 2).ToList(), s.T("Signs of compromise", "مؤشرات الاختراق"), w, ref y, false); break;
                case "compliance": Compliance(w, ref y); break;
                case "changes": ChangesPage(w, ref y); break;
                case "software": SoftwarePage(w, ref y); break;
                default: DevicePage(w, ref y); break;
            }
            content.Controls.Add(new Panel { Location = new Point(0, y + content.AutoScrollPosition.Y), Size = new Size(10, 24), BackColor = Theme.Bg, Tag = "end" });
            content.ResumeLayout();
            bar.Invalidate();
        }

        Label PageTitle(string title, string sub, int w, ref int y)
        {
            var a = s.Ar ? ContentAlignment.TopRight : ContentAlignment.TopLeft;
            content.Controls.Add(new Label { Text = title, Font = Theme.F(17f, FontStyle.Bold), ForeColor = Theme.Text, Location = new Point(24, y), Size = new Size(w, 34), TextAlign = a });
            y += 36;
            var l = new Label { Text = sub, Font = Theme.F(8.5f), ForeColor = Theme.Muted, Location = new Point(24, y), Size = new Size(w, 20), TextAlign = a };
            content.Controls.Add(l); y += 30; return l;
        }

        Card AddCard(string title, int x, int y, int w, int h)
        {
            var c = new Card { Title = title, Location = new Point(24 + x, y), Size = new Size(w, h), RightToLeft = s.Ar ? RightToLeft.Yes : RightToLeft.No };
            content.Controls.Add(c); return c;
        }

        static Color StatusColor(string st) { return st == "Fail" ? Theme.Red : st == "Warning" ? Theme.Amber : st == "Pass" ? Theme.Green : Theme.Muted; }
        Color RatingColor() { return r.Rating == "Good" ? Theme.Green : r.Rating == "Fair" ? Theme.Amber : Theme.Red; }
        string RatingText() { return r.Rating == "Good" ? s.T("Good", "جيد") : r.Rating == "Fair" ? s.T("Fair", "متوسط") : r.Rating == "Poor" ? s.T("Poor", "ضعيف") : s.T("Critical", "حرج"); }

        // ---- overview page
        void Overview(int w, ref int y)
        {
            string when = r.Generated.Length >= 16 ? r.Generated.Substring(0, 16).Replace("T", " ") : r.Generated;
            PageTitle(s.T("Device security dashboard", "لوحة أمان الجهاز"), r.Sys("computerName") + "  ·  " + r.Sys("osName") + " " + r.Sys("displayVersion") + "  ·  " + s.Line(s.T("scanned ", "تاريخ الفحص ") + s.Num(when)), w, ref y);

            int gap = 14, cw = (w - gap * 3) / 4, ch = 170;
            int[] xs = Enumerable.Range(0, 4).Select(i => s.Ar ? (3 - i) * (cw + gap) : i * (cw + gap)).ToArray();

            // score
            var c1 = AddCard(s.T("Security score", "درجة الأمان"), xs[0], y, cw, ch);
            var ring = new Ring { Location = new Point((cw - 120) / 2, 36), Size = new Size(120, 120), Value = r.Score / 100f, Center = r.Score.ToString(), Sub = RatingText(), Accent = RatingColor() };
            c1.Controls.Add(ring);

            // issues counts
            var c2 = AddCard(s.T("Findings", "النتائج"), xs[1], y, cw, ch);
            c2.Paint += (o, e) =>
            {
                var g = e.Graphics; Theme.Hq(g);
                var rows = new[] { Tuple.Create(r.Fail, s.T("Critical / failed", "حرجة / فاشلة"), Theme.Red), Tuple.Create(r.Warn, s.T("To improve", "تحتاج تحسين"), Theme.Amber), Tuple.Create(r.Pass, s.T("Passed", "سليمة"), Theme.Green) };
                int total = Math.Max(1, r.Fail + r.Warn + r.Pass), yy = 50;
                foreach (var row in rows)
                {
                    var tf = s.Ar ? TextFormatFlags.Right | TextFormatFlags.RightToLeft : TextFormatFlags.Left;
                    using (var f = Theme.F(9f)) TextRenderer.DrawText(g, row.Item2, f, new Rectangle(18, yy, cw - 80, 18), Theme.Muted, tf);
                    using (var f = Theme.F(11f, FontStyle.Bold)) TextRenderer.DrawText(g, row.Item1.ToString(), f, new Rectangle(18, yy - 2, cw - 36, 20), Theme.Text, s.Ar ? TextFormatFlags.Left : TextFormatFlags.Right);
                    float bw = (cw - 36) * row.Item1 / (float)total;
                    using (var b = new SolidBrush(Theme.Surface2)) using (var p = Theme.Round(new RectangleF(18, yy + 22, cw - 36, 6), 3)) g.FillPath(b, p);
                    if (bw > 2) using (var b = new SolidBrush(row.Item3)) using (var p = Theme.Round(new RectangleF(s.Ar ? 18 + (cw - 36) - bw : 18, yy + 22, bw, 6), 3)) g.FillPath(b, p);
                    yy += 38;
                }
            };

            // compromise status
            var comp = r.Findings.Where(f => f.Category == "Compromise").ToList();
            int cf = comp.Count(f => f.Status == "Fail"), cwn = comp.Count(f => f.Status == "Warning");
            var c3 = AddCard(s.T("Compromise check", "فحص الاختراق"), xs[2], y, cw, ch);
            c3.Cursor = Cursors.Hand; c3.Click += delegate { Show("compromise"); };
            c3.Paint += (o, e) =>
            {
                var g = e.Graphics; Theme.Hq(g);
                var col = cf > 0 ? Theme.Red : cwn > 0 ? Theme.Amber : Theme.Green;
                using (var b = new SolidBrush(Color.FromArgb(40, col))) g.FillEllipse(b, cw / 2f - 26, 44, 52, 52);
                using (var b = new SolidBrush(col)) g.FillEllipse(b, cw / 2f - 9, 61, 18, 18);
                string t1 = cf > 0 ? s.T("Possible compromise", "اختراق محتمل") : cwn > 0 ? s.T("Needs review", "يحتاج مراجعة") : s.T("No signs of compromise", "لا توجد مؤشرات اختراق");
                string t2 = s.T(comp.Count + " indicators checked", "تم فحص " + comp.Count + " مؤشر");
                using (var f = Theme.F(10f, FontStyle.Bold)) TextRenderer.DrawText(g, t1, f, new Rectangle(8, 106, cw - 16, 22), Theme.Ink(col), TextFormatFlags.HorizontalCenter);
                using (var f = Theme.F(8.5f)) TextRenderer.DrawText(g, t2, f, new Rectangle(8, 130, cw - 16, 18), Theme.Muted, TextFormatFlags.HorizontalCenter);
            };

            // compliance
            var c4 = AddCard(s.T("Compliance indicators", "مؤشرات الامتثال"), xs[3], y, cw, ch);
            c4.Cursor = Cursors.Hand; c4.Click += delegate { Show("compliance"); };
            c4.Paint += (o, e) =>
            {
                var g = e.Graphics; Theme.Hq(g); int yy = 52;
                foreach (var it in new[] { Tuple.Create("NCA ECC", r.NcaPct), Tuple.Create("CIS v8", r.CisPct) })
                {
                    var col = it.Item2 >= 80 ? Theme.Green : it.Item2 >= 60 ? Theme.Amber : Theme.Red;
                    using (var f = Theme.F(9f)) TextRenderer.DrawText(g, it.Item1, f, new Rectangle(18, yy, cw - 36, 18), Theme.Muted, s.Ar ? TextFormatFlags.Right : TextFormatFlags.Left);
                    using (var f = Theme.F(14f, FontStyle.Bold)) TextRenderer.DrawText(g, it.Item2 + "%", f, new Rectangle(18, yy - 6, cw - 36, 26), Theme.Text, s.Ar ? TextFormatFlags.Left : TextFormatFlags.Right);
                    using (var b = new SolidBrush(Theme.Surface2)) using (var p = Theme.Round(new RectangleF(18, yy + 26, cw - 36, 6), 3)) g.FillPath(b, p);
                    float bw = (cw - 36) * it.Item2 / 100f;
                    if (bw > 2) using (var b = new SolidBrush(col)) using (var p = Theme.Round(new RectangleF(s.Ar ? 18 + (cw - 36) - bw : 18, yy + 26, bw, 6), 3)) g.FillPath(b, p);
                    yy += 48;
                }
                using (var f = Theme.F(7.5f)) TextRenderer.DrawText(g, s.T("Indicative mapping", "ربط استرشادي"), f, new Rectangle(18, ch - 26, cw - 36, 16), Theme.Muted, s.Ar ? TextFormatFlags.Right : TextFormatFlags.Left);
            };
            y += ch + gap;

            // category chart + priorities
            var cats = r.Findings.Where(f => f.Status == "Pass" || f.Status == "Warning" || f.Status == "Fail").GroupBy(f => f.Category)
                .Select(gr => new { Name = gr.Key, P = gr.Count(f => f.Status == "Pass"), W = gr.Count(f => f.Status == "Warning"), F = gr.Count(f => f.Status == "Fail") })
                .OrderByDescending(c => c.F * 3 + c.W).ToList();
            int lw = (w - gap) * 55 / 100, rw = w - gap - lw, h2 = Math.Max(300, 56 + cats.Count * 28);
            var cc = AddCard(s.T("Results by category", "النتائج حسب الفئة"), s.Ar ? rw + gap : 0, y, lw, h2);
            cc.Paint += (o, e) =>
            {
                var g = e.Graphics; Theme.Hq(g); int yy = 50, labelW = 120, bwMax = lw - labelW - 100;
                foreach (var c in cats)
                {
                    int tot = c.P + c.W + c.F; if (tot == 0) continue;
                    var tf = s.Ar ? TextFormatFlags.Right : TextFormatFlags.Left;
                    int lx = s.Ar ? lw - 18 - labelW : 18, bx = s.Ar ? 52 : 18 + labelW;
                    using (var f = Theme.F(8.5f)) TextRenderer.DrawText(g, CatName(c.Name), f, new Rectangle(lx, yy, labelW, 18), Theme.Soft, tf | TextFormatFlags.EndEllipsis);
                    float x0 = bx; float unit = bwMax / (float)Math.Max(1, cats.Max(k => k.P + k.W + k.F));
                    foreach (var seg in new[] { Tuple.Create(c.F, Theme.Red), Tuple.Create(c.W, Theme.Amber), Tuple.Create(c.P, Theme.Green) })
                    {
                        if (seg.Item1 == 0) continue; float sw = seg.Item1 * unit;
                        using (var b = new SolidBrush(seg.Item2)) g.FillRectangle(b, x0, yy + 3, Math.Max(2, sw - 2), 12);
                        x0 += sw;
                    }
                    using (var f = Theme.F(8f)) TextRenderer.DrawText(g, c.F + "/" + c.W + "/" + c.P, f, new Rectangle((int)x0 + 6, yy, 60, 18), Theme.Muted, TextFormatFlags.Left);
                    yy += 28;
                }
            };
            var pc = AddCard(s.T("Top priorities", "أهم الأولويات"), s.Ar ? 0 : lw + gap, y, rw, h2);
            int py = 48;
            foreach (var f in r.Issues().Take(6))
            {
                var row = new Panel { Location = new Point(12, py), Size = new Size(rw - 24, 40), BackColor = Theme.Surface, Cursor = Cursors.Hand };
                var ff = f;
                row.Paint += (o, e) =>
                {
                    var g = e.Graphics; Theme.Hq(g);
                    var col = StatusColor(ff.Status); int dx = s.Ar ? row.Width - 14 : 6;
                    using (var b = new SolidBrush(col)) g.FillEllipse(b, dx, 6, 8, 8);
                    var tf = s.Ar ? TextFormatFlags.Right | TextFormatFlags.RightToLeft : TextFormatFlags.Left;
                    using (var fo = Theme.F(9f, FontStyle.Bold)) TextRenderer.DrawText(g, Txt.E(s.D(ff.Check)), fo, new Rectangle(s.Ar ? 2 : 20, 0, row.Width - 30, 18), Theme.Text, tf | TextFormatFlags.EndEllipsis);
                    using (var fo = Theme.F(8f)) TextRenderer.DrawText(g, Txt.E(s.D(ff.RootCause.Length > 0 ? ff.RootCause : ff.Detail)), fo, new Rectangle(s.Ar ? 2 : 20, 18, row.Width - 30, 18), Theme.Muted, tf | TextFormatFlags.EndEllipsis);
                };
                row.Click += delegate { Show("issues"); };
                pc.Controls.Add(row); py += 44;
            }
            y += h2 + gap;

            // device + where the report is saved
            var dc = AddCard(s.T("This device", "هذا الجهاز"), s.Ar ? rw + gap : 0, y, lw, 150);
            AddKv(dc, new[] { Tuple.Create(s.T("Model", "الطراز"), r.Sys("manufacturer") + " " + r.Sys("model")), Tuple.Create(s.T("Processor", "المعالج"), r.Sys("cpu")),
                Tuple.Create(s.T("Memory", "الذاكرة"), r.Sys("ramGB") + " GB"), Tuple.Create("Windows", r.Sys("osName") + " " + r.Sys("build")) }, lw);
            var uc = AddCard(s.T("Copy of the report", "نسخة التقرير"), s.Ar ? 0 : lw + gap, y, rw, 150);
            uc.Paint += (o, e) =>
            {
                var g = e.Graphics; Theme.Hq(g);
                var col = Theme.Muted;
                string t1 = s.T("Saved on this device only", "محفوظ على هذا الجهاز فقط");
                string t2 = "Documents\\SecuLens Reports";
                var tf = TextFormatFlags.WordBreak | (s.Ar ? TextFormatFlags.Right | TextFormatFlags.RightToLeft : TextFormatFlags.Left);
                using (var b = new SolidBrush(col)) g.FillEllipse(b, s.Ar ? rw - 30 : 18, 56, 10, 10);
                using (var f = Theme.F(10f, FontStyle.Bold)) TextRenderer.DrawText(g, t1, f, new Rectangle(s.Ar ? 18 : 36, 50, rw - 60, 22), Theme.Text, tf);
                using (var f = Theme.F(8.5f)) TextRenderer.DrawText(g, t2, f, new Rectangle(18, 78, rw - 36, 60), Theme.Muted, tf);
            };
            y += 150 + gap;
        }

        void AddKv(Card c, Tuple<string, string>[] kv, int w)
        {
            c.Paint += (o, e) =>
            {
                var g = e.Graphics; int yy = 48;
                foreach (var p in kv)
                {
                    var tf = s.Ar ? TextFormatFlags.Right | TextFormatFlags.RightToLeft : TextFormatFlags.Left;
                    int kx = s.Ar ? w - 18 - 110 : 18, vx = s.Ar ? 18 : 130;
                    using (var f = Theme.F(8.5f)) TextRenderer.DrawText(g, p.Item1, f, new Rectangle(kx, yy, 110, 18), Theme.Muted, tf);
                    using (var f = Theme.F(8.5f)) TextRenderer.DrawText(g, p.Item2, f, new Rectangle(vx, yy, w - 150, 18), Theme.Text, tf | TextFormatFlags.EndEllipsis);
                    yy += 24;
                }
            };
        }

        string CatName(string c)
        {
            return s.Cat(c);
        }

        // ---- issues page with expandable cards
        void IssueList(List<Finding> list, string title, int w, ref int y, bool onlyIssues)
        {
            var sub = PageTitle(title, "", w, ref y);
            var states = new List<Tuple<string, string>> { Tuple.Create("", s.T("All", "الكل")), Tuple.Create("Fail", s.T("Failed", "فاشلة")), Tuple.Create("Warning", s.T("Warnings", "تحذيرات")) };
            if (onlyIssues) states.Add(Tuple.Create("High", s.T("Critical / high severity", "خطورة حرجة/عالية")));
            else states.Add(Tuple.Create("Pass", s.T("Passed", "سليمة")));
            string state = "";
            var search = SearchBox(w, y); content.Controls.Add(search);
            var chips = new List<Chip>(); int cx = s.Ar ? 24 + w - 320 - 10 : 24 + 320 + 10;
            foreach (var st in states)
            {
                var ch = new Chip { Text = st.Item2, On = st.Item1 == "", Height = 34 }; ch.Fit();
                ch.Location = new Point(s.Ar ? cx - ch.Width : cx, y + 4); cx += (s.Ar ? -1 : 1) * (ch.Width + 8);
                chips.Add(ch); content.Controls.Add(ch);
            }
            y += 56; int startY = y;
            var cards = new List<IssueCard>(); var hay = new List<string>();
            foreach (var f in list)
            {
                var ic = new IssueCard(f, s, w) { Location = new Point(24, y) };
                ic.Toggled += delegate { Relayout(cards, startY); };
                content.Controls.Add(ic); cards.Add(ic); y += ic.Height + 10;
                hay.Add(string.Join("\n", new[] { f.Check, f.Detail, f.RootCause, f.Category, s.D(f.Check), s.D(f.Detail), s.D(f.RootCause), s.Cat(f.Category) }));
            }
            var none = new Label { Text = s.T("Nothing to show.", "لا يوجد شيء."), ForeColor = Theme.Muted, Font = Theme.F(10f), Location = new Point(24, startY), Size = new Size(w, 24), Visible = list.Count == 0,
                TextAlign = s.Ar ? ContentAlignment.TopRight : ContentAlignment.TopLeft };
            content.Controls.Add(none);
            Action apply = delegate
            {
                string q = search.Box.Text.Trim(); int n = 0;
                content.SuspendLayout();
                for (int i = 0; i < cards.Count; i++)
                {
                    var f = list[i];
                    bool ok = (state == "" || (state == "High" ? Report.SevRank(f.Severity) >= 3 : f.Status == state)) && Match(hay[i], q);
                    cards[i].Shown = ok; cards[i].Visible = ok; if (ok) n++;
                }
                none.Visible = n == 0;
                sub.Text = s.Line(s.T(n + " of " + list.Count + " item(s) - click a card to see evidence, root cause and fix steps", n + " من " + list.Count + " عنصر - اضغط على البطاقة لعرض الأدلة والسبب وخطوات الحل"));
                Relayout(cards, startY); content.ResumeLayout(); bar.Invalidate();
            };
            search.Box.TextChanged += delegate { apply(); };
            for (int i = 0; i < chips.Count; i++)
            {
                int k = i; chips[i].Click += delegate { state = states[k].Item1; for (int c = 0; c < chips.Count; c++) { chips[c].On = c == k; chips[c].Invalidate(); } apply(); };
            }
            apply();
            if (cards.Count > 0 && Environment.GetEnvironmentVariable("SECULENS_PREVIEW_PAGE") != null) { cards[0].Toggle(); y = startY; foreach (var cd in cards) y += cd.Height + 10; }
        }

        static bool Match(string text, string query)
        {
            foreach (var word in query.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries))
                if (text.IndexOf(word, StringComparison.CurrentCultureIgnoreCase) < 0) return false;
            return true;
        }

        InputBox SearchBox(int w, int y)
        {
            var b = new InputBox { Location = new Point(s.Ar ? 24 + w - 320 : 24, y), Size = new Size(320, 42) };
            b.Box.RightToLeft = s.Ar ? RightToLeft.Yes : RightToLeft.No;
            b.SetHint(s.T("Search", "بحث"), s.Ar);
            return b;
        }

        void Relayout(List<IssueCard> cards, int startY)
        {
            content.SuspendLayout();
            int y = startY + content.AutoScrollPosition.Y;
            foreach (var c in cards) { if (!c.Shown) { c.Top = startY + content.AutoScrollPosition.Y; continue; } c.Top = y; y += c.Height + 10; }
            foreach (Control c in content.Controls) if (c.Tag as string == "end") c.Top = y;
            content.ResumeLayout();
        }

        // ---- compliance page
        void Compliance(int w, ref int y)
        {
            PageTitle(s.T("Compliance indicators", "مؤشرات الامتثال"), s.T("Indicative mapping of endpoint results - formal compliance requires a qualified assessor.", "ربط استرشادي لنتائج الجهاز - الامتثال الرسمي يحتاج مقيّم معتمد."), w, ref y);
            foreach (var blk in new[] { Tuple.Create("NCA ECC", r.Nca, r.NcaPct), Tuple.Create("CIS Controls v8", r.Cis, r.CisPct) })
            {
                var items = blk.Item2;
                int cw = 96, ch = 46, gap = 8;
                int perRow = Math.Max(1, (w - 36 + gap) / (cw + gap)), rows = (items.Count + perRow - 1) / perRow, h = 96 + rows * (ch + gap);
                int nOk = items.Count(k => k.Status == "compliant"), nPart = items.Count(k => k.Status == "partial"), nBad = items.Count - nOk - nPart;
                var c = AddCard(blk.Item1 + "  -  " + blk.Item3 + "%", 0, y, w, h);
                string legend = s.T(nOk + " compliant  ·  " + nPart + " partial  ·  " + nBad + " non-compliant",
                                    nOk + " ملتزم  ·  " + nPart + " جزئي  ·  " + nBad + " غير ملتزم");
                c.Paint += (o, e) =>
                {
                    var g = e.Graphics; Theme.Hq(g);
                    var tf = TextFormatFlags.VerticalCenter | (s.Ar ? TextFormatFlags.Right | TextFormatFlags.RightToLeft : TextFormatFlags.Left);
                    using (var f = Theme.F(8.5f)) TextRenderer.DrawText(g, legend, f, new Rectangle(18, 42, w - 36, 20), Theme.Muted, tf);
                    // overall bar
                    using (var p = Theme.Round(new RectangleF(18, 66, w - 36, 6), 3)) using (var b = new SolidBrush(Theme.Surface2)) g.FillPath(b, p);
                    float bw = Math.Max(6, (w - 36) * blk.Item3 / 100f);
                    var barCol = blk.Item3 >= 80 ? Theme.Green : blk.Item3 >= 50 ? Theme.Amber : Theme.Red;
                    using (var p = Theme.Round(new RectangleF(s.Ar ? w - 18 - bw : 18, 66, bw, 6), 3)) using (var b = new SolidBrush(barCol)) g.FillPath(b, p);
                    for (int i = 0; i < items.Count; i++)
                    {
                        int col = i % perRow, row = i / perRow;
                        float x = s.Ar ? w - 18 - cw - col * (cw + gap) : 18 + col * (cw + gap), yy = 86 + row * (ch + gap);
                        var it = items[i];
                        var sc = it.Status == "compliant" ? Theme.Green : it.Status == "partial" ? Theme.Amber : Theme.Red;
                        using (var p = Theme.Round(new RectangleF(x, yy, cw, ch), 10)) using (var b = new SolidBrush(Theme.Surface2)) g.FillPath(b, p);
                        using (var b = new SolidBrush(sc)) g.FillRectangle(b, s.Ar ? x + cw - 4 : x, yy + 10, 3, ch - 20);
                        using (var f = Theme.F(8.5f, FontStyle.Bold)) TextRenderer.DrawText(g, it.Id, f, new Rectangle((int)x + 10, (int)yy + 5, cw - 20, 18), Theme.Text, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
                        using (var f = Theme.F(8f, FontStyle.Bold)) TextRenderer.DrawText(g, it.Pct + "%", f, new Rectangle((int)x + 10, (int)yy + 23, cw - 20, 18), Theme.Ink(sc), TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
                    }
                };
                y += h + 14;
            }
            var note = new Label { Text = s.T("Each control: pass = 1, warning = ½, fail = 0 across all its checks. Compliant = 80%+ with no fail; below 50% = non-compliant.",
                                              "كل ضابط: ناجح = 1، تحذير = ½، فشل = 0 على كل فحوصاته. ملتزم = 80% فأكثر وبدون فشل، وأقل من 50% = غير ملتزم."),
                Font = Theme.F(8f), ForeColor = Theme.Muted, Location = new Point(24, y), Size = new Size(w, 34), TextAlign = s.Ar ? ContentAlignment.TopRight : ContentAlignment.TopLeft };
            content.Controls.Add(note); y += 40;
        }


        // ---- changes since the last scan
        void ChangesPage(int w, ref int y)
        {
            var c = r.Comparison;
            if (c == null)
            {
                PageTitle(s.T("Changes since the last scan", "التغييرات منذ آخر فحص"), s.T("This is the first scan saved for this device.", "هذا أول فحص محفوظ لهذا الجهاز."), w, ref y);
                var e0 = AddCard("", 0, y, w, 70);
                e0.Paint += (o, e) => { using (var f = Theme.F(9.5f)) TextRenderer.DrawText(e.Graphics, s.T("Run another scan later and SecuLens will show what was fixed, what is new and how the score changed.", "شغّل فحصاً آخر لاحقاً وسيعرض SecuLens ما تم إصلاحه وما ظهر جديداً وتغيّر الدرجة."), f, new Rectangle(18, 0, w - 36, 70), Theme.Muted, TextFormatFlags.VerticalCenter | TextFormatFlags.WordBreak | (s.Ar ? TextFormatFlags.Right | TextFormatFlags.RightToLeft : TextFormatFlags.Left)); };
                y += 84; return;
            }
            PageTitle(s.T("Changes since the last scan", "التغييرات منذ آخر فحص"), s.Line(s.T("Compared with the scan of ", "مقارنة بفحص ") + s.Num(c.BaseDate.ToString("yyyy-MM-dd HH:mm"))), w, ref y);
            var tf = s.Ar ? TextFormatFlags.Right | TextFormatFlags.RightToLeft : TextFormatFlags.Left;
            // score delta + trend
            var top = AddCard("", 0, y, w, 150);
            var hist = c.History;
            top.Paint += (o, e) =>
            {
                var g = e.Graphics; Theme.Hq(g);
                var col = c.Delta > 0 ? Theme.Green : c.Delta < 0 ? Theme.Red : Theme.Muted;
                int lx = s.Ar ? w - 200 : 22;
                using (var f = Theme.F(30f, FontStyle.Bold)) TextRenderer.DrawText(g, s.Num((c.Delta > 0 ? "+" : "") + c.Delta), f, new Rectangle(lx, 26, 180, 56), Theme.Ink(col), tf | TextFormatFlags.VerticalCenter);
                using (var f = Theme.F(9f)) TextRenderer.DrawText(g, s.T("score " + c.BaseScore + "  →  " + r.Score, "الدرجة " + c.BaseScore + "  ←  " + r.Score), f, new Rectangle(lx, 86, 180, 22), Theme.Muted, tf);
                if (hist.Count < 2) return;
                int gx = s.Ar ? 30 : 230, gw = w - 260, gy = 26, gh = 98;
                using (var pen = new Pen(Theme.Border) { DashStyle = System.Drawing.Drawing2D.DashStyle.Dot })
                    foreach (int lvl in new[] { 0, 50, 100 }) { float yy = gy + gh - gh * lvl / 100f; g.DrawLine(pen, gx, yy, gx + gw, yy); }
                var pts = new PointF[hist.Count];
                for (int i = 0; i < hist.Count; i++)
                {
                    float px = s.Ar ? gx + gw - gw * i / (float)(hist.Count - 1) : gx + gw * i / (float)(hist.Count - 1);
                    pts[i] = new PointF(px, gy + gh - gh * hist[i].Value / 100f);
                }
                using (var pen = new Pen(Theme.Accent, 2.5f)) g.DrawLines(pen, pts);
                for (int i = 0; i < pts.Length; i++)
                {
                    using (var b = new SolidBrush(Theme.Accent)) g.FillEllipse(b, pts[i].X - 4, pts[i].Y - 4, 8, 8);
                    using (var f = Theme.F(7.5f)) TextRenderer.DrawText(g, hist[i].Value.ToString(), f, new Rectangle((int)pts[i].X - 20, (int)pts[i].Y - 22, 40, 16), Theme.Text, TextFormatFlags.HorizontalCenter);
                }
            };
            y += 164;
            // notes
            var notes = new List<string>();
            if (c.MethodChanged) notes.Add(s.T("The compliance calculation changed since the earlier scan, so compliance percentages are not compared.", "تغيّرت طريقة حساب الامتثال منذ الفحص السابق، لذلك لا تُقارن نسب الامتثال."));
            if (c.Added > 0) notes.Add(s.T("This version added " + c.Added + " checks; the change compares only the checks both scans have (" + c.BaseScore + " > " + c.SameScore + ").", "أضافت هذه النسخة " + c.Added + " فحصًا؛ والتغيّر محسوب على الفحوص المشتركة بين الفحصين فقط (من " + c.BaseScore + " إلى " + c.SameScore + ")."));
            if (c.AdminMismatch) notes.Add(s.T("One of the two scans ran without administrator rights - some differences may come from limited access.", "أحد الفحصين تم بدون صلاحيات المدير - بعض الفروق قد تكون بسبب نقص الصلاحيات."));
            if (c.NewChecks.Count > 0) notes.Add(s.T(c.NewChecks.Count + " check(s) are new in this version and are not counted as new problems.", c.NewChecks.Count + " فحص جديد في هذه النسخة ولا يُحسب كمشكلة جديدة."));
            if (notes.Count > 0)
            {
                var nl = new Label { Text = string.Join("\n", notes.ToArray()), Font = Theme.F(8.5f), ForeColor = Theme.Ink(Theme.Amber), Location = new Point(24, y), Size = new Size(w, 18 * notes.Count + 6),
                    TextAlign = ContentAlignment.TopLeft, RightToLeft = s.Ar ? RightToLeft.Yes : RightToLeft.No };
                content.Controls.Add(nl); y += 18 * notes.Count + 14;
            }
            Func<string, string> st = s.Status;
            var groups = new[] {
                Tuple.Create(s.T("Fixed", "تم إصلاحها"), c.Fixed, Theme.Green, false),
                Tuple.Create(s.T("New problems", "مشاكل جديدة"), c.New, Theme.Red, false),
                Tuple.Create(s.T("Got worse", "ساءت"), c.Worse, Theme.Red, false),
                Tuple.Create(s.T("Improved", "تحسّنت"), c.Improved, Theme.Amber, false),
                Tuple.Create(s.T("Still open", "ما زالت مفتوحة"), c.Open, Theme.Muted, true) };
            foreach (var gr in groups)
            {
                if (gr.Item2.Count == 0) continue;
                var items = gr.Item2.Take(40).ToList(); var color = gr.Item3; bool open = gr.Item4;
                var card = AddCard(gr.Item1 + "  (" + gr.Item2.Count + ")", 0, y, w, 52 + items.Count * 26);
                card.Paint += (o, e) =>
                {
                    var g = e.Graphics; Theme.Hq(g);
                    for (int i = 0; i < items.Count; i++)
                    {
                        var it = items[i]; int yy = 46 + i * 26;
                        var dc = open ? (it.To == "Fail" ? Theme.Red : Theme.Amber) : color;
                        using (var b = new SolidBrush(dc)) g.FillEllipse(b, s.Ar ? w - 28 : 20, yy + 8, 8, 8);
                        string tail = open ? st(it.To) + "  ·  " + (it.Days > 0 ? s.T(it.Days + " day(s)", it.Days + " يوم") : s.T("since this scan", "من هذا الفحص"))
                                           : st(it.From) + (s.Ar ? "  ←  " : "  →  ") + st(it.To);
                        using (var f = Theme.F(9f)) TextRenderer.DrawText(g, Txt.E(s.D(it.Check)), f, new Rectangle(36, yy, w - 72 - 220, 24), Theme.Text, tf | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
                        using (var f = Theme.F(8.5f)) TextRenderer.DrawText(g, tail, f, new Rectangle(s.Ar ? 20 : w - 20 - 220, yy, 220, 24), Theme.Muted, (s.Ar ? TextFormatFlags.Left | TextFormatFlags.RightToLeft : TextFormatFlags.Right) | TextFormatFlags.VerticalCenter);
                    }
                };
                y += 52 + items.Count * 26 + 14;
            }
        }

        // ---- software page
        static int sortCol; static bool sortDown;   // kept while the app is open

        /// <summary>Compares numbers inside texts by value, so that version 9 comes before version 10.</summary>
        internal static int Natural(string a, string b)
        {
            var x = System.Text.RegularExpressions.Regex.Matches(a ?? "", @"[0-9]+|[^0-9]+"); var y = System.Text.RegularExpressions.Regex.Matches(b ?? "", @"[0-9]+|[^0-9]+");
            for (int i = 0; i < x.Count && i < y.Count; i++)
            {
                string p = x[i].Value, q = y[i].Value; int c;
                if (p[0] >= '0' && p[0] <= '9' && q[0] >= '0' && q[0] <= '9') { p = p.TrimStart('0'); q = q.TrimStart('0'); c = p.Length != q.Length ? p.Length.CompareTo(q.Length) : string.CompareOrdinal(p, q); }
                else c = string.Compare(p, q, StringComparison.CurrentCultureIgnoreCase);
                if (c != 0) return c;
            }
            return x.Count.CompareTo(y.Count);
        }

        void SoftwarePage(int w, ref int y)
        {
            var sub = PageTitle(s.T("Installed software", "البرامج المثبتة"), "", w, ref y);
            var search = SearchBox(w, y); content.Controls.Add(search); y += 50;
            bool here = string.Equals(r.Sys("computerName"), Uninstaller.Machine, StringComparison.OrdinalIgnoreCase);
            var live = here ? Uninstaller.Source() : new List<InstalledApp>();
            var remove = new FlatButton { Text = s.T("Uninstall", "إلغاء التثبيت"), Font = Theme.F(9.5f, FontStyle.Bold), Size = new Size(150, 36), Location = new Point(s.Ar ? 24 : 24 + w - 150, y), Enabled = false };
            var info = new Label { Font = Theme.F(9f), ForeColor = Theme.Muted, UseMnemonic = false, AutoEllipsis = true, Location = new Point(s.Ar ? 24 + 162 : 24, y), Size = new Size(w - 162, 36), TextAlign = s.Ar ? ContentAlignment.MiddleRight : ContentAlignment.MiddleLeft };
            content.Controls.Add(remove); content.Controls.Add(info); y += 46;
            // own header row: the native one stays white in the dark theme
            var cols = new[] { w * 42 / 100, w * 16 / 100, w * 24 / 100, w * 15 / 100 };
            var names = new[] { s.T("Name", "الاسم"), s.T("Version", "الإصدار"), s.T("Publisher", "الناشر"), s.T("Status", "الحالة") };
            var head = new Panel { Location = new Point(24, y), Size = new Size(w, 30), BackColor = Theme.Surface2, Cursor = Cursors.Hand };
            head.Paint += (o, e) =>
            {
                int x = 0;
                for (int i = 0; i < cols.Length; i++)
                {
                    using (var f = Theme.F(9f, FontStyle.Bold)) TextRenderer.DrawText(e.Graphics, names[i] + (i == sortCol ? (sortDown ? "  \u25BC" : "  \u25B2") : ""), f, new Rectangle(s.Ar ? w - x - cols[i] + 4 : x + 4, 0, cols[i] - 8, 30), Theme.Text,
                        TextFormatFlags.VerticalCenter | (s.Ar ? TextFormatFlags.Right | TextFormatFlags.RightToLeft : TextFormatFlags.Left));
                    x += cols[i];
                }
            };
            content.Controls.Add(head); y += 30;
            var lv = new ListView { View = View.Details, FullRowSelect = true, MultiSelect = false, HideSelection = false, Location = new Point(24, y), Size = new Size(w, 360), BackColor = Theme.Surface, ForeColor = Theme.Text,
                BorderStyle = BorderStyle.None, Font = Theme.F(9f), HeaderStyle = ColumnHeaderStyle.None, RightToLeftLayout = s.Ar, RightToLeft = s.Ar ? RightToLeft.Yes : RightToLeft.No };
            for (int i = 0; i < cols.Length; i++) lv.Columns.Add(names[i], cols[i]);

            string note = null; InstalledApp pending = null; DateTime ended = DateTime.MinValue;
            Func<InstalledApp> picked = () => lv.SelectedItems.Count == 1 ? lv.SelectedItems[0].Tag as InstalledApp : null;
            Action state = delegate
            {
                var app = picked(); bool one = lv.SelectedItems.Count == 1;
                remove.Enabled = app != null && !app.Protected && !Uninstaller.Busy;
                info.Text = s.Line(!here ? s.T("This report is from another computer, so its programs cannot be removed from here.", "هذا التقرير من جهاز آخر، لذلك لا يمكن إزالة برامجه من هنا.")
                    : note != null ? note
                    : app == null ? (one ? s.T("This program is no longer installed.", "هذا البرنامج لم يعد مثبتًا.") : s.T("Select a program you installed to remove it.", "اختر برنامجًا نزّلته لإزالته."))
                    : app.Protected ? s.T("Protected: part of Windows, a driver, or a component other programs need.", "محمي: جزء من Windows أو تعريف أو مكوّن تحتاجه برامج أخرى.")
                    : app.Name);
            };
            Action fill = delegate
            {
                string q = search.Box.Text.Trim(), keep = lv.SelectedItems.Count == 1 ? (string)lv.SelectedItems[0].Name : null; int top = lv.TopItem != null ? lv.TopItem.Index : 0;
                lv.BeginUpdate(); lv.Items.Clear();
                var rows = r.Software.Where(sw => Match(string.Join("\n", sw), q)).Select(sw => Tuple.Create(sw, here ? Uninstaller.Find(live, sw[0], sw[1]) : null)).ToList();
                Func<InstalledApp, int> rank = a => a == null ? 2 : a.Protected ? 1 : 0;   // status: removable, protected, not installed
                Comparison<Tuple<string[], InstalledApp>> by = (a, b) =>
                {
                    int c;
                    if (sortCol == 3) c = rank(a.Item2).CompareTo(rank(b.Item2));
                    else
                    {
                        string p = (a.Item1[sortCol] ?? "").Trim(), o = (b.Item1[sortCol] ?? "").Trim();
                        if ((p.Length == 0) != (o.Length == 0)) return p.Length == 0 ? 1 : -1;   // empty values stay last
                        c = Natural(p, o);
                    }
                    if (sortDown) c = -c;
                    if (c == 0) c = Natural(a.Item1[0], b.Item1[0]);
                    return c != 0 ? c : Natural(a.Item1[1], b.Item1[1]);
                };
                rows.Sort(by);
                foreach (var row in rows)
                {
                    var sw = row.Item1; var app = row.Item2;
                    var it = new ListViewItem(sw.Select(x => s.Num(x)).ToArray()) { Tag = app, Name = sw[0] + "|" + sw[1], UseItemStyleForSubItems = false };
                    string st = !here ? "" : app == null ? s.T("Not installed", "غير مثبت") : app.Protected ? s.T("Protected", "محمي") : s.T("Can be removed", "قابل للإزالة");
                    it.SubItems.Add(st); foreach (ListViewItem.ListViewSubItem c in it.SubItems) { c.ForeColor = here && app == null ? Theme.Muted : Theme.Text; c.BackColor = Theme.Surface; }
                    it.SubItems[3].ForeColor = app != null && !app.Protected ? Theme.Accent : Theme.Muted;
                    lv.Items.Add(it); if (it.Name == keep) it.Selected = true;
                }
                if (lv.IsHandleCreated && top > 0 && top < lv.Items.Count) lv.TopItem = lv.Items[top];
                lv.EndUpdate();
                sub.Text = s.Line(s.T(lv.Items.Count + " of " + r.Software.Count + " programs", lv.Items.Count + " من " + r.Software.Count + " برنامج"));
                state();
            };
            lv.SelectedIndexChanged += delegate { if (lv.SelectedItems.Count == 1 && pending == null) note = null; state(); };
            search.Box.TextChanged += delegate { fill(); }; fill();
            head.MouseClick += (o, e) =>
            {
                int at = s.Ar ? w - 1 - e.X : e.X, i = 0; while (i < cols.Length - 1 && at >= cols[i]) at -= cols[i++];
                sortDown = i == sortCol && !sortDown; sortCol = i; head.Invalidate(); fill();
                if (lv.Items.Count > 0) lv.EnsureVisible(lv.SelectedIndices.Count == 1 ? lv.SelectedIndices[0] : 0);
            };

            // the uninstaller is a separate program: watch until its entry disappears
            var watch = new Timer { Interval = 2000 };
            watch.Tick += delegate
            {
                bool busy = Uninstaller.Busy; if (!busy && ended == DateTime.MinValue) ended = DateTime.Now;
                var now = Uninstaller.Source();
                if (!now.Any(a => a.Key == pending.Key))
                {
                    live = now; note = s.T("Removed: ", "تمت إزالة: ") + s.Num(pending.Name); pending = null; watch.Stop(); lv.SelectedItems.Clear(); fill();
                }
                else if (!busy && (DateTime.Now - ended).TotalSeconds > 90) { note = s.T("Still installed: ", "ما زال مثبتًا: ") + s.Num(pending.Name); pending = null; watch.Stop(); }
                state();
            };
            remove.Click += delegate
            {
                var app = picked(); if (app == null || app.Protected || Uninstaller.Busy) return;
                string file, args; var rtl = s.Ar ? MessageBoxOptions.RtlReading | MessageBoxOptions.RightAlign : 0;
                if (!app.Split(out file, out args))
                {
                    if (MessageBox.Show(this, s.T("The uninstaller of this program was not found:\n\n" + app.Name + "\n\nOpen Windows Settings > Apps?", "لم يُعثر على أداة إزالة هذا البرنامج:\n\n" + s.Num(app.Name) + "\n\nهل تريد فتح إعدادات التطبيقات في Windows؟"), "SecuLens", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2, rtl) == DialogResult.Yes)
                        try { System.Diagnostics.Process.Start("ms-settings:appsfeatures"); } catch (Exception) { }
                    return;
                }
                if (MessageBox.Show(this, s.T("Uninstall this program?\n\n" + app.Name + "\n" + app.Publisher + "\n\nIts own uninstaller will open. Its settings and data may be deleted, and this cannot be undone.",
                    "هل تريد إلغاء تثبيت هذا البرنامج؟\n\n" + s.Num(app.Name) + "\n" + s.Num(app.Publisher) + "\n\nستُفتح أداة الإزالة الخاصة به. قد تُحذف إعداداته وبياناته، ولا يمكن التراجع عن ذلك."), "SecuLens", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2, rtl) != DialogResult.Yes) return;
                try
                {
                    if (!Uninstaller.Start(app)) return;
                    pending = app; ended = DateTime.MinValue; note = s.T("Uninstaller opened for: ", "فُتحت أداة إزالة: ") + s.Num(app.Name); watch.Start();
                }
                catch (System.ComponentModel.Win32Exception) { note = s.T("Nothing was removed. The uninstaller did not start.", "لم يُحذف شيء. لم تبدأ أداة الإزالة."); }   // the administrator prompt was declined
                state();
            };
            lv.Disposed += delegate { watch.Dispose(); };
            lv.HandleCreated += delegate { DarkScroll.DarkNative(lv); };   // dark native scrollbar inside the list (Windows 10 1809+)
            content.Controls.Add(lv); y += 370;
        }

        // ---- device page
        void DevicePage(int w, ref int y)
        {
            PageTitle(s.T("Device information", "معلومات الجهاز"), r.Sys("computerName"), w, ref y);
            var keys = r.SysInfo != null ? r.SysInfo.Keys.ToList() : new List<string>();
            var c = AddCard("", 0, y, w, 30 + keys.Count * 26);
            c.Paint += (o, e) =>
            {
                var g = e.Graphics; int yy = 16;
                foreach (var k in keys)
                {
                    var tf = s.Ar ? TextFormatFlags.Right : TextFormatFlags.Left;
                    using (var f = Theme.F(9f)) TextRenderer.DrawText(g, s.Line(s.D(k)), f, new Rectangle(s.Ar ? w - 220 : 18, yy, 200, 20), Theme.Muted, tf);
                    using (var f = Theme.F(9f)) TextRenderer.DrawText(g, r.Sys(k) == "True" || r.Sys(k) == "False" ? s.D(r.Sys(k)) : r.Sys(k), f, new Rectangle(s.Ar ? 18 : 230, yy, w - 250, 20), Theme.Text, tf | TextFormatFlags.EndEllipsis);
                    yy += 26;
                }
            };
            y += 30 + keys.Count * 26;
        }
    }

    // ---------------------------------------------------------------- filter button
    class Chip : Control
    {
        public bool On;
        public Chip()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint, true);
            BackColor = Theme.Bg; Font = Theme.F(9f); Cursor = Cursors.Hand;
        }
        public void Fit() { Width = TextRenderer.MeasureText(Text, Font).Width + 24; }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; Theme.Hq(g);
            using (var p = Theme.Round(new RectangleF(0.5f, 0.5f, Width - 1, Height - 1), Height / 2f - 1))
            {
                using (var b = new SolidBrush(On ? Theme.Fill : Theme.Surface)) g.FillPath(b, p);
                using (var pen = new Pen(On ? Theme.Fill : Theme.Border)) g.DrawPath(pen, p);
            }
            TextRenderer.DrawText(g, Text, Font, ClientRectangle, On ? Color.White : Theme.Soft, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
        }
    }

    // ---------------------------------------------------------------- one issue, collapsible
    class IssueCard : Control
    {
        readonly Finding f; readonly Str s; bool open, copied; Rectangle copyBox; public bool Shown = true; public event EventHandler Toggled;
        const int Collapsed = 66;
        public IssueCard(Finding finding, Str str, int width)
        {
            f = finding; s = str; Width = width; Height = Collapsed; Cursor = Cursors.Hand;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
        }
        protected override void OnMouseClick(MouseEventArgs e)
        {
            if (open && copyBox.Contains(e.Location)) CopyVerify(); else Toggle();
            base.OnMouseClick(e);
        }
        void CopyVerify()
        {
            try { Clipboard.SetText(f.Verify); } catch (System.Runtime.InteropServices.ExternalException) { return; }   // clipboard in use
            copied = true; Invalidate();
            var t = new Timer { Interval = 1600 }; t.Tick += delegate { t.Dispose(); copied = false; if (!IsDisposed) Invalidate(); }; t.Start();
        }
        public void Toggle()
        {
            open = !open;
            Height = open ? Measure() : Collapsed; Invalidate();
            if (Toggled != null) Toggled(this, EventArgs.Empty);
        }

        string VerifyTitle { get { return s.T("Verify", "التحقق"); } }
        TextFormatFlags BodyFlags { get { return TextFormatFlags.WordBreak | (s.Ar ? TextFormatFlags.Right | TextFormatFlags.RightToLeft : TextFormatFlags.Left); } }

        List<Tuple<string, string, Color, bool>> Blocks()
        {
            var b = new List<Tuple<string, string, Color, bool>>();
            if (f.RootCause.Length > 0) b.Add(Tuple.Create(s.T("Root cause", "السبب الجذري"), Txt.E(s.D(f.RootCause)), Theme.Text, true));
            if (f.Evidence.Count > 0) b.Add(Tuple.Create(s.T("Evidence", "الأدلة"), Txt.E(string.Join("\n", f.Evidence.Take(8).Select(x => "•  " + s.D(x)))), Theme.Text, false));
            if (f.Why.Length > 0) b.Add(Tuple.Create(s.T("Why it matters", "لماذا هذا مهم"), Txt.E(s.D(f.Why)), Theme.Text, false));
            if (f.Steps.Count > 0) b.Add(Tuple.Create(s.T("How to fix", "طريقة الحل"), Txt.E(string.Join("\n", f.Steps.Select((x, i) => (i + 1) + ".  " + s.D(x)))), Theme.Text, false));
            if (f.Verify.Length > 0) b.Add(Tuple.Create(VerifyTitle, Txt.E(f.VerifyIsCommand ? f.Verify : s.D(f.Verify)), Theme.Text, false));
            return b;
        }

        int Measure()
        {
            int h = Collapsed + 6, tw = Width - 48;
            using (var g = CreateGraphics())
                foreach (var b in Blocks())
                {
                    using (var f1 = Theme.F(8.5f)) h += 22 + TextRenderer.MeasureText(g, b.Item2, f1, new Size(tw, 2000), BodyFlags).Height + 12;
                }
            return h + 8;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; Theme.Hq(g);
            var col = f.Status == "Fail" ? Theme.Red : f.Status == "Warning" ? Theme.Amber : f.Status == "Pass" ? Theme.Green : Theme.Muted;
            using (var p = Theme.Round(new RectangleF(0.5f, 0.5f, Width - 1, Height - 1), 12))
            {
                using (var b = new SolidBrush(Theme.Surface)) g.FillPath(b, p);
                using (var pen = new Pen(Theme.Border)) g.DrawPath(pen, p);
            }
            using (var b = new SolidBrush(col)) g.FillRectangle(b, s.Ar ? Width - 4 : 0, 12, 4, Collapsed - 24);
            var tf = s.Ar ? TextFormatFlags.Right | TextFormatFlags.RightToLeft : TextFormatFlags.Left;
            string pill = s.Status(f.Status);
            int px = s.Ar ? Width - 18 - 64 : 18;
            using (var p = Theme.Round(new RectangleF(px, 12, 64, 20), 10)) using (var b = new SolidBrush(Theme.StatusFill(f.Status))) g.FillPath(b, p);
            using (var fo = Theme.F(8f, FontStyle.Bold)) TextRenderer.DrawText(g, pill, fo, new Rectangle(px, 12, 64, 20), Theme.StatusText(f.Status), TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
            using (var fo = Theme.F(10.5f, FontStyle.Bold)) TextRenderer.DrawText(g, Txt.E(s.D(f.Check)), fo, new Rectangle(s.Ar ? 160 : 92, 10, Width - 260, 24), Theme.Text, tf | TextFormatFlags.EndEllipsis);
            using (var fo = Theme.F(8f)) TextRenderer.DrawText(g, s.Cat(f.Category) + (f.Severity == "None" ? "" : "  ·  " + s.D(f.Severity)), fo, new Rectangle(s.Ar ? 18 : Width - 170, 14, 150, 18), Theme.Muted, s.Ar ? TextFormatFlags.Left : TextFormatFlags.Right);
            using (var fo = Theme.F(8.5f)) TextRenderer.DrawText(g, Txt.E(s.D(f.Detail)), fo, new Rectangle(s.Ar ? 62 : 18, 38, Width - 80, 20), Theme.Muted, tf | TextFormatFlags.EndEllipsis);
            using (var fo = Theme.F(9f)) TextRenderer.DrawText(g, open ? "▲" : "▼", fo, new Rectangle(s.Ar ? 14 : Width - 32, 38, 20, 20), Theme.Muted, TextFormatFlags.HorizontalCenter);
            if (!open) return;
            int y = Collapsed + 6, tw = Width - 48;
            foreach (var b in Blocks())
            {
                using (var fo = Theme.F(8f, FontStyle.Bold)) TextRenderer.DrawText(g, b.Item1.ToUpper(), fo, new Rectangle(24, y, tw, 18), b.Item4 ? Theme.Accent : Theme.Muted, tf);
                bool cmd = b.Item1 == VerifyTitle && f.VerifyIsCommand;
                if (cmd)
                {
                    copyBox = new Rectangle(s.Ar ? 24 : Width - 24 - 84, y - 4, 84, 24);
                    using (var p = Theme.Round(copyBox, 8)) { using (var br = new SolidBrush(copied ? Theme.Fill : Theme.Surface2)) g.FillPath(br, p); using (var pen = new Pen(Theme.Border)) g.DrawPath(pen, p); }
                    using (var fo = Theme.F(8f, FontStyle.Bold)) TextRenderer.DrawText(g, copied ? s.T("Copied", "تم النسخ") : s.T("Copy", "نسخ"), fo, copyBox, copied ? Color.White : Theme.Text, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
                }
                y += 22;
                Size sz; using (var fo = Theme.F(8.5f)) sz = TextRenderer.MeasureText(g, b.Item2, fo, new Size(tw, 2000), BodyFlags);
                if (b.Item4) using (var p = Theme.Round(new RectangleF(18, y - 4, Width - 36, sz.Height + 8), 8)) using (var br = new SolidBrush(Theme.AccentSoft)) g.FillPath(br, p);
                using (var fo = Theme.F(8.5f)) TextRenderer.DrawText(g, b.Item2, fo, new Rectangle(24, y, tw, sz.Height), b.Item3, cmd ? TextFormatFlags.Left | TextFormatFlags.WordBreak : BodyFlags);
                y += sz.Height + 12;
            }
        }
    }

    // ---------------------------------------------------------------- themed scrollbar
    class DarkScroll : Control
    {
        readonly ScrollableControl t; bool drag, hover; int grabOffset, lastPos = -1;
        readonly Timer sync = new Timer { Interval = 50 };

        public DarkScroll(ScrollableControl target)
        {
            t = target; Width = 12; BackColor = Theme.Bg; Cursor = Cursors.Default;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            t.Scroll += delegate { Invalidate(); };
            t.Layout += delegate { Invalidate(); };
            // wheel scrolling does not always raise Scroll, so follow the position cheaply
            sync.Tick += delegate { if (Pos != lastPos) { lastPos = Pos; Invalidate(); } };
            sync.Start();
            Disposed += delegate { sync.Dispose(); };
        }

        int Total { get { return Math.Max(t.DisplayRectangle.Height, 1); } }
        int View { get { return Parent != null ? Parent.ClientSize.Height : t.ClientSize.Height; } }
        int Pos { get { return -t.AutoScrollPosition.Y; } }
        int Max { get { return Math.Max(0, Total - View); } }

        Rectangle Thumb()
        {
            if (Max <= 0) return Rectangle.Empty;
            int track = Height - 8;
            int h = Math.Max(40, (int)((long)track * View / Total));
            int y = 4 + (int)((long)(track - h) * Pos / Max);
            int bw = hover || drag ? 8 : 5;
            return new Rectangle((Width - bw) / 2, y, bw, h);
        }

        void ScrollTo(int p) { p = Math.Max(0, Math.Min(Max, p)); t.AutoScrollPosition = new Point(0, p); lastPos = Pos; Invalidate(); }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; g.Clear(Theme.Bg);
            var th = Thumb(); if (th.IsEmpty) return;
            Theme.Hq(g);
            if (hover || drag) using (var p = Theme.Round(new RectangleF((Width - 8) / 2f, 4, 8, Height - 8), 4)) using (var b = new SolidBrush(Theme.Surface)) g.FillPath(b, p);
            var col = drag || hover ? Theme.Accent : Theme.Border;
            using (var p = Theme.Round(new RectangleF(th.X, th.Y, th.Width, th.Height), th.Width / 2f)) using (var b = new SolidBrush(col)) g.FillPath(b, p);
        }

        protected override void OnMouseEnter(EventArgs e) { hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { hover = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnMouseDown(MouseEventArgs e)
        {
            var th = Thumb(); if (th.IsEmpty) return;
            if (e.Y >= th.Top && e.Y <= th.Bottom) { drag = true; grabOffset = e.Y - th.Top; Capture = true; }
            else ScrollTo(Pos + (e.Y < th.Top ? -View : View));   // click on the track = one page
            Invalidate();
        }
        protected override void OnMouseMove(MouseEventArgs e)
        {
            if (!drag) return;
            var th = Thumb(); int track = Height - 8 - th.Height; if (track <= 0) return;
            ScrollTo((int)((long)(e.Y - 4 - grabOffset) * Max / track));
        }
        protected override void OnMouseUp(MouseEventArgs e) { drag = false; Capture = false; Invalidate(); }
        protected override void OnMouseWheel(MouseEventArgs e) { ScrollTo(Pos - e.Delta); }

        [System.Runtime.InteropServices.DllImport("uxtheme.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        static extern int SetWindowTheme(IntPtr hwnd, string app, string idList);
        public static void DarkNative(Control c) { try { SetWindowTheme(c.Handle, Theme.Dark ? "DarkMode_Explorer" : "Explorer", null); } catch { } }
    }
}
