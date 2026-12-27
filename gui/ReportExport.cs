// Printable report (English or Arabic) and PDF export. Everything is created on this computer.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;

namespace SecuLens
{
    static class ReportExport
    {
        static string H(string s) { return WebUtility.HtmlEncode(s ?? ""); }
        /// <summary>Text that may mix Arabic and English: keeps its own direction, so dots and brackets stay in place.</summary>
        static string B(string s)
        {
            if (!System.Text.RegularExpressions.Regex.IsMatch(s ?? "", "[\u0600-\u06FF]")) return "<bdi>" + H(s) + "</bdi>";
            // commands, paths and menu names inside an Arabic sentence stay whole and left to right
            return "<bdi dir=\"rtl\">" + System.Text.RegularExpressions.Regex.Replace(s, "[!-~](?:[ -~]*[!-~])?", m =>
            {
                string x = m.Value, pre = "", post = "";
                while (x.Length > 0)
                {
                    char a = x[0], z = x[x.Length - 1]; int open = x.Count(c => c == '('), close = x.Count(c => c == ')');
                    if (".,;:!".IndexOf(z) >= 0 && !(x.Length == 2 && z == ':') && !System.Text.RegularExpressions.Regex.IsMatch(x, @"\s[A-Za-z]:$") || z == '(' || z == ')' && close > open) { post = z + post; x = x.Substring(0, x.Length - 1).TrimEnd(); if (x.Length + pre.Length + post.Length < m.Length) post = m.Value.Substring(pre.Length + x.Length); }
                    else if (a == ')' || a == ':' || a == ',' || a == '(' && open > close) { pre += a; x = x.Substring(1); int sp = x.Length - x.TrimStart().Length; pre += x.Substring(0, sp); x = x.Substring(sp); }
                    else break;
                }
                return H(pre) + (x.Any(char.IsLetter) ? "<bdi dir=\"ltr\">" + H(x) + "</bdi>" : H(x)) + H(post);
            }) + "</bdi>";
        }
        static string Tone(string st) { return st == "Fail" ? "bad" : st == "Warning" ? "warn" : st == "Pass" ? "ok" : "info"; }

        /// <summary>The style sheet lives in the scan script, so its own report and this one always look the same.</summary>
        static string Css()
        {
            using (var rs = System.Reflection.Assembly.GetExecutingAssembly().GetManifestResourceStream("agent.ps1"))
            using (var rd = new StreamReader(rs))
            {
                string t = rd.ReadToEnd(); int a = t.IndexOf("/*report-css*/", StringComparison.Ordinal), z = t.IndexOf("/*end-css*/", StringComparison.Ordinal);
                return a < 0 || z < a ? "" : t.Substring(a, z - a);
            }
        }

        const string Logo = "<svg class=\"logo\" viewBox=\"0 0 100 100\" aria-hidden=\"true\"><rect x=\"3\" y=\"3\" width=\"94\" height=\"94\" rx=\"20\" fill=\"#0c0c0e\"/><circle cx=\"45\" cy=\"45\" r=\"22\" fill=\"none\" stroke=\"#fff\" stroke-width=\"8\"/><path d=\"M62 62 80 80\" stroke=\"#2dd4bf\" stroke-width=\"10\" stroke-linecap=\"round\"/></svg>";

        static string Bar(string name, int pct)
        {
            return "<div class=\"meter\"><div><span>" + H(name) + "</span><b>" + pct + "%</b></div><i><u class=\"" + (pct >= 80 ? "ok" : pct >= 50 ? "warn" : "bad") + "\" style=\"width:" + Math.Max(2, Math.Min(100, pct)) + "%\"></u></i></div>";
        }

        static string Trend(List<KeyValuePair<DateTime, int>> h, bool rtl)
        {
            if (h.Count < 2) return "";
            const int w = 560, ht = 110; var b = new StringBuilder("<svg class=\"trend\" viewBox=\"0 0 " + w + " " + (ht + 24) + "\">"); var pts = new List<string>(); var marks = new StringBuilder();
            for (int i = 0; i < h.Count; i++)
            {
                double step = (w - 70.0) / (h.Count - 1); int x = (int)(35 + step * (rtl ? h.Count - 1 - i : i)), y = (int)(ht - 6 - (ht - 34) * h[i].Value / 100.0);
                pts.Add(x + "," + y);
                marks.Append("<circle cx=\"" + x + "\" cy=\"" + y + "\" r=\"4\"/><text x=\"" + x + "\" y=\"" + (y - 11) + "\" class=\"v\">" + h[i].Value + "</text>");
                if (h.Count <= 6 || i == 0 || i == h.Count - 1) marks.Append("<text x=\"" + x + "\" y=\"" + (ht + 18) + "\">" + h[i].Key.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture) + "</text>");
            }
            return b.Append("<line x1=\"0\" x2=\"" + w + "\" y1=\"" + (ht - 6) + "\" y2=\"" + (ht - 6) + "\"/><polyline points=\"" + string.Join(" ", pts.ToArray()) + "\"/>").Append(marks).Append("</svg>").ToString();
        }

        /// <summary>The report as one web page without any external files. Printing always uses the light colours.</summary>
        /// <param name="paper">For PDF: light colours and every collapsed section open.</param>
        public static string Html(Report r, Str s, bool dark, bool paper = false)
        {
            var b = new StringBuilder(); Func<string, string, string> T = (en, ar) => H(s.T(en, ar)); string open = paper ? " open" : "";
            string when = r.Generated.Length >= 16 ? r.Generated.Substring(0, 16).Replace("T", " ") : r.Generated;
            var issues = r.Issues().OrderByDescending(f => Math.Max(1, Report.SevRank(f.Severity))).ThenBy(f => f.Status == "Fail" ? 0 : 1).ThenByDescending(f => f.Weight).ToList();
            var ids = new Dictionary<Finding, string>(); foreach (var f in issues) ids[f] = "i" + (ids.Count + 1);
            string tone = r.Rating == "Good" ? "ok" : r.Rating == "Fair" ? "warn" : "bad";
            string rating = r.Rating == "Good" ? s.T("Good", "جيد") : r.Rating == "Fair" ? s.T("Fair", "متوسط") : r.Rating == "Poor" ? s.T("Poor", "ضعيف") : s.T("Critical", "حرج");
            string headline = r.Rating == "Good" ? s.T("This device is well protected", "حماية هذا الجهاز جيدة") : r.Rating == "Fair" ? s.T("This device needs some attention", "هذا الجهاز يحتاج إلى بعض التحسينات")
                : r.Rating == "Poor" ? s.T("This device has serious gaps", "في حماية هذا الجهاز ثغرات مهمة") : s.T("This device needs action now", "هذا الجهاز يحتاج إلى إجراء فوري");

            b.Append("<!DOCTYPE html><html lang=\"" + (s.Ar ? "ar\" dir=\"rtl" : "en") + "\" data-theme=\"" + (dark && !paper ? "dark" : "light") + "\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>SecuLens - " + H(r.Sys("computerName")) + "</title><style>").Append(Css()).Append("</style></head><body><main>");

            // ---- first page: result, summary, priorities
            b.Append("<header>" + Logo + "<div><b>SecuLens</b><span>" + T("Endpoint security report", "تقرير أمان الجهاز") + "</span></div><p><b>" + B(r.Sys("computerName")) + "</b><span>" + B(r.Sys("osName") + " " + r.Sys("displayVersion")) + "</span><span>" + B(when) + "</span></p></header>");
            b.Append("<section class=\"hero\"><div class=\"gauge " + tone + "\"><svg viewBox=\"0 0 120 120\"><circle cx=\"60\" cy=\"60\" r=\"52\"/><circle cx=\"60\" cy=\"60\" r=\"52\" class=\"on\" stroke-dasharray=\"" + (326.7 * r.Score / 100).ToString("0.0", System.Globalization.CultureInfo.InvariantCulture) + " 327\"/></svg><div><b>" + r.Score + "</b><span>" + T("out of 100", "من 100") + "</span></div><em>" + H(rating) + "</em></div>");
            b.Append("<div class=\"sum\"><h1>" + H(headline) + "</h1><p>" + T("The scan ran " + r.Findings.Count + " checks. Start with the priorities below, then work through the issues in order.", "شمل الفحص " + r.Findings.Count + " نتيجة. ابدأ بالأولويات أدناه، ثم عالج بقية المشاكل بالترتيب.") + "</p><div class=\"stats\">");
            foreach (var x in new[] { Tuple.Create(r.Fail, "bad", s.T("Failed", "فاشلة")), Tuple.Create(r.Warn, "warn", s.T("Warnings", "تحذيرات")), Tuple.Create(r.Pass, "ok", s.T("Passed", "سليمة")) })
                b.Append("<div class=\"" + x.Item2 + "\"><b>" + x.Item1 + "</b><span>" + H(x.Item3) + "</span></div>");
            if (r.Comparison != null) b.Append("<div class=\"" + (r.Comparison.Delta > 0 ? "ok" : r.Comparison.Delta < 0 ? "bad" : "info") + "\"><b><bdi dir=\"ltr\">" + (r.Comparison.Delta > 0 ? "+" : "") + r.Comparison.Delta + "</bdi></b><span>" + T("Since last scan", "منذ آخر فحص") + "</span></div>");
            b.Append("</div></div><div class=\"meters\"><h3>" + T("Compliance", "الامتثال") + "</h3>" + Bar("NCA ECC", r.NcaPct) + Bar("CIS Controls v8", r.CisPct) + "<small>" + T("Indicative", "استرشادي") + "</small></div></section>");

            var top = r.Issues().Take(5).ToList();
            if (top.Count > 0)
            {
                b.Append("<section><h2>" + T("Start here", "ابدأ من هنا") + "</h2><ol class=\"prio\">");
                foreach (var f in top)
                    b.Append("<li><a href=\"#" + ids[f] + "\"><b>" + B(s.D(f.Check)) + "</b></a><span class=\"pill " + Tone(f.Status) + "\">" + H(s.D(f.Severity)) + "</span><p>" + B(s.D(f.RootCause.Length > 0 ? f.RootCause : f.Detail)) + "</p></li>");
                b.Append("</ol></section>");
            }

            // ---- issues by severity
            b.Append("<section class=\"brk\"><h2>" + T("Issues and how to fix them", "المشاكل وطريقة حلها") + " <small>" + issues.Count + "</small></h2>");
            foreach (var g in issues.GroupBy(f => Math.Max(1, Report.SevRank(f.Severity))))
            {
                string gn = g.Key == 4 ? s.T("Critical", "حرجة") : g.Key == 3 ? s.T("High severity", "خطورة عالية") : g.Key == 2 ? s.T("Medium severity", "خطورة متوسطة") : s.T("Low severity", "خطورة منخفضة");
                b.Append("<h3 class=\"grp " + (g.Key >= 3 ? "bad" : g.Key == 2 ? "warn" : "info") + "\">" + H(gn) + " <small>" + g.Count() + "</small></h3>");
                foreach (var f in g)
                {
                    b.Append("<article id=\"" + ids[f] + "\" class=\"" + Tone(f.Status) + "\"><div class=\"top\"><h4>" + B(s.D(f.Check)) + "</h4><span class=\"pill " + Tone(f.Status) + "\">" + H(s.Status(f.Status)) + "</span><span class=\"cat\">" + H(s.Cat(f.Category)) + "</span></div><p class=\"det\">" + B(s.D(f.Detail)) + "</p>");
                    var left = new StringBuilder(); var right = new StringBuilder();
                    if (f.RootCause.Length > 0) left.Append("<h5>" + T("Root cause", "السبب الجذري") + "</h5><p>" + B(s.D(f.RootCause)) + "</p>");
                    if (f.Why.Length > 0) left.Append("<h5>" + T("Why it matters", "لماذا هذا مهم") + "</h5><p>" + B(s.D(f.Why)) + "</p>");
                    if (f.Evidence.Count > 0) left.Append("<h5>" + T("Evidence", "الأدلة") + "</h5><ul>" + string.Join("", f.Evidence.Select(x => "<li>" + B(s.D(x)) + "</li>").ToArray()) + "</ul>");
                    if (f.Steps.Count > 0) right.Append("<h5>" + T("How to fix", "طريقة الحل") + "</h5><ol>" + string.Join("", f.Steps.Select(x => "<li>" + B(s.D(x)) + "</li>").ToArray()) + "</ol>");
                    if (f.Verify.Length > 0) right.Append("<h5>" + T("Verify", "التحقق") + "</h5>" + (f.VerifyIsCommand ? "<code>" + H(f.Verify) + "</code>" : "<p>" + B(s.D(f.Verify)) + "</p>"));
                    b.Append("<div class=\"cols\">" + (right.Length > 0 ? "<div class=\"fix\">" + right + "</div>" : "") + (left.Length > 0 ? "<div>" + left + "</div>" : "") + "</div>");
                    var foot = new List<string>();
                    if (f.NcaIds.Length > 0) foot.Add("NCA ECC " + f.NcaIds); if (f.CisIds.Length > 0) foot.Add("CIS v8 " + f.CisIds); if (f.Reference.Length > 0) foot.Add(f.Reference);
                    if (foot.Count > 0) b.Append("<footer>" + string.Join(" &middot; ", foot.Select(B).ToArray()) + "</footer>");
                    b.Append("</article>");
                }
            }
            b.Append("</section>");

            // ---- comparison
            if (r.Comparison != null)
            {
                var c = r.Comparison; string arrow = s.Ar ? " &larr; " : " &rarr; ";
                b.Append("<section><h2>" + T("Changes since the last scan", "التغييرات منذ آخر فحص") + "</h2><div class=\"card cmp\"><div><small>" + T("Compared with", "مقارنة بفحص") + " " + B(c.BaseDate.ToString("yyyy-MM-dd HH:mm", System.Globalization.CultureInfo.InvariantCulture)) + "</small><b class=\"" + (c.Delta > 0 ? "ok" : c.Delta < 0 ? "bad" : "info") + "\"><bdi dir=\"ltr\">" + (c.Delta > 0 ? "+" : "") + c.Delta + "</bdi></b><small>" + T("Score", "الدرجة") + " " + c.BaseScore + arrow + r.Score + "</small></div>" + Trend(c.History, s.Ar) + "</div><div class=\"lists\">");
                foreach (var x in new[] { Tuple.Create(c.New, "bad", s.T("New problems", "مشاكل جديدة")), Tuple.Create(c.Worse, "bad", s.T("Got worse", "ساءت")), Tuple.Create(c.Fixed, "ok", s.T("Fixed", "تم إصلاحها")), Tuple.Create(c.Improved, "warn", s.T("Improved", "تحسّنت")), Tuple.Create(c.Open, "info", s.T("Still open", "ما زالت مفتوحة")) })
                {
                    if (x.Item1.Count == 0) continue; bool still = ReferenceEquals(x.Item1, c.Open);
                    b.Append("<div class=\"card " + x.Item2 + "\"><h4>" + H(x.Item3) + " <small>" + x.Item1.Count + "</small></h4><ul>");
                    foreach (var i in x.Item1) b.Append("<li>" + B(s.D(i.Check)) + " <small>" + (still ? H(s.Status(i.To)) + " &middot; " + T(i.Days + " day(s)", i.Days + " يوم") : H(s.Status(i.From)) + arrow + H(s.Status(i.To))) + "</small></li>");
                    b.Append("</ul></div>");
                }
                b.Append("</div>");
                if (c.MethodChanged) b.Append("<p class=\"note\">" + T("The compliance calculation changed since the earlier scan, so compliance percentages are not compared.", "تغيّرت طريقة حساب الامتثال منذ الفحص السابق، لذلك لا تُقارن نسب الامتثال.") + "</p>");
                if (c.Added > 0) b.Append("<p class=\"note\">" + T("This version added " + c.Added + " checks. The change above compares only the checks both scans have (from " + c.BaseScore + " to " + c.SameScore + "); the score and compliance percentages of this scan include the new checks.", "أضافت هذه النسخة " + c.Added + " فحصًا. التغيّر أعلاه محسوب على الفحوص المشتركة بين الفحصين فقط (من " + c.BaseScore + " إلى " + c.SameScore + ")، أما درجة هذا الفحص ونسب الامتثال فتشمل الفحوص الجديدة.") + "</p>");
                if (c.AdminMismatch) b.Append("<p class=\"note\">" + T("One of the two scans ran without administrator rights, so some differences may come from limited access.", "أحد الفحصين عمل دون صلاحيات مدير، فقد تكون بعض الفروق بسبب محدودية الوصول.") + "</p>");
                if (c.NewChecks.Count > 0) b.Append("<p class=\"note\">" + T("Checks that did not exist in the earlier version: ", "فحوص لم تكن موجودة في الإصدار السابق: ") + string.Join(s.Ar ? "، " : ", ", c.NewChecks.Select(x => B(s.D(x))).ToArray()) + "</p>");
                b.Append("</section>");
            }

            // ---- compliance
            b.Append("<section><h2>" + T("Compliance", "الامتثال") + "</h2><div class=\"lists\">");
            foreach (var x in new[] { Tuple.Create("NCA ECC", r.NcaPct, r.Nca), Tuple.Create("CIS Controls v8", r.CisPct, r.Cis) })
            {
                b.Append("<div class=\"card\"><h4>" + H(x.Item1) + " <small>" + x.Item2 + "%</small></h4><p class=\"note\">" + T(x.Item3.Count(k => k.Status == "compliant") + " compliant, " + x.Item3.Count(k => k.Status == "partial") + " partial, " + x.Item3.Count(k => k.Status != "compliant" && k.Status != "partial") + " non-compliant",
                    x.Item3.Count(k => k.Status == "compliant") + " ملتزم، " + x.Item3.Count(k => k.Status == "partial") + " جزئي، " + x.Item3.Count(k => k.Status != "compliant" && k.Status != "partial") + " غير ملتزم") + "</p><div class=\"ctl\">");
                foreach (var k in x.Item3) b.Append("<span class=\"" + (k.Status == "compliant" ? "ok" : k.Status == "partial" ? "warn" : "bad") + "\" title=\"" + k.P + " / " + k.W + " / " + k.F + "\"><b>" + H(k.Id) + "</b>" + k.Pct + "%</span>");
                b.Append("</div></div>");
            }
            b.Append("</div><p class=\"note\">" + T("Indicative mapping for awareness; formal compliance requires a qualified assessor.", "ربط استرشادي للتوعية؛ الامتثال الرسمي يحتاج إلى مقيّم معتمد.") + "</p></section>");

            // ---- details at the end
            var rest = r.Findings.Where(f => f.Status != "Fail" && f.Status != "Warning").ToList();
            b.Append("<section><h2>" + T("Details", "التفاصيل") + "</h2><details" + open + "><summary>" + T("Passed checks and information", "الفحوص السليمة والمعلومات") + " <small>" + rest.Count + "</small></summary><table>");
            foreach (var g in rest.GroupBy(f => f.Category))
            {
                b.Append("<tbody><tr class=\"cat\"><th colspan=\"3\">" + H(s.Cat(g.Key)) + "</th></tr>");
                foreach (var f in g) b.Append("<tr><td><span class=\"dot " + Tone(f.Status) + "\"></span>" + H(s.Status(f.Status)) + "</td><td>" + B(s.D(f.Check)) + "</td><td>" + B(s.D(f.Detail)) + (f.Evidence.Count > 0 ? "<small>" + string.Join("<br>", f.Evidence.Select(x => B(s.D(x))).ToArray()) + "</small>" : "") + "</td></tr>");
                b.Append("</tbody>");
            }
            b.Append("</table></details><details" + open + "><summary>" + T("Device information", "معلومات الجهاز") + "</summary><dl>");
            if (r.SysInfo != null) foreach (var k in r.SysInfo.Keys) { string v = r.Sys(k); b.Append("<div><dt>" + H(s.Ar ? s.D(k) : Label(k)) + "</dt><dd>" + B(v == "True" || v == "False" ? (s.Ar ? s.D(v) : v == "True" ? "Yes" : "No") : v) + "</dd></div>"); }
            b.Append("</dl></details></section><footer class=\"end\">");
            if (r.Label.Length > 0 && r.Label != "Not specified") b.Append(T("Label", "العنوان") + ": " + B(r.Label) + " &middot; ");
            if (r.ConsentBy.Length > 0) b.Append(T("Consent confirmed by", "أكّد الموافقة") + " " + B(r.ConsentBy) + " &middot; ");
            return b.Append(T("The scan is read-only and changed nothing on this device.", "الفحص للقراءة فقط ولم يغيّر شيئًا في هذا الجهاز.") + " &middot; " + B(r.Agent) + "</footer></main></body></html>").ToString();
        }

        /// <summary>computerName -> Computer name</summary>
        static string Label(string key)
        {
            string t = System.Text.RegularExpressions.Regex.Replace(key, "(?<=[a-z])(?=[A-Z])", " ").ToLowerInvariant().Replace("os ", "OS ").Replace("bios ", "BIOS ").Replace("ram gb", "RAM (GB)").Replace("cpu", "CPU");
            return char.ToUpperInvariant(t[0]) + t.Substring(1);
        }

        static string FindBrowser()
        {
            var roots = new[] { Environment.GetEnvironmentVariable("ProgramFiles(x86)"), Environment.GetEnvironmentVariable("ProgramW6432"), Environment.GetEnvironmentVariable("ProgramFiles"), Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) };
            foreach (var rel in new[] { @"Microsoft\Edge\Application\msedge.exe", @"Google\Chrome\Application\chrome.exe" })
                foreach (var root in roots) if (!string.IsNullOrEmpty(root)) { var p = Path.Combine(root, rel); if (File.Exists(p)) return p; }
            return null;
        }

        /// <summary>Prints the report to PDF with the installed Edge or Chrome, hidden and without network access. Returns an error text or null.</summary>
        public static string Pdf(string html, string target)
        {
            string exe = FindBrowser(); if (exe == null) return "browser";
            string dir = Path.Combine(Path.GetTempPath(), "SecuLens-" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(dir);
                string page = Path.Combine(dir, "report.html"), pdf = Path.Combine(dir, "report.pdf");
                File.WriteAllText(page, html, new UTF8Encoding(false));
                var psi = new ProcessStartInfo(exe, "--headless --disable-gpu --no-first-run --no-default-browser-check --disable-extensions --disable-sync --disable-background-networking --disable-component-update"
                    + " --host-resolver-rules=\"MAP * ~NOTFOUND\" --no-pdf-header-footer --user-data-dir=\"" + Path.Combine(dir, "profile") + "\" --print-to-pdf=\"" + pdf + "\" \"" + new Uri(page).AbsoluteUri + "\"")
                    { UseShellExecute = false, CreateNoWindow = true };
                using (var p = Process.Start(psi)) if (!p.WaitForExit(60000)) { try { p.Kill(); } catch { } return "timeout"; }
                if (!File.Exists(pdf) || new FileInfo(pdf).Length == 0) return "empty";
                File.Copy(pdf, target, true); return null;
            }
            catch (Exception ex) { return ex.Message; }
            finally
            {
                for (int i = 0; i < 5; i++) { try { if (Directory.Exists(dir)) Directory.Delete(dir, true); break; } catch { System.Threading.Thread.Sleep(300); } }
            }
        }
    }
}
