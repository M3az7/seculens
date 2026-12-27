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
        static string Col(string st) { return st == "Fail" ? "var(--bad)" : st == "Warning" ? "var(--warn)" : st == "Pass" ? "var(--ok)" : "var(--muted)"; }
        const string LightCss = "--bg:#f4f6f7;--panel:#fff;--panel2:#e9edef;--line:#cdd4d8;--text:#1a1d1f;--muted:#5d666b;--accent:#0f766e;--ok:#1b7a43;--warn:#8f5d00;--bad:#c8102e;color-scheme:light";
        const string DarkCss = "--bg:#121214;--panel:#1c1c1f;--panel2:#26262a;--line:#34343a;--text:#f5f5f7;--muted:#a0a0a8;--accent:#2dd4bf;--ok:#3dbe74;--warn:#e8a814;--bad:#ff6161;color-scheme:dark";

        /// <summary>The report as a web page in the chosen theme. Printing and PDF always use the light colours.</summary>
        public static string Html(Report r, Str s, bool dark)
        {
            var b = new StringBuilder();
            string when = r.Generated.Length >= 16 ? r.Generated.Substring(0, 16).Replace("T", " ") : r.Generated;
            b.Append("<!DOCTYPE html><html lang=\"" + (s.Ar ? "ar\" dir=\"rtl" : "en") + "\"><head><meta charset=\"utf-8\"><title>SecuLens - " + H(r.Sys("computerName")) + "</title><style>")
             .Append(":root{" + (dark ? DarkCss : LightCss) + "}@media print{:root{" + LightCss + ";--bg:#fff}}@page{size:A4;margin:14mm}*{box-sizing:border-box}body{font-family:'Segoe UI',Tahoma,sans-serif;font-size:13px;line-height:1.6;color:var(--text);background:var(--bg);max-width:900px;margin:0 auto;padding:20px;-webkit-print-color-adjust:exact}html{background:var(--bg)}")
             .Append("header{border-bottom:3px solid var(--accent);padding-bottom:10px;margin-bottom:18px}h1{font-size:22px;margin:0;color:var(--accent)}h2{font-size:16px;margin:24px 0 10px;color:var(--accent);break-after:avoid}.m{color:var(--muted)}")
             .Append(".g{display:flex;gap:12px}.t{flex:1;background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:10px;text-align:center}.t b{display:block;font-size:22px}")
             .Append(".c{background:var(--panel);border:1px solid var(--line);border-inline-start:4px solid;border-radius:8px;padding:10px 14px;margin:0 0 10px}.c h3{font-size:14px;margin:0;break-after:avoid}.l{font-weight:600;margin-top:8px;color:var(--accent);break-after:avoid}ul,ol{margin:2px 0;padding-inline-start:22px}li,p{overflow-wrap:anywhere;margin:2px 0}")
             .Append("code{display:block;direction:ltr;text-align:left;background:var(--panel2);border-radius:6px;padding:6px 10px;font-family:Consolas,monospace;font-size:12px;white-space:pre-wrap;overflow-wrap:anywhere}table{width:100%;border-collapse:collapse}td,th{border-bottom:1px solid var(--line);padding:5px;text-align:start}")
             .Append("</style></head><body><header><h1>SecuLens</h1><div>" + H(s.T("Endpoint security report", "تقرير أمان الجهاز")) + "</div><div class=\"m\"><bdi>" + H(r.Sys("computerName")) + "</bdi> &middot; <bdi>" + H(r.Sys("osName") + " " + r.Sys("displayVersion")) + "</bdi> &middot; <bdi>" + H(when) + "</bdi></div></header>");
            b.Append("<div class=\"g\">");
            int n = 0; var tileCol = new[] { r.Rating == "Good" ? Col("Pass") : r.Rating == "Fair" ? Col("Warning") : Col("Fail"), Col("Fail"), Col("Warning"), Col("Pass") };
            foreach (var t in new[] { Tuple.Create(r.Score + "/100", s.T("Score", "الدرجة")), Tuple.Create(r.Fail.ToString(), s.T("Failed", "فاشلة")), Tuple.Create(r.Warn.ToString(), s.T("Warnings", "تحذيرات")),
                Tuple.Create(r.Pass.ToString(), s.T("Passed", "سليمة")), Tuple.Create(r.NcaPct + "%", "NCA ECC"), Tuple.Create(r.CisPct + "%", "CIS v8") }) {
                b.Append("<div class=\"t\"><b" + (n < tileCol.Length ? " style=\"color:" + tileCol[n] + "\"" : "") + "><bdi>" + H(t.Item1) + "</bdi></b>" + H(t.Item2) + "</div>"); n++; }
            b.Append("</div><p class=\"m\">" + H(s.T("Indicative mapping - formal compliance requires a qualified assessor.", "ربط استرشادي - الامتثال الرسمي يحتاج مقيّم معتمد.")) + "</p>");
            if (r.Comparison != null)
            {
                var c = r.Comparison;
                b.Append("<h2>" + H(s.T("Changes since the last scan", "التغييرات منذ آخر فحص")) + "</h2><p>" + H(s.T("Score", "الدرجة")) + ": <bdi>" + c.BaseScore + "</bdi> " + (s.Ar ? "&larr;" : "&rarr;") + " <bdi>" + r.Score + "</bdi> &middot; "
                    + H(s.T("Fixed", "تم إصلاحها")) + ": " + c.Fixed.Count + " &middot; " + H(s.T("New problems", "مشاكل جديدة")) + ": " + c.New.Count + " &middot; " + H(s.T("Got worse", "ساءت")) + ": " + c.Worse.Count + " &middot; " + H(s.T("Still open", "ما زالت مفتوحة")) + ": " + c.Open.Count + "</p>");
            }
            var issues = r.Issues().ToList();
            b.Append("<h2>" + H(s.T("Issues and how to fix them", "المشاكل وطريقة حلها")) + " (" + issues.Count + ")</h2>");
            foreach (var f in issues)
            {
                b.Append("<div class=\"c\" style=\"border-inline-start-color:" + (f.Status == "Warning" ? "#e8a814" : Col(f.Status)) + "\"><h3>" + H(s.D(f.Check)) + "</h3><div class=\"m\"><b style=\"color:" + Col(f.Status) + "\">" + H(s.Status(f.Status)) + "</b> &middot; " + H(s.Cat(f.Category)) + " &middot; " + H(s.D(f.Severity)) + "</div><p>" + H(s.D(f.Detail)) + "</p>");
                if (f.RootCause.Length > 0) b.Append("<div class=\"l\">" + H(s.T("Root cause", "السبب الجذري")) + "</div><p>" + H(s.D(f.RootCause)) + "</p>");
                if (f.Evidence.Count > 0) b.Append("<div class=\"l\">" + H(s.T("Evidence", "الأدلة")) + "</div><ul>" + string.Join("", f.Evidence.Take(8).Select(x => "<li>" + H(s.D(x)) + "</li>").ToArray()) + "</ul>");
                if (f.Why.Length > 0) b.Append("<div class=\"l\">" + H(s.T("Why it matters", "لماذا هذا مهم")) + "</div><p>" + H(s.D(f.Why)) + "</p>");
                if (f.Steps.Count > 0) b.Append("<div class=\"l\">" + H(s.T("How to fix", "طريقة الحل")) + "</div><ol>" + string.Join("", f.Steps.Select(x => "<li>" + H(s.D(x)) + "</li>").ToArray()) + "</ol>");
                if (f.Verify.Length > 0) b.Append("<div class=\"l\">" + H(s.T("Verify", "التحقق")) + "</div>" + (f.VerifyIsCommand ? "<code>" + H(f.Verify) + "</code>" : "<p>" + H(s.D(f.Verify)) + "</p>"));
                b.Append("</div>");
            }
            b.Append("<h2>" + H(s.T("Passed checks and information", "الفحوص السليمة والمعلومات")) + "</h2><table>");
            foreach (var f in r.Findings.Where(x => x.Status != "Fail" && x.Status != "Warning").OrderBy(x => x.Status == "Pass" ? 0 : 1))
                b.Append("<tr><td style=\"color:" + Col(f.Status) + "\">" + H(s.Status(f.Status)) + "</td><td>" + H(s.D(f.Check)) + "</td><td>" + H(s.D(f.Detail)) + "</td></tr>");
            return b.Append("</table></body></html>").ToString();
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
