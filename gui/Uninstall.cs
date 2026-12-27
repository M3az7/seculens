using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace SecuLens
{
    /// <summary>A program registered in Windows (Settings > Apps) on this computer.</summary>
    class InstalledApp
    {
        public string Name = "", Version = "", Publisher = "", Command = "", Key = "";
        public bool Msi, System, NoRemove, Update, PerUser;

        // parts of Windows, drivers and shared runtimes: removing them can break the computer or other programs
        static readonly Regex Shared = new Regex(@"redistributable|\bruntimes?\b|\bSDK\b|\.NET\b|webview|directx|vulkan|\bopenal\b|physx|\bdrivers?\b|chipset|firmware|\bBIOS\b|maintenance service|update helper|update health|\bKB\d{6,}|language pack|clr types|\bhotfix\b", RegexOptions.IgnoreCase);
        static readonly Regex Hardware = new Regex(@"^(intel|realtek|nvidia|advanced micro devices|amd|synaptics|qualcomm|atheros|broadcom|mediatek|waves audio|conexant|elan|alps|goodix|validity|dell|hp|hewlett|lenovo|asus|acer|msi|micro-star|gigabyte|samsung|toshiba|dynabook|fujitsu|microsoft windows)\b", RegexOptions.IgnoreCase);
        static readonly Regex MicrosoftApps = new Regex(@"^(microsoft )?(visual studio code|visual studio (community|professional|enterprise|build tools)|office|365|teams|powertoys|power bi|sql server management studio|azure data studio|project|visio|skype)\b", RegexOptions.IgnoreCase);

        /// <summary>True when SecuLens must not offer to remove it. When in doubt it is protected.</summary>
        public bool Protected
        {
            get
            {
                if (System || NoRemove || Update || Name.Length == 0 || Command.Length == 0) return true;
                if (Shared.IsMatch(Name) || Hardware.IsMatch(Publisher.Trim())) return true;
                if (Regex.IsMatch(Publisher, @"\bmicrosoft\b", RegexOptions.IgnoreCase) || Name.StartsWith("Microsoft ", StringComparison.OrdinalIgnoreCase) || Name.StartsWith("Windows ", StringComparison.OrdinalIgnoreCase))
                    if (!MicrosoftApps.IsMatch(Name)) return true;
                // an uninstaller inside the Windows folder belongs to Windows or a driver
                string file, args, win = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
                return !Msi && (Command.TrimStart('"', ' ').StartsWith(win, StringComparison.OrdinalIgnoreCase) || Regex.IsMatch(Command, @"^\W*(rundll32|cmd|powershell|wscript|cscript|mshta|regsvr32)\b", RegexOptions.IgnoreCase)
                    || Split(out file, out args) && file.StartsWith(win, StringComparison.OrdinalIgnoreCase));
            }
        }

        /// <summary>The program's own uninstaller; false when it is missing or not understood.</summary>
        public bool Split(out string file, out string args)
        {
            file = args = ""; string c = Environment.ExpandEnvironmentVariables(Command).Trim();
            if (Msi)
            {
                var id = Regex.Match(c, @"\{[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}");
                if (!id.Success) return false;
                file = Path.Combine(Environment.SystemDirectory, "msiexec.exe"); args = "/x " + id.Value; return true;
            }
            try
            {
                if (c.StartsWith("\""))
                {
                    int q = c.IndexOf('"', 1); if (q < 0) return false;
                    file = c.Substring(1, q - 1); args = c.Substring(q + 1).Trim();
                    return Path.IsPathRooted(file) && file.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(file);
                }
                foreach (Match m in Regex.Matches(c, @"\.exe(?=\s|$)", RegexOptions.IgnoreCase))   // a path with spaces and no quotes
                {
                    file = c.Substring(0, m.Index + 4); args = c.Substring(m.Index + 4).Trim();
                    if (Path.IsPathRooted(file) && File.Exists(file)) return true;
                }
            }
            catch (ArgumentException) { }
            return false;
        }
    }

    /// <summary>Reads the registered programs and starts their own uninstallers. Nothing is ever removed without a confirmation.</summary>
    static class Uninstaller
    {
        // replaced by the tests only
        public static Func<List<InstalledApp>> Source = Read;
        public static string Machine = Environment.MachineName;

        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool WTSQuerySessionInformation(IntPtr server, int session, int info, out IntPtr buffer, out int bytes);
        [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr memory);

        /// <summary>False when the app was opened with another account than the one signed in to Windows.</summary>
        static bool OwnSession()
        {
            IntPtr p; int n;
            if (!WTSQuerySessionInformation(IntPtr.Zero, -1, 5, out p, out n)) return true;
            string user = Marshal.PtrToStringUni(p); WTSFreeMemory(p);
            return string.IsNullOrEmpty(user) || string.Equals(user, Environment.UserName, StringComparison.OrdinalIgnoreCase);
        }

        static List<InstalledApp> Read()
        {
            var list = new List<InstalledApp>();
            Add(list, RegistryHive.LocalMachine, RegistryView.Registry64); Add(list, RegistryHive.LocalMachine, RegistryView.Registry32);
            if (OwnSession()) Add(list, RegistryHive.CurrentUser, RegistryView.Default);   // never the programs of the administrator who approved the prompt
            return list;
        }

        static void Add(List<InstalledApp> list, RegistryHive hive, RegistryView view)
        {
            if (view == RegistryView.Registry64 && !Environment.Is64BitOperatingSystem) return;
            try
            {
                using (var root = RegistryKey.OpenBaseKey(hive, view)) using (var un = root.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"))
                {
                    if (un == null) return;
                    foreach (var name in un.GetSubKeyNames())
                        try
                        {
                            using (var k = un.OpenSubKey(name))
                            {
                                if (k == null) continue;
                                Func<string, string> v = x => Convert.ToString(k.GetValue(x, "")).Trim(); Func<string, bool> on = x => v(x) == "1";
                                var a = new InstalledApp { Name = v("DisplayName"), Version = v("DisplayVersion"), Publisher = v("Publisher"), Command = v("UninstallString"), Key = hive + "|" + view + "|" + name,
                                    System = on("SystemComponent"), NoRemove = on("NoRemove"), Update = v("ParentKeyName").Length > 0 || v("ReleaseType").Length > 0, PerUser = hive == RegistryHive.CurrentUser };
                                a.Msi = Regex.IsMatch(a.Command, @"^\W*([A-Za-z]:\\[^""]*\\)?msiexec(\.exe)?\W", RegexOptions.IgnoreCase);
                                if (a.Name.Length > 0) list.Add(a);
                            }
                        }
                        catch (Exception) { }   // an entry that cannot be read is left out, so it cannot be removed
                }
            }
            catch (Exception) { }
        }

        /// <summary>The live entry of a program listed in a report, or null when it is not installed now.</summary>
        public static InstalledApp Find(List<InstalledApp> live, string name, string version)
        {
            var same = live.Where(a => a.Name == (name ?? "").Trim()).ToList();
            var exact = same.Where(a => a.Version == (version ?? "").Trim()).ToList(); if (exact.Count > 0) same = exact;
            return same.FirstOrDefault(a => a.Protected) ?? same.FirstOrDefault();   // one protected entry protects the name
        }

        static Process running;
        public static bool Busy { get { try { return running != null && !running.HasExited; } catch (Exception) { return false; } } }

        /// <summary>Starts the program's own uninstaller; Windows asks for administrator rights when it needs them.</summary>
        public static bool Start(InstalledApp a)
        {
            string file, args;
            if (a.Protected || Busy || !a.Split(out file, out args)) return false;
            running = Process.Start(new ProcessStartInfo(file, args) { UseShellExecute = true, WorkingDirectory = Path.GetDirectoryName(file) });
            return true;
        }
    }
}
