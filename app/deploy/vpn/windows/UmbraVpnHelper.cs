/*
 * Umbra VPN helper for Windows - the only part of Umbra that runs with administrator rights.
 *
 * It does on Windows what scripts/vpn-helper.js does on Linux and macOS, with the same commands
 * and answers: up, set-peer, take, drop, reroute, clear-peer, down, status, stats, guard, nodes. It is a Windows
 * service. The app talks to it over a named pipe that only the user who installed it can open.
 * Every field is checked against strict patterns, and no command line is ever built from
 * anything that has not passed them.
 *
 * It is one file in plain C# (version 5, the one every Windows can compile by itself): the
 * installer compiles this very text with the compiler that comes with Windows, so what runs as
 * administrator is what can be read here.
 *
 * The tunnel is WireGuard for Windows, installed by the user from wireguard.com: its own service
 * makes the interface. The helper sets the peer, the address and the routes.
 *
 * The firewall is the Windows Filtering Platform, the layer below "Windows Firewall". While it is
 * loaded a program may open a connection only
 *   - on the loopback, or into the tunnel (IPv4; the tunnel carries no IPv6),
 *   - to an Umbra node this app is linked to: an address AND a port,
 *   - to the local network's private addresses, but never DNS,
 *   - as DHCP, or what IPv6 needs to keep its addresses (nothing that leaves the link).
 * Everything else is refused, whatever the routes and the Windows Firewall say. Connections that
 * were open before are judged again by the new rules. The rules stay when this service stops
 * (the kill switch) and are gone after a restart of the computer, as on Linux.
 */
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;

namespace Umbra
{
    class Refused : Exception
    {
        public Refused(string m) : base(m) { }
    }

    /* ------------------------------------------------------------------ what may be asked */
    static class Check
    {
        const string Octet = @"(25[0-5]|2[0-4]\d|1?\d?\d)";
        static readonly Regex Key = new Regex(@"\A[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=\z");
        static readonly Regex Ip4 = new Regex(@"\A" + Octet + @"(\." + Octet + @"){3}\z");
        static readonly Regex Cidr4 = new Regex(@"\A" + Octet + @"(\." + Octet + @"){3}/(3[0-2]|[12]?\d)\z");
        static readonly Regex Name = new Regex(@"\A[0-9a-f]{8,64}\z");
        public static bool IsKey(string s) { return s != null && Key.IsMatch(s); }
        public static bool IsIp(string s) { return s != null && Ip4.IsMatch(s); }
        public static bool IsCidr(string s) { return s != null && Cidr4.IsMatch(s); }
        public static bool IsOwner(string s) { return s != null && Name.IsMatch(s); }
        public static bool IsEndpoint(string s)
        {
            if (s == null) return false;
            int i = s.IndexOf(':');
            int port;
            return i > 0 && IsIp(s.Substring(0, i)) && s.Length - i <= 6 &&
                int.TryParse(s.Substring(i + 1), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out port) &&
                port > 0 && port < 65536;
        }
        public static uint Number(string ip)
        {
            uint n = 0;
            foreach (string p in ip.Split('.')) n = (n << 8) | uint.Parse(p);
            return n;
        }
    }

    class Peer
    {
        public string PublicKey, Psk, Endpoint;
        public List<string> Allowed;
        public static Peer From(object o)
        {
            var d = o as Dictionary<string, object>;
            if (d == null) throw new Refused("invalid peer");
            var p = new Peer { PublicKey = Text(d, "publicKey"), Psk = Text(d, "psk"), Endpoint = Text(d, "endpoint") };
            if (!Check.IsKey(p.PublicKey) || !Check.IsKey(p.Psk) || !Check.IsEndpoint(p.Endpoint)) throw new Refused("invalid peer");
            p.Allowed = new List<string>();
            object a;
            if (d.TryGetValue("allowed", out a) && a != null)
            {
                var list = a as System.Collections.IList;
                if (list == null || list.Count < 1 || list.Count > 400) throw new Refused("invalid peer");
                foreach (object x in list)
                {
                    // (the tunnel has no IPv6 address: its routes are left out, and the firewall refuses IPv6)
                    if ((x as string) == "::/0") continue;
                    if (!Check.IsCidr(x as string)) throw new Refused("invalid peer");
                    p.Allowed.Add((string)x);
                }
            }
            // (0.0.0.0/0 would make WireGuard for Windows load a firewall of its own, which would
            // also stop the links that have to stay outside the tunnel: two halves do not)
            if (p.Allowed.Count == 0 || p.Allowed.Contains("0.0.0.0/0")) p.Allowed = new List<string> { "0.0.0.0/1", "128.0.0.0/1" };
            return p;
        }
        public static string Text(Dictionary<string, object> d, string k)
        {
            object v;
            return d.TryGetValue(k, out v) ? v as string : null;
        }
    }

    /* ------------------------------------------------------------------ the firewall (WFP) */
    static class Wfp
    {
        [StructLayout(LayoutKind.Sequential)] struct DISPLAY { public IntPtr name, description; }
        [StructLayout(LayoutKind.Sequential)] struct BLOB { public uint size; public IntPtr data; }
        [StructLayout(LayoutKind.Sequential)] struct VALUE { public uint type; public ulong value; }
        [StructLayout(LayoutKind.Sequential)] struct CONDITION { public Guid field; public uint match; public VALUE value; }
        [StructLayout(LayoutKind.Sequential)] struct ACTION { public uint type; public Guid filterType; }
        [StructLayout(LayoutKind.Sequential)]
        struct SUBLAYER { public Guid key; public DISPLAY display; public uint flags; public IntPtr provider; public BLOB data; public ushort weight; }
        [StructLayout(LayoutKind.Sequential)]
        struct FILTER
        {
            public Guid key; public DISPLAY display; public uint flags; public IntPtr provider; public BLOB data;
            public Guid layer, sublayer; public VALUE weight; public uint conditions; public IntPtr condition; public ACTION action;
            public ulong context0, context1; public IntPtr reserved; public ulong id; public VALUE effective;
        }
        [StructLayout(LayoutKind.Sequential)] struct ADDR4 { public uint addr, mask; }

        const string Dll = "fwpuclnt.dll";
        [DllImport(Dll)] static extern uint FwpmEngineOpen0(IntPtr server, uint authn, IntPtr identity, IntPtr session, out IntPtr engine);
        [DllImport(Dll)] static extern uint FwpmEngineClose0(IntPtr engine);
        [DllImport(Dll)] static extern uint FwpmTransactionBegin0(IntPtr engine, uint flags);
        [DllImport(Dll)] static extern uint FwpmTransactionCommit0(IntPtr engine);
        [DllImport(Dll)] static extern uint FwpmTransactionAbort0(IntPtr engine);
        [DllImport(Dll)] static extern uint FwpmSubLayerAdd0(IntPtr engine, ref SUBLAYER s, IntPtr sd);
        [DllImport(Dll)] static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);
        [DllImport(Dll)] static extern uint FwpmSubLayerGetByKey0(IntPtr engine, ref Guid key, out IntPtr s);
        [DllImport(Dll)] static extern uint FwpmFilterAdd0(IntPtr engine, ref FILTER f, IntPtr sd, out ulong id);
        [DllImport(Dll)] static extern uint FwpmFilterDeleteByKey0(IntPtr engine, ref Guid key);
        [DllImport(Dll)] static extern void FwpmFreeMemory0(ref IntPtr p);

        const uint NOT_FOUND_FILTER = 0x80320003, NOT_FOUND_SUBLAYER = 0x80320007;
        const uint U8 = 1, U16 = 2, U32 = 3, U64 = 4, V4 = 0x100, V6 = 0x101;
        const uint EQUAL = 0, ALL_SET = 6;
        const uint BLOCK = 0x1001, PERMIT = 0x1002;
        const uint LOOPBACK = 1;

        static readonly Guid Sub = new Guid("7d0c1d5e-52a5-4b0e-9d1a-0c5b6f3a7e10");
        static readonly Guid ConnectV4 = new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82");
        static readonly Guid ConnectV6 = new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
        static readonly Guid AcceptV4 = new Guid("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
        static readonly Guid AcceptV6 = new Guid("a3b42c97-9f04-4672-b87e-cee9c483257f");
        // every packet of its own, not only the first of a connection (see Load)
        static readonly Guid OutV4 = new Guid("09e61aea-d214-46e2-9b21-b26b0b2f28c8");
        static readonly Guid OutV6 = new Guid("e1735bde-013f-4655-b351-a49e15762df0");
        static readonly Guid ForwardV4 = new Guid("a82acc24-4ee1-4ee1-b465-fd1d25cb10a4");
        static readonly Guid ForwardV6 = new Guid("7b964818-19c7-493a-b71f-832c3684d28c");
        static readonly Guid Interface = new Guid("4cd62a49-59c3-4969-b7f3-bda5d32890a4");
        static readonly Guid RemoteAddr = new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
        static readonly Guid RemotePort = new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b");
        static readonly Guid LocalPort = new Guid("0c1ba1af-5765-453f-af22-a8f791ac775b");
        static readonly Guid Protocol = new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
        static readonly Guid Flags = new Guid("632ce23b-5167-435c-86d7-e903684aa80c");
        static readonly Guid Destination = new Guid("2d79133b-b390-45c6-8699-acaceaafed33");

        // private and link-local addresses, local multicast, broadcast: nothing that is routed on the internet
        static readonly string[] Local = { "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/24", "239.0.0.0/8", "255.255.255.255/32" };
        const int MAX_FILTERS = 2048;

        static void Ok(uint r, string what)
        {
            if (r != 0) throw new Exception("the Windows firewall layer refused " + what + " (0x" + r.ToString("x8") + ")");
        }
        /** The key of rule number i: rules are taken out again by these, also those of a helper before this one. */
        static Guid KeyOf(int i)
        {
            byte[] b = Sub.ToByteArray();
            b[14] = (byte)(i >> 8);
            b[15] = (byte)i;
            b[8] = 0xa5;
            return new Guid(b);
        }

        class Cond
        {
            public Guid Field; public uint Match, Type; public ulong Value; public byte[] Bytes;
        }
        static Cond Eq(Guid f, uint type, ulong v) { return new Cond { Field = f, Match = EQUAL, Type = type, Value = v }; }
        static Cond Loop() { return new Cond { Field = Flags, Match = ALL_SET, Type = U32, Value = LOOPBACK }; }
        static Cond Net4(Guid f, string cidr)
        {
            string[] p = cidr.Split('/');
            int len = int.Parse(p[1]);
            uint mask = len == 0 ? 0 : uint.MaxValue << (32 - len);
            byte[] b = new byte[8];
            BitConverter.GetBytes(Check.Number(p[0]) & mask).CopyTo(b, 0);
            BitConverter.GetBytes(mask).CopyTo(b, 4);
            return new Cond { Field = f, Match = EQUAL, Type = V4, Bytes = b };
        }
        static Cond Net6(string addr, byte len)
        {
            byte[] b = new byte[17];
            IPAddress.Parse(addr).GetAddressBytes().CopyTo(b, 0);
            b[16] = len;
            return new Cond { Field = RemoteAddr, Match = EQUAL, Type = V6, Bytes = b };
        }

        class Rules
        {
            public readonly List<Action<IntPtr, List<IntPtr>>> All = new List<Action<IntPtr, List<IntPtr>>>();
            int n;
            public void Add(Guid layer, byte weight, uint action, params Cond[] conds)
            {
                int i = n++;
                if (i >= MAX_FILTERS) throw new Exception("too many firewall rules");
                All.Add(delegate (IntPtr engine, List<IntPtr> mem)
                {
                    int size = Marshal.SizeOf(typeof(CONDITION));
                    IntPtr list = conds.Length == 0 ? IntPtr.Zero : Keep(mem, size * conds.Length);
                    for (int k = 0; k < conds.Length; k++)
                    {
                        Cond c = conds[k];
                        ulong v = c.Value;
                        if (c.Bytes != null)
                        {
                            IntPtr p = Keep(mem, c.Bytes.Length);
                            Marshal.Copy(c.Bytes, 0, p, c.Bytes.Length);
                            v = (ulong)p.ToInt64();
                        }
                        else if (c.Type == U64)
                        {
                            IntPtr p = Keep(mem, 8);
                            Marshal.WriteInt64(p, (long)c.Value);
                            v = (ulong)p.ToInt64();
                        }
                        var cond = new CONDITION { field = c.Field, match = c.Match, value = new VALUE { type = c.Type, value = v } };
                        Marshal.StructureToPtr(cond, new IntPtr(list.ToInt64() + k * size), false);
                    }
                    IntPtr name = Marshal.StringToHGlobalUni("Umbra VPN");
                    mem.Add(name);
                    var f = new FILTER
                    {
                        key = KeyOf(i), display = new DISPLAY { name = name }, layer = layer, sublayer = Sub,
                        weight = new VALUE { type = U8, value = weight }, conditions = (uint)conds.Length, condition = list,
                        action = new ACTION { type = action },
                    };
                    ulong id;
                    Ok(FwpmFilterAdd0(engine, ref f, IntPtr.Zero, out id), "a rule");
                });
            }
        }
        static IntPtr Keep(List<IntPtr> mem, int n)
        {
            IntPtr p = Marshal.AllocHGlobal(n);
            mem.Add(p);
            return p;
        }

        static void InEngine(Action<IntPtr> what)
        {
            IntPtr e;
            Ok(FwpmEngineOpen0(IntPtr.Zero, 10, IntPtr.Zero, IntPtr.Zero, out e), "a session");
            try
            {
                Ok(FwpmTransactionBegin0(e, 0), "a change");
                bool done = false;
                try
                {
                    what(e);
                    Ok(FwpmTransactionCommit0(e), "the change");
                    done = true;
                }
                finally
                {
                    if (!done) FwpmTransactionAbort0(e);
                }
            }
            finally
            {
                FwpmEngineClose0(e);
            }
        }
        static void Clear(IntPtr e)
        {
            // (they are numbered from 0 without a gap: the first that is not there is the end)
            for (int i = 0; i < MAX_FILTERS; i++)
            {
                Guid k = KeyOf(i);
                uint r = FwpmFilterDeleteByKey0(e, ref k);
                if (r == NOT_FOUND_FILTER) break;
                Ok(r, "taking out a rule");
            }
            Guid s = Sub;
            uint q = FwpmSubLayerDeleteByKey0(e, ref s);
            if (q != NOT_FOUND_SUBLAYER) Ok(q, "taking the rules out");
        }

        /** Whether the rules are loaded. */
        public static bool Loaded()
        {
            IntPtr e, s;
            Ok(FwpmEngineOpen0(IntPtr.Zero, 10, IntPtr.Zero, IntPtr.Zero, out e), "a session");
            try
            {
                Guid k = Sub;
                if (FwpmSubLayerGetByKey0(e, ref k, out s) != 0) return false;
                FwpmFreeMemory0(ref s);
                return true;
            }
            finally
            {
                FwpmEngineClose0(e);
            }
        }
        public static void Remove() { InEngine(Clear); }

        /**
         * Replace the rules in one step: there is no moment without them. luid: the tunnel's interface (0: none).
         *
         * The decision is made twice. Where a connection begins, what is refused fails at once. But Windows
         * asks there only once for what a program goes on sending. (scripts/winvpntest.js found nothing that
         * got around the tunnel that way, also before 1.14.5; this does not leave it to that.) So every packet
         * is looked at again as it leaves, by the interface it leaves by.
         */
        public static void Load(IEnumerable<string> nodes, IEnumerable<string> inbound, string endpoint, IEnumerable<ulong> luids)
        {
            var r = new Rules();
            Guid[] v4 = { ConnectV4, AcceptV4, OutV4 }, v6 = { ConnectV6, AcceptV6, OutV6 };
            Guid[] go = { ConnectV4, OutV4 }, come = { AcceptV4, OutV4 };
            // the higher number is looked at first; the first rule that fits decides
            foreach (Guid l in v4.Concat(v6)) r.Add(l, 15, PERMIT, Loop());
            foreach (ulong luid in luids)
                foreach (Guid l in v4) r.Add(l, 14, PERMIT, Eq(Interface, U64, luid));
            foreach (string n in nodes.Distinct())
            {
                string[] p = n.Split(':');
                foreach (Guid l in go) r.Add(l, 13, PERMIT, Eq(Protocol, U8, 6), Eq(RemoteAddr, U32, Check.Number(p[0])), Eq(RemotePort, U16, ulong.Parse(p[1])));
            }
            foreach (string n in inbound.Distinct())
            {
                string[] p = n.Split(':');
                foreach (Guid l in come) r.Add(l, 13, PERMIT, Eq(Protocol, U8, 6), Eq(RemoteAddr, U32, Check.Number(p[0])), Eq(LocalPort, U16, ulong.Parse(p[1])));
            }
            if (endpoint != null && !endpoint.StartsWith("127."))
            {
                string[] p = endpoint.Split(':');
                foreach (Guid l in v4)
                    r.Add(l, 13, PERMIT, Eq(Protocol, U8, 17), Eq(RemoteAddr, U32, Check.Number(p[0])), Eq(RemotePort, U16, ulong.Parse(p[1])));
            }
            // DNS anywhere but into the tunnel or on this computer: refused, also on the local network
            foreach (ulong proto in new ulong[] { 6, 17 })
                foreach (ulong port in new ulong[] { 53, 853 })
                    foreach (Guid l in go) r.Add(l, 12, BLOCK, Eq(Protocol, U8, proto), Eq(RemotePort, U16, port));
            foreach (string c in Local)
                foreach (Guid l in v4) r.Add(l, 10, PERMIT, Net4(RemoteAddr, c));
            foreach (Guid l in v4) r.Add(l, 10, PERMIT, Eq(Protocol, U8, 17), Eq(LocalPort, U16, 68), Eq(RemotePort, U16, 67));
            // IPv6: finding the router and the neighbours, and DHCPv6, on this link only
            foreach (Guid l in v6)
                foreach (Cond net in new[] { Net6("fe80::", 10), Net6("ff02::", 16) })
                {
                    // (for ICMP the "local port" is the message's type)
                    foreach (ulong type in new ulong[] { 133, 134, 135, 136, 143 })
                        r.Add(l, 10, PERMIT, Eq(Protocol, U8, 58), Eq(LocalPort, U16, type), net);
                    r.Add(l, 10, PERMIT, Eq(Protocol, U8, 17), Eq(LocalPort, U16, 546), Eq(RemotePort, U16, 547), net);
                }
            foreach (Guid l in v4.Concat(v6)) r.Add(l, 0, BLOCK);
            // passed on for a virtual machine or another computer: to the local network only
            foreach (string c in Local) r.Add(ForwardV4, 10, PERMIT, Net4(Destination, c));
            r.Add(ForwardV4, 0, BLOCK);
            r.Add(ForwardV6, 0, BLOCK);

            var mem = new List<IntPtr>();
            try
            {
                InEngine(delegate (IntPtr e)
                {
                    Clear(e);
                    IntPtr name = Marshal.StringToHGlobalUni("Umbra VPN");
                    mem.Add(name);
                    var s = new SUBLAYER { key = Sub, display = new DISPLAY { name = name }, weight = 0xffff };
                    Ok(FwpmSubLayerAdd0(e, ref s, IntPtr.Zero), "the rules");
                    foreach (var add in r.All) add(e, mem);
                });
            }
            finally
            {
                foreach (IntPtr p in mem) Marshal.FreeHGlobal(p);
            }
        }
    }

    /* ------------------------------------------------------------------ routes */
    static class Routes
    {
        [DllImport("iphlpapi.dll", CharSet = CharSet.Unicode)] static extern uint ConvertInterfaceAliasToLuid(string alias, out ulong luid);
        [DllImport("iphlpapi.dll")] static extern void InitializeIpForwardEntry(byte[] row);
        [DllImport("iphlpapi.dll")] static extern uint CreateIpForwardEntry2(byte[] row);
        [DllImport("iphlpapi.dll")] static extern uint DeleteIpForwardEntry2(byte[] row);

        public static ulong Luid(string alias)
        {
            ulong l;
            return ConvertInterfaceAliasToLuid(alias, out l) == 0 ? l : 0;
        }
        /** MIB_IPFORWARD_ROW2 (104 bytes): the interface at 0, the destination at 12, the next hop at 44, the metric at 84. */
        static byte[] Row(ulong luid, string cidr)
        {
            var b = new byte[104];
            InitializeIpForwardEntry(b);
            BitConverter.GetBytes(luid).CopyTo(b, 0);
            string[] p = cidr.Split('/');
            b[12] = 2; // AF_INET
            IPAddress.Parse(p[0]).GetAddressBytes().CopyTo(b, 16);
            b[40] = byte.Parse(p[1]);
            b[44] = 2; // (next hop 0.0.0.0: the interface itself)
            BitConverter.GetBytes((uint)0).CopyTo(b, 84);
            return b;
        }
        public static void Add(ulong luid, string cidr)
        {
            uint r = CreateIpForwardEntry2(Row(luid, cidr));
            if (r != 0 && r != 5010) throw new Exception("could not add the route " + cidr + " (" + r + ")"); // (5010: it is there)
        }
        public static void Remove(ulong luid, string cidr) { DeleteIpForwardEntry2(Row(luid, cidr)); }
    }

    /* ------------------------------------------------------------------ the helper */
    class Helper
    {
        public const int VERSION = 8; // of the commands: the same numbers as scripts/vpn-helper.js (5: "dnsPort", which no app sends on Windows: see src/vpn/dns.js); 6: the firewall looks at every packet; 7: "take" and "drop", two tunnels taking turns; 8: three circuits
        /*
         * Two tunnels taking turns (version 7): the next webhost's tunnel comes up as a second WireGuard tunnel
         * (umbra1, or umbra0 again) while the one in use goes on. Once it has shaken hands, the one in use gets a
         * higher interface metric: new connections take the new one, and those that were open keep the one they
         * began in, as Windows sends a packet only out of the interface that has its source address (the "strong
         * host" model, the default). The firewall lets both through all along.
         */
        const string IFACE = "umbra0", SPARE = "umbra1";
        /*
         * Circuits (version 8): circuit c takes turns on umbra<2c> and umbra<2c+1> as the first does on umbra0 and umbra1.
         * Each has its own share of the internet's addresses (the app splits them): its routes lead into its tunnel. Until
         * it has one, they lead into its interface with no peer, where everything goes nowhere (as a blackhole route would).
         */
        const int CIRCUITS = 3;
        static readonly string[] NAMES = Enumerable.Range(0, 2 * CIRCUITS).Select(i => "umbra" + i).ToArray();
        class Lane
        {
            public string Cur, OldIf, Address, OldAddress, Key, OldKey;
            public Peer Peer, OldPeer;
            public List<string> Routed = new List<string>(), OldRouted = new List<string>();
        }
        readonly Dictionary<int, Lane> extra = new Dictionary<int, Lane>();
        string cur = IFACE; // the interface new connections go into
        string oldIf, oldAddress, oldKey; // the tunnel before, kept for the connections it has
        Peer oldPeer;
        List<string> oldRouted = new List<string>();
        readonly string dir, wireguard, wg;
        readonly object gate = new object();

        bool up, killSwitch;
        string address, dns, privateKey, owner;
        Peer peer;
        List<string> routed = new List<string>();

        bool guardOn, guardArmed, guardAdopted;
        string guardError, guardEndpoint, guardDns;
        int restored;
        List<string> nodes = new List<string>(), inbound = new List<string>();

        public Helper(string dir)
        {
            this.dir = dir;
            string wgDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WireGuard");
            wireguard = Path.Combine(wgDir, "wireguard.exe");
            wg = Path.Combine(wgDir, "wg.exe");
        }
        string ConfOf(string name) { return Path.Combine(dir, name + ".conf"); }
        string StateFile { get { return Path.Combine(dir, "state.json"); } }

        string Run(string exe, params string[] args)
        {
            if (!File.Exists(exe)) throw new Exception("WireGuard for Windows is not installed. Get it from wireguard.com/install, then turn the VPN on again");
            // (every argument is a constant of this file, a checked value or a path below this folder: none has a quote in it)
            var info = new ProcessStartInfo(exe, string.Join(" ", args.Select(a => "\"" + a + "\"").ToArray()))
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = dir,
            };
            using (var p = Process.Start(info))
            {
                var err = new StringBuilder();
                p.ErrorDataReceived += (s, e) => { if (e.Data != null) lock (err) err.AppendLine(e.Data); };
                p.BeginErrorReadLine();
                var read = p.StandardOutput.ReadToEndAsync();
                if (!p.WaitForExit(20000))
                {
                    try { p.Kill(); } catch (Exception) { }
                    throw new Exception(Path.GetFileName(exe) + " did not finish");
                }
                p.WaitForExit();
                string said;
                lock (err) said = err.ToString().Trim();
                if (p.ExitCode != 0) throw new Exception(Path.GetFileName(exe) + " " + (args.Length > 0 ? args[0] : "") + ": " + (said.Length > 0 ? said : "failed (" + p.ExitCode + ")"));
                return read.Result;
            }
        }
        string Netsh(params string[] args)
        {
            return Run(Path.Combine(Environment.SystemDirectory, "netsh.exe"), args);
        }

        /* ---------- the tunnel's interface ---------- */
        static ServiceController Tunnel(string name)
        {
            return ServiceController.GetServices().FirstOrDefault(s => s.ServiceName == "WireGuardTunnel$" + name);
        }
        static void Until(Func<bool> done, int ms, string what)
        {
            for (int waited = 0; !done(); waited += 100)
            {
                if (waited >= ms) throw new Exception(what);
                Thread.Sleep(100);
            }
        }
        string WgConf(bool whole) { return WgConf(whole, privateKey, address, dns, peer); }
        static string WgConf(bool whole, string privateKey, string address, string dns, Peer peer)
        {
            var l = new List<string> { "[Interface]", "PrivateKey = " + privateKey };
            if (whole)
            {
                l.Add("Address = " + address + "/32");
                if (dns != null) l.Add("DNS = " + dns);
                l.Add("Table = off"); // (the routes are this helper's: they change while the tunnel stays)
            }
            if (peer != null)
            {
                l.Add("");
                l.Add("[Peer]");
                l.Add("PublicKey = " + peer.PublicKey);
                l.Add("PresharedKey = " + peer.Psk);
                l.Add("Endpoint = " + peer.Endpoint);
                l.Add("AllowedIPs = " + string.Join(", ", peer.Allowed.ToArray()));
                l.Add("PersistentKeepalive = 25");
            }
            return string.Join("\r\n", l.ToArray()) + "\r\n";
        }
        void InterfaceUp()
        {
            InterfaceGone();
            cur = IFACE;
            InterfaceUp(IFACE, WgConf(true));
        }
        void InterfaceUp(string name, string conf)
        {
            File.WriteAllText(ConfOf(name), conf, new UTF8Encoding(false));
            Run(wireguard, "/installtunnelservice", ConfOf(name));
            Until(delegate
            {
                var s = Tunnel(name);
                if (s == null) return false;
                if (s.Status == ServiceControllerStatus.Stopped) throw new Exception("WireGuard could not bring the tunnel up (its log says why)");
                return s.Status == ServiceControllerStatus.Running && Routes.Luid(name) != 0;
            }, 20000, "the tunnel did not come up in time");
            // (questions go to the DNS server of the interface with the lowest metric first)
            Netsh("interface", "ipv4", "set", "interface", "interface=" + name, "metric=1");
        }
        void InterfaceGone()
        {
            routed.Clear();
            oldRouted.Clear();
            oldIf = oldAddress = oldKey = null;
            oldPeer = null;
            extra.Clear();
            foreach (string name in NAMES)
            {
                if (Tunnel(name) != null)
                {
                    Run(wireguard, "/uninstalltunnelservice", name);
                    Until(() => Tunnel(name) == null, 20000, "the tunnel did not go down in time");
                }
                if (File.Exists(ConfOf(name))) File.Delete(ConfOf(name));
            }
            cur = IFACE;
        }
        /** Give WireGuard the peer (or none) and key as they are now; what is the same stays as it is. */
        void Sync() { Sync(cur, WgConf(false)); }
        void Sync(string name, string conf)
        {
            string file = Path.Combine(dir, "sync.conf");
            File.WriteAllText(file, conf, new UTF8Encoding(false));
            try { Run(wg, "syncconf", name, file); }
            finally { File.Delete(file); }
        }
        /** New routes first, then the old ones go: no gap in which traffic could leave outside the tunnel. */
        void Route(List<string> next) { routed = Route(cur, next, routed); }
        static List<string> Route(string name, List<string> next, List<string> had)
        {
            ulong luid = Routes.Luid(name);
            if (luid == 0) throw new Exception("cannot find the tunnel interface");
            foreach (string c in next) Routes.Add(luid, c);
            foreach (string c in had.Except(next)) Routes.Remove(luid, c);
            return next.ToList();
        }
        /** The interface's last handshake, in seconds since 1970, or 0 while it has none. */
        long Shook(string name)
        {
            try
            {
                string[] hs = Run(wg, "show", name, "latest-handshakes").Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                long t;
                return hs.Length > 1 && long.TryParse(hs[1], out t) ? t : 0;
            }
            catch (Exception) { return 0; }
        }

        /* ---------- two tunnels taking turns ---------- */
        /** The next tunnel beside the one in use; new connections move to it once it has shaken hands. */
        void Take(Dictionary<string, object> c, Dictionary<string, object> ok)
        {
            if (!up) throw new Refused("interface is down");
            string key = Peer.Text(c, "privateKey"), ip = Peer.Text(c, "address"), d = Peer.Text(c, "dns");
            if (!Check.IsKey(key) || !Check.IsIp(ip) || (d != null && !Check.IsIp(d))) throw new Refused("invalid interface settings");
            Peer p = Peer.From(c.ContainsKey("peer") ? c["peer"] : null);
            bool back = oldPeer != null && oldPeer.PublicKey == p.PublicKey && oldAddress == ip;
            // (no tunnel in use, as after one that went dead: the next one takes its place, and the one before goes on)
            if (peer == null && !back) { SetPeer(c); return; }
            TakeNodes(c);
            if (oldIf != null && !back) DropOld();
            string to = cur == IFACE ? SPARE : IFACE;
            if (!back)
            {
                string conf = WgConf(true, key, ip, d, p);
                if (Tunnel(to) == null) InterfaceUp(to, conf);
                else
                {
                    Sync(to, WgConf(false, key, ip, d, p));
                    Netsh("interface", "ipv4", "set", "address", "name=" + to, "source=static", "address=" + ip, "mask=255.255.255.255");
                    if (d != null) Netsh("interface", "ipv4", "set", "dnsservers", "name=" + to, "source=static", "address=" + d, "register=none", "validate=no");
                    Netsh("interface", "ipv4", "set", "interface", "interface=" + to, "metric=1");
                }
            }
            else Netsh("interface", "ipv4", "set", "interface", "interface=" + to, "metric=1");
            List<string> toRouted = Route(to, p.Allowed, back ? oldRouted : new List<string>());
            // the firewall with both, before anything moves
            guardEndpoint = p.Endpoint;
            guardDns = d;
            if (guardOn) GuardApply(true, to);
            var began = DateTime.UtcNow;
            long shook = Shook(to);
            while (shook == 0 && (DateTime.UtcNow - began).TotalMilliseconds < 2500)
            {
                Thread.Sleep(25);
                shook = Shook(to);
            }
            // new connections to the next one: the one in use only for what began in it
            Netsh("interface", "ipv4", "set", "interface", "interface=" + cur, "metric=50");
            oldIf = cur; oldAddress = address; oldKey = privateKey; oldPeer = peer; oldRouted = routed;
            cur = to; address = ip; privateKey = key; peer = p; dns = d; routed = toRouted;
            ok["turned"] = true;
            ok["shook"] = shook != 0;
            ok["shakeMs"] = (long)(DateTime.UtcNow - began).TotalMilliseconds;
        }
        /** The tunnel before goes: its connections are done, or its place is needed. */
        bool DropOld()
        {
            if (oldIf == null) return false;
            string name = oldIf;
            try
            {
                ulong luid = Routes.Luid(name);
                if (luid != 0) foreach (string r in oldRouted) Routes.Remove(luid, r);
                Sync(name, WgConf(false, oldKey, oldAddress, null, null));
                // (its address goes too: Windows refuses to give one address to two interfaces, and the next webhost may hand it out again)
                Netsh("interface", "ipv4", "delete", "address", "name=" + name, "address=" + oldAddress);
            }
            catch (Exception) { /* the interface went meanwhile */ }
            oldIf = oldAddress = oldKey = null;
            oldPeer = null;
            oldRouted = new List<string>();
            if (guardOn) GuardApply();
            return true;
        }

        /* ---------- circuits after the first ---------- */
        static int Circuit(Dictionary<string, object> c)
        {
            object v;
            if (!c.TryGetValue("circuit", out v) || v == null) return 0;
            if (!(v is int) || (int)v < 0 || (int)v >= CIRCUITS) throw new Refused("invalid circuit");
            return (int)v;
        }
        static List<string> Cidrs(object o)
        {
            var list = o as System.Collections.IList;
            if (list == null || list.Count > 400) throw new Refused("invalid hold");
            var l = new List<string>();
            foreach (object x in list)
            {
                if ((x as string) == "::/0") continue;
                if (!Check.IsCidr(x as string) || (string)x == "0.0.0.0/0") throw new Refused("invalid hold");
                l.Add((string)x);
            }
            return l;
        }
        /** A circuit's share, held where nothing leaves: its first interface with no peer, and an address of no network. */
        void Hold(int n, List<string> share)
        {
            string name = "umbra" + (2 * n);
            var lane = new Lane { Cur = name, Key = privateKey, Address = "169.254.251." + n };
            if (Tunnel(name) == null) InterfaceUp(name, WgConf(true, privateKey, lane.Address, null, null));
            Netsh("interface", "ipv4", "set", "interface", "interface=" + name, "metric=5");
            lane.Routed = Route(name, share, new List<string>());
            extra[n] = lane;
        }
        /** The next tunnel of circuit n: beside the one in use, as for the first circuit. */
        void TakeExtra(int n, Dictionary<string, object> c, Dictionary<string, object> ok)
        {
            string key = Peer.Text(c, "privateKey"), ip = Peer.Text(c, "address");
            if (!Check.IsKey(key) || !Check.IsIp(ip)) throw new Refused("invalid interface settings");
            Peer p = Peer.From(c.ContainsKey("peer") ? c["peer"] : null);
            TakeNodes(c);
            Lane lane;
            if (!extra.TryGetValue(n, out lane)) extra[n] = lane = new Lane { Cur = "umbra" + (2 * n) };
            bool back = lane.OldPeer != null && lane.OldPeer.PublicKey == p.PublicKey && lane.OldAddress == ip;
            if (lane.OldIf != null && !back) DropExtra(n);
            string a = "umbra" + (2 * n), b = "umbra" + (2 * n + 1);
            string to = back ? lane.OldIf : lane.Peer == null ? lane.Cur : (lane.Cur == a ? b : a);
            if (!back)
            {
                if (Tunnel(to) == null) InterfaceUp(to, WgConf(true, key, ip, null, p));
                else
                {
                    Sync(to, WgConf(false, key, ip, null, p));
                    Netsh("interface", "ipv4", "set", "address", "name=" + to, "source=static", "address=" + ip, "mask=255.255.255.255");
                }
            }
            Netsh("interface", "ipv4", "set", "interface", "interface=" + to, "metric=5");
            List<string> had = to == lane.Cur ? lane.Routed : back ? lane.OldRouted : new List<string>();
            List<string> toRouted = Route(to, p.Allowed, had);
            if (guardOn) GuardApply(true, to);
            var began = DateTime.UtcNow;
            long shook = Shook(to);
            while (shook == 0 && (DateTime.UtcNow - began).TotalMilliseconds < 2500)
            {
                Thread.Sleep(25);
                shook = Shook(to);
            }
            bool turned = to != lane.Cur && lane.Peer != null;
            if (turned)
            {
                // new connections to the next one: the one in use only for what began in it
                Netsh("interface", "ipv4", "set", "interface", "interface=" + lane.Cur, "metric=50");
                lane.OldIf = lane.Cur; lane.OldAddress = lane.Address; lane.OldKey = lane.Key; lane.OldPeer = lane.Peer; lane.OldRouted = lane.Routed;
            }
            else if (back) { lane.OldIf = null; lane.OldPeer = null; lane.OldAddress = lane.OldKey = null; lane.OldRouted = new List<string>(); }
            lane.Cur = to; lane.Address = ip; lane.Key = key; lane.Peer = p; lane.Routed = toRouted;
            if (guardOn) GuardApply();
            ok["turned"] = turned;
            ok["shook"] = shook != 0;
            ok["shakeMs"] = (long)(DateTime.UtcNow - began).TotalMilliseconds;
        }
        bool DropExtra(int n)
        {
            Lane lane;
            if (!extra.TryGetValue(n, out lane) || lane.OldIf == null) return false;
            string name = lane.OldIf;
            try
            {
                ulong luid = Routes.Luid(name);
                if (luid != 0) foreach (string r in lane.OldRouted) Routes.Remove(luid, r);
                Sync(name, WgConf(false, lane.OldKey, lane.OldAddress, null, null));
                Netsh("interface", "ipv4", "delete", "address", "name=" + name, "address=" + lane.OldAddress);
            }
            catch (Exception) { /* the interface went meanwhile */ }
            lane.OldIf = lane.OldAddress = lane.OldKey = null;
            lane.OldPeer = null;
            lane.OldRouted = new List<string>();
            if (guardOn) GuardApply();
            return true;
        }

        /* ---------- the firewall ---------- */
        void GuardApply() { GuardApply(true); }
        /** tunnel false: nothing into the tunnel either, for as long as its interface is being changed. */
        void GuardApply(bool tunnel) { GuardApply(tunnel, null); }
        /** also: an interface to let through beside the one in use and the one before (the next one, while it comes up). */
        void GuardApply(bool tunnel, string also)
        {
            var luids = new List<ulong>();
            if (up && tunnel)
                foreach (string name in new[] { cur, oldIf, also }.Concat(extra.Values.SelectMany(x => new[] { x.Peer != null ? x.Cur : null, x.OldIf })))
                    if (name != null)
                    {
                        ulong l = Routes.Luid(name);
                        if (l != 0 && !luids.Contains(l)) luids.Add(l);
                    }
            Wfp.Load(nodes, inbound, guardEndpoint, luids);
            guardOn = true;
            guardAdopted = false;
            guardError = null;
        }
        void GuardSettle()
        {
            guardEndpoint = null;
            guardDns = null;
            if (guardArmed) GuardApply();
            else if (guardOn)
            {
                Wfp.Remove();
                guardOn = false;
            }
        }
        void GuardCheck()
        {
            if (!guardOn || Wfp.Loaded()) return;
            restored++;
            GuardApply();
        }
        Dictionary<string, object> GuardInfo()
        {
            return new Dictionary<string, object>
            {
                { "available", true }, { "reason", null }, { "on", guardOn }, { "armed", guardArmed }, { "adopted", guardAdopted },
                { "dns", guardDns }, { "nodes", nodes.Count }, { "inbound", inbound.Count }, { "restored", restored }, { "error", guardError },
            };
        }

        /* ---------- what a restarted helper has to know ---------- */
        void Remember()
        {
            try
            {
                if (guardOn || up)
                    File.WriteAllText(StateFile, new JavaScriptSerializer().Serialize(new Dictionary<string, object>
                    {
                        { "owner", owner }, { "armed", guardArmed }, { "nodes", nodes }, { "inbound", inbound },
                    }));
                else if (File.Exists(StateFile)) File.Delete(StateFile);
            }
            catch (IOException) { }
        }
        /** At start: a tunnel an earlier helper left goes down; a kill switch it left in the firewall stays. */
        public void Adopt()
        {
            lock (gate)
            {
                InterfaceGone();
                if (!Wfp.Loaded())
                {
                    if (File.Exists(StateFile)) File.Delete(StateFile);
                    return;
                }
                Dictionary<string, object> saved = null;
                try { saved = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(File.ReadAllText(StateFile)); }
                catch (Exception) { }
                object armed;
                if (saved != null && saved.TryGetValue("armed", out armed) && armed is bool && (bool)armed)
                {
                    guardOn = guardArmed = guardAdopted = true;
                    string o = Peer.Text(saved, "owner");
                    owner = Check.IsOwner(o) ? o : null;
                    nodes = List(saved, "nodes") ?? nodes;
                    inbound = List(saved, "inbound") ?? inbound;
                }
                else Wfp.Remove();
            }
        }
        public void Stop()
        {
            lock (gate)
            {
                try { if (up) Down(); GuardSettle(); }
                catch (Exception) { }
                Remember();
            }
        }

        /* ---------- commands ---------- */
        static List<string> List(Dictionary<string, object> d, string k)
        {
            object v;
            if (!d.TryGetValue(k, out v) || v == null) return null;
            var l = v as System.Collections.IList;
            if (l == null || l.Count > 256) throw new Refused("invalid firewall settings");
            var o = new List<string>();
            foreach (object x in l)
            {
                if (!Check.IsEndpoint(x as string)) throw new Refused("invalid firewall settings");
                o.Add((string)x);
            }
            return o;
        }
        static bool Flag(Dictionary<string, object> d, string k)
        {
            object v;
            return d.TryGetValue(k, out v) && v is bool && (bool)v;
        }
        void TakeNodes(Dictionary<string, object> c)
        {
            List<string> a = List(c, "nodes"), b = List(c, "inbound");
            string o = Peer.Text(c, "owner");
            if (o != null && !Check.IsOwner(o)) throw new Refused("invalid firewall settings");
            if (a != null) nodes = a;
            if (b != null) inbound = b;
        }
        void Down()
        {
            // (a program in the middle of sending into the tunnel is not to go on around it)
            if (guardOn) GuardApply(false);
            InterfaceGone();
            up = false;
            killSwitch = false;
            peer = null;
            address = dns = privateKey = null;
        }

        public Dictionary<string, object> Handle(Dictionary<string, object> c)
        {
            lock (gate) return Do(c);
        }
        Dictionary<string, object> Do(Dictionary<string, object> c)
        {
            var ok = new Dictionary<string, object> { { "ok", true } };
            switch (Peer.Text(c, "op"))
            {
                case "status":
                    try { GuardCheck(); }
                    catch (Exception e) { guardOn = false; guardError = e.Message; }
                    ok["version"] = VERSION;
                    ok["platform"] = "win32";
                    ok["up"] = up;
                    ok["peer"] = peer == null ? null : new Dictionary<string, object> { { "publicKey", peer.PublicKey }, { "endpoint", peer.Endpoint } };
                    ok["killSwitch"] = killSwitch;
                    ok["address"] = address;
                    ok["dnsBy"] = up && dns != null ? "interface" : null;
                    ok["owner"] = owner;
                    ok["wireguard"] = File.Exists(wireguard) && File.Exists(wg);
                    ok["turns"] = true;
                    ok["circuits"] = CIRCUITS;
                    ok["old"] = oldAddress == null ? null : new Dictionary<string, object> { { "address", oldAddress } };
                    break;
                case "stats":
                    ok["version"] = VERSION;
                    ok["up"] = up;
                    ok["ifname"] = up ? cur : null;
                    ok["handshake"] = null;
                    ok["counts"] = null; // (WFP does not count for us)
                    if (up) Stats(ok);
                    return ok;
                case "up": Up(c); break;
                case "set-peer": SetPeer(c); break;
                case "take":
                    {
                        int n = Circuit(c);
                        if (n == 0) Take(c, ok);
                        else
                        {
                            if (!up) throw new Refused("interface is down");
                            TakeExtra(n, c, ok);
                        }
                        break;
                    }
                case "reroute":
                    {
                        // a circuit's share anew (another address to keep outside): what it no longer has goes out of it
                        int n = Circuit(c);
                        object al;
                        if (n == 0 || !c.TryGetValue("allowed", out al)) throw new Refused("invalid reroute");
                        List<string> share = Cidrs(al);
                        Lane lane;
                        if (extra.TryGetValue(n, out lane) && Tunnel(lane.Cur) != null) lane.Routed = Route(lane.Cur, share, lane.Routed);
                        break;
                    }
                case "drop":
                    {
                        string a = Peer.Text(c, "address"), k = Peer.Text(c, "publicKey");
                        if (!Check.IsIp(a) || !Check.IsKey(k)) throw new Refused("invalid tunnel");
                        int n = Circuit(c);
                        Lane lane;
                        ok["dropped"] = n == 0
                            ? oldPeer != null && oldAddress == a && oldPeer.PublicKey == k && DropOld()
                            : extra.TryGetValue(n, out lane) && lane.OldPeer != null && lane.OldAddress == a && lane.OldPeer.PublicKey == k && DropExtra(n);
                        break;
                    }
                case "clear-peer":
                    {
                        int n = Circuit(c);
                        if (n > 0)
                        {
                            // (its share leads into its interface with no peer: it goes nowhere)
                            Lane lane;
                            if (extra.TryGetValue(n, out lane) && lane.Peer != null)
                            {
                                lane.Peer = null;
                                try { Sync(lane.Cur, WgConf(false, lane.Key, lane.Address, null, null)); }
                                catch (Exception) { }
                                if (guardOn) GuardApply();
                            }
                            break;
                        }
                    }
                    peer = null;
                    if (up) Sync();
                    guardEndpoint = null;
                    guardDns = null;
                    if (guardOn) GuardApply();
                    break;
                case "down":
                    if (Flag(c, "disarm")) guardArmed = false;
                    if (up) Down();
                    GuardSettle();
                    Remember();
                    break;
                case "guard":
                    TakeNodes(c);
                    if (Flag(c, "on"))
                    {
                        bool was = guardArmed;
                        guardArmed = true;
                        try { GuardApply(); }
                        catch (Exception) { guardArmed = was; throw; }
                        owner = Peer.Text(c, "owner") ?? owner;
                    }
                    else
                    {
                        guardArmed = false;
                        if (!up) GuardSettle();
                    }
                    Remember();
                    break;
                case "nodes":
                    TakeNodes(c);
                    if (guardOn) GuardApply();
                    Remember();
                    break;
                default:
                    throw new Refused("unknown command");
            }
            ok["guard"] = GuardInfo();
            if (!ok.ContainsKey("dnsBy")) ok["dnsBy"] = up && dns != null ? "interface" : null;
            return ok;
        }
        void Stats(Dictionary<string, object> ok)
        {
            try
            {
                // (one line per peer: its public key, then the time in seconds; only the time is kept)
                long t = Shook(cur);
                if (t != 0) ok["handshake"] = t;
                var n = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(x => x.Name == cur);
                if (n == null) return;
                IPInterfaceStatistics s = n.GetIPStatistics();
                int mtu = 0;
                try { mtu = n.GetIPProperties().GetIPv4Properties().Mtu; }
                catch (NetworkInformationException) { }
                ok["iface"] = new Dictionary<string, object>
                {
                    { "name", cur }, { "mtu", mtu }, { "rxBytes", s.BytesReceived }, { "txBytes", s.BytesSent },
                    { "rxPackets", s.UnicastPacketsReceived }, { "txPackets", s.UnicastPacketsSent },
                    { "rxDropped", s.IncomingPacketsDiscarded }, { "txDropped", s.OutgoingPacketsDiscarded },
                    { "rxErrors", s.IncomingPacketsWithErrors }, { "txErrors", s.OutgoingPacketsWithErrors },
                };
            }
            catch (Exception) { /* no interface at this moment */ }
        }
        void Up(Dictionary<string, object> c)
        {
            string key = Peer.Text(c, "privateKey"), ip = Peer.Text(c, "address"), d = Peer.Text(c, "dns");
            if (!Check.IsKey(key) || !Check.IsIp(ip) || (d != null && !Check.IsIp(d))) throw new Refused("invalid interface settings");
            Peer p = Peer.From(c.ContainsKey("peer") ? c["peer"] : null);
            TakeNodes(c);
            if (!File.Exists(wireguard)) throw new Exception("WireGuard for Windows is not installed. Get it from wireguard.com/install, then turn the VPN on again");
            if (up) Down();
            owner = Peer.Text(c, "owner") ?? owner;
            peer = p;
            privateKey = key;
            address = ip;
            dns = d;
            guardError = null;
            object g;
            bool guard = !(c.TryGetValue("guard", out g) && g is bool && !(bool)g);
            // the firewall first, the interface second: nothing leaves around the tunnel while it comes up
            guardEndpoint = p.Endpoint;
            guardDns = d;
            if (guard)
                try { GuardApply(); }
                catch (Exception e) { guardError = e.Message; }
            try
            {
                InterfaceUp();
                up = true;
                killSwitch = Flag(c, "killSwitch");
                // (Windows has a number for the interface only now: until here the rules let nothing into it)
                if (guardOn) GuardApply();
                Route(p.Allowed);
                // (the shares of the circuits that are not up yet, by circuit: nowhere, until they are)
                object h;
                var hold = c.TryGetValue("hold", out h) ? h as Dictionary<string, object> : null;
                if (hold != null)
                    foreach (var kv in hold)
                    {
                        int n;
                        if (!int.TryParse(kv.Key, out n) || n < 1 || n >= CIRCUITS) throw new Refused("invalid hold");
                        Hold(n, Cidrs(kv.Value));
                    }
            }
            catch (Exception)
            {
                try { Down(); GuardSettle(); }
                catch (Exception) { }
                throw;
            }
            finally { Remember(); }
        }
        void SetPeer(Dictionary<string, object> c)
        {
            if (!up) throw new Refused("interface is down");
            string key = Peer.Text(c, "privateKey"), ip = Peer.Text(c, "address"), d = Peer.Text(c, "dns");
            if ((key != null && !Check.IsKey(key)) || (ip != null && !Check.IsIp(ip)) || (d != null && !Check.IsIp(d))) throw new Refused("invalid interface settings");
            Peer p = Peer.From(c.ContainsKey("peer") ? c["peer"] : null);
            TakeNodes(c);
            bool other = peer == null || peer.PublicKey != p.PublicKey || key != null || ip != null;
            if (other)
            {
                // no peer on the interface while its key and address change: nothing leaves it in between
                peer = null;
                // (its routes go with its address for a moment: until they are back nothing gets out)
                if (guardOn && ip != null && ip != address) GuardApply(false);
                if (key != null) privateKey = key;
                Sync();
                if (ip != null && ip != address)
                {
                    Netsh("interface", "ipv4", "set", "address", "name=" + cur, "source=static", "address=" + ip, "mask=255.255.255.255");
                    address = ip;
                    Route(routed); // (a route can go with the address it was made under)
                }
            }
            if (d != null && d != dns)
            {
                Netsh("interface", "ipv4", "set", "dnsservers", "name=" + cur, "source=static", "address=" + d, "register=none", "validate=no");
                dns = d;
            }
            peer = p;
            Sync();
            Route(p.Allowed);
            guardEndpoint = p.Endpoint;
            guardDns = dns;
            if (guardOn) GuardApply();
        }
    }

    /* ------------------------------------------------------------------ the pipe */
    class PipeServer
    {
        readonly string name;
        readonly PipeSecurity acl;
        readonly Helper helper;
        volatile bool stopping;

        public PipeServer(string name, SecurityIdentifier user, Helper helper)
        {
            this.name = name;
            this.helper = helper;
            acl = new PipeSecurity();
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            acl.SetOwner(system);
            acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
            acl.AddAccessRule(new PipeAccessRule(system, PipeAccessRights.FullControl, AccessControlType.Allow));
            acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
            acl.AddAccessRule(new PipeAccessRule(user, PipeAccessRights.ReadWrite, AccessControlType.Allow));
        }
        public void Start()
        {
            for (int i = 0; i < 4; i++) new Thread(Serve) { IsBackground = true }.Start();
        }
        public void Stop() { stopping = true; }

        void Serve()
        {
            while (!stopping)
                try
                {
                    using (var p = new NamedPipeServerStream(name, PipeDirection.InOut, 16, PipeTransmissionMode.Byte, PipeOptions.None, 65536, 65536, acl))
                    {
                        p.WaitForConnection();
                        Talk(p);
                    }
                }
                catch (IOException) { Thread.Sleep(50); }
                catch (UnauthorizedAccessException) { Thread.Sleep(1000); }
        }
        void Talk(Stream p)
        {
            var json = new JavaScriptSerializer { MaxJsonLength = 65536 };
            var line = new List<byte>();
            var buf = new byte[4096];
            int n;
            while ((n = p.Read(buf, 0, buf.Length)) > 0)
                for (int i = 0; i < n; i++)
                {
                    if (buf[i] != 10)
                    {
                        line.Add(buf[i]);
                        if (line.Count > 65536) return;
                        continue;
                    }
                    Dictionary<string, object> answer;
                    try
                    {
                        var c = json.Deserialize<Dictionary<string, object>>(Encoding.UTF8.GetString(line.ToArray()));
                        if (c == null) throw new Refused("bad json");
                        answer = helper.Handle(c);
                    }
                    catch (Exception e)
                    {
                        bool bad = e is ArgumentException || e is InvalidOperationException;
                        answer = new Dictionary<string, object> { { "ok", false }, { "error", bad ? "bad json" : e.Message } };
                    }
                    line.Clear();
                    byte[] o = Encoding.UTF8.GetBytes(new JavaScriptSerializer().Serialize(answer) + "\n");
                    p.Write(o, 0, o.Length);
                    p.Flush();
                }
        }
    }

    class Service : ServiceBase
    {
        readonly string user;
        Helper helper;
        PipeServer pipe;
        Service(string user)
        {
            this.user = user;
            ServiceName = "UmbraVpnHelper";
            CanShutdown = true;
        }
        protected override void OnStart(string[] args)
        {
            helper = new Helper(AppDomain.CurrentDomain.BaseDirectory);
            var ready = new Thread(delegate ()
            {
                // first what an earlier helper left behind, then commands
                try { helper.Adopt(); }
                catch (Exception e) { EventLog.WriteEntry("leftovers: " + e.Message, EventLogEntryType.Warning); }
                pipe = new PipeServer("umbra-vpn", new SecurityIdentifier(user), helper);
                pipe.Start();
            });
            ready.IsBackground = true;
            ready.Start();
        }
        protected override void OnStop()
        {
            // The tunnel goes down. A kill switch that was asked for stays in the firewall, and the
            // next helper finds it there.
            try { RequestAdditionalTime(30000); }
            catch (InvalidOperationException) { /* the computer is shutting down */ }
            if (pipe != null) pipe.Stop();
            helper.Stop();
        }
        protected override void OnShutdown() { OnStop(); }

        static int Main(string[] args)
        {
            if (args.Length != 1 || !Regex.IsMatch(args[0], @"\AS-1-5-21(-\d{1,10}){4}\z"))
            {
                Console.Error.WriteLine("Umbra's VPN helper: installed as a service by install-helper-windows.ps1");
                return 2;
            }
            Run(new Service(args[0]));
            return 0;
        }
    }
}
