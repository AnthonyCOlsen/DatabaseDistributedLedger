#nullable enable
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Loader;
using Pin=Site02.Authority03.Pin;

internal static partial class Coordinator01 {
    sealed partial class Launch05 {
        static readonly Dictionary<string,string> Package05=new(StringComparer.OrdinalIgnoreCase){
            ["Humanizer.dll"]="EB306A2D4617B3A96A88A23B10FC4B0A7DF5249A56B85E3845E345CA316CF84E",
            ["Json.More.dll"]="F822CA68685BC733B5B27E67AC7ED5C7EB66B9DA0024E0EC04DB1ABC8E697841",
            ["JsonPointer.Net.dll"]="BB0A79AE697565E80C99AFF164AD8B8B2CABA52AF5B9A72AD92846CC08C55535",
            ["JsonSchema.Net.dll"]="C4083B2297D58F6C90EF06F962A35A17DEE44DC8AC21CBF384F479D59F0D271D",
            ["Markdig.Signed.dll"]="0AD2CF2CED2F5EAA71F7A8377639EA1CAD64E0B06E38AB3FE26A3FF427640BB3",
            ["Microsoft.ApplicationInsights.dll"]="5494A749802FED43E0B65BA8CD4444B807619E5CFD7DE21E14F86A2D094A0481",
            ["Microsoft.CodeAnalysis.CSharp.dll"]="0E983DFB42546A31FA3DC1F15C0D728E088780CAEED298CE1EF81E92B54F9D30",
            ["Microsoft.CodeAnalysis.dll"]="9C293E6ACDF8D116428E8438684B9DD2AF3CD8C593A7FCC0BBE8F2F310F29EAA",
            ["Microsoft.PowerShell.Commands.Management.dll"]="31A8FEAE2ED0C94F75C7973B7EA57A29F56C1FFA6300FFF82564C81EB71AB115",
            ["Microsoft.PowerShell.Commands.Utility.dll"]="C2B4FA714A5E0579A5EDDFEFFF5F3200ED686405A745319248925601DCF8DA20",
            ["Microsoft.PowerShell.CoreCLR.Eventing.dll"]="70BEF770C8080CE67514585E99A5C30D96F220B8BCFED7E0B93CF6DF9F8774E8",
            ["Microsoft.PowerShell.MarkdownRender.dll"]="C805B3D97E43F79F6EF1D1C6A54C42652C36A95FE4664B3AD278D3C2100DA53A",
            ["Microsoft.PowerShell.Security.dll"]="D74F408D35E40ACBECDD44901EC9CF203AD7ECFC8BF11D4FBF8918A7F08F1651",
            ["Newtonsoft.Json.dll"]="33EECAF5DF28462483CD683AFFBFA49D3FF0E421A2D7A6C8E9ACCAC00512AE67",
            ["System.Management.Automation.dll"]="F650C1E47A91991BB2ABEA37F1CBD3BC73C17D28C096D91F25896F37E0C34FCF",
            ["System.Management.dll"]="B19696050C7C881436FB7BD12CC71AABFEA2C93BFE96EBEEC89320E0DE9DAFF0",
            ["System.ServiceProcess.ServiceController.dll"]="B5D20B4C4AFED43F20A9F445B78F3024BAECA06FC97CD981F9E7E17480334151",
            ["getfilesiginforedist.dll"]="153EEFB2EAFA8B2B909854CC1F941350EFB1170E179A299DE8836B8EC5CE6A7A",
            ["getfilesiginforedistwrapper.dll"]="1AD6D247015BCDE5BAE93BE9D44BB3E255E3BA4A7FCD53A19B00E505AF273143",
            ["microsoft.management.infrastructure.dll"]="C59B8958300665C000F1FD9111D091294F3A2D293311646BE5DDD39F4E30D637",
            ["microsoft.management.infrastructure.native.dll"]="65B1B05ABE89856A844E82A87971C85D0D79682315206F502F9FD56A26937E64",
            ["microsoft.management.infrastructure.native.unmanaged.dll"]="9BEE4E35576355156F00E2E47EF57AA2C8CA64390C112F083A772F2219026293",
        };
        readonly Dictionary<string,Pin> libraries=new(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string,Assembly> loaded=new(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string,Type> commands=new(StringComparer.Ordinal);
        Type? provider;
        bool resolving;
        public Type FileSystemProvider=>provider??throw new InvalidDataException();
        public IReadOnlyDictionary<string,Type> Cmdlets=>commands;
        const string Engine="System.Management.Automation";
        static string ShortName(Pin p)=>Path.GetFileNameWithoutExtension(p.Path);
        Assembly Load(string simple){
            CheckOriginal();
            lock(loaded){
                if(loaded.TryGetValue(simple,out var old))return old;
                var pin=libraries[simple];
                var a=AssemblyLoadContext.Default.LoadFromAssemblyPath(pin.Path);
                Need(a.Location==pin.Path&&StringComparer.OrdinalIgnoreCase.Equals(a.GetName().Name,simple));
                NativeLibrary.SetDllImportResolver(a,Native);
                loaded[simple]=a;
                return a;
            }
        }
        Assembly? Managed(AssemblyLoadContext context,AssemblyName request){
            var name=request.Name??throw new InvalidDataException();
            if(!libraries.ContainsKey(name)){
                if(Package05.ContainsKey(name+".dll"))throw new FileNotFoundException();
                return null;
            } // platform, or normal missing optional resource
            var a=Load(name);
            var id=a.GetName();
            Need(context==AssemblyLoadContext.Default&&
                (request.Version==null||id.Version>=request.Version)&&
                (request.CultureName??"")== (id.CultureName??"")&&
                (request.GetPublicKeyToken() is not {Length:>0} token||token.SequenceEqual(id.GetPublicKeyToken()!)));
            return a;
        }
        nint Native(string name,Assembly requester,DllImportSearchPath? flags){
            string file=Path.GetFileName(name);
            if(!file.EndsWith(".dll",StringComparison.OrdinalIgnoreCase))file+=".dll";
            if(!Package05.ContainsKey(file))return 0;
            var pin=libraries[Path.GetFileNameWithoutExtension(file)];
            CheckOriginal();
            return NativeLibrary.Load(pin.Path);
        }
        void AuditLoaded(){
            CheckOriginal();
            var seen=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach(var a in AppDomain.CurrentDomain.GetAssemblies()){
                var n=a.GetName().Name??throw new InvalidDataException();
                if(a.IsDynamic)continue;
                if(!libraries.ContainsKey(n)&&Package05.ContainsKey(n+".dll"))throw new InvalidDataException();
                if(libraries.TryGetValue(n,out var p)){
                    Need(seen.Add(n)&&a.Location==p.Path&&AssemblyLoadContext.GetLoadContext(a)==AssemblyLoadContext.Default);
                }else if(n.StartsWith("Microsoft.PowerShell.",StringComparison.OrdinalIgnoreCase)&&
                         !n.EndsWith(".resources",StringComparison.OrdinalIgnoreCase))throw new InvalidDataException();
            }
            Need(seen.Contains(Engine)&&seen.Contains("Microsoft.PowerShell.Commands.Management")&&
                 seen.Contains("Microsoft.PowerShell.Commands.Utility"));
            locks.Check();
        }
        void Install(){
            CheckOriginal();
            var files=grant.Package;
            string root=Path.GetDirectoryName(files.Single(p=>ShortName(p)==Engine).Path)!;
            foreach(var p in files){
                string file=Path.GetFileName(p.Path);
                Need(Path.GetDirectoryName(p.Path)==root&&Package05[file]==p.Hash);
                locks.Hold(p);
                libraries.Add(ShortName(p),p);
            }
            foreach(var seed in new[]{Engine,"Microsoft.PowerShell.Commands.Management","Microsoft.PowerShell.Commands.Utility",
                "Microsoft.PowerShell.Security","Microsoft.PowerShell.CoreCLR.Eventing"})Need(libraries.ContainsKey(seed));
            foreach(var f in grant.Registered)locks.Hold(f);
            Need(grant.Registered.Length==4);
            foreach(var a in AppDomain.CurrentDomain.GetAssemblies())
                Need(!libraries.ContainsKey(a.GetName().Name!));
            AssemblyLoadContext.Default.Resolving+=Managed;resolving=true;
            var sma=Load(Engine);
            var name=sma.GetName();
            var smaVersion=FileVersionInfo.GetVersionInfo(sma.Location);
            Need(smaVersion.FileMajorPart==7&&smaVersion.FileMinorPart==6&&smaVersion.FileBuildPart==11&&smaVersion.FilePrivatePart==500);
            Need(name.Version==new Version(7,6,0,500)&&Hex(name.GetPublicKeyToken()!)=="31BF3856AD364E35");
            provider=sma.GetType("Microsoft.PowerShell.Commands.FileSystemProvider",true)!;
            foreach(var (command,module,type) in new (string,string,string)[]{
                ("Get-ChildItem","Microsoft.PowerShell.Commands.Management","Microsoft.PowerShell.Commands.GetChildItemCommand"),
                ("Get-Item","Microsoft.PowerShell.Commands.Management","Microsoft.PowerShell.Commands.GetItemCommand"),
                ("Add-Member","Microsoft.PowerShell.Commands.Utility","Microsoft.PowerShell.Commands.AddMemberCommand"),
                ("Sort-Object","Microsoft.PowerShell.Commands.Utility","Microsoft.PowerShell.Commands.SortObjectCommand"),
                ("ConvertFrom-Json","Microsoft.PowerShell.Commands.Utility","Microsoft.PowerShell.Commands.ConvertFromJsonCommand"),
                ("ForEach-Object","System.Management.Automation","Microsoft.PowerShell.Commands.ForEachObjectCommand"),
                ("Where-Object","System.Management.Automation","Microsoft.PowerShell.Commands.WhereObjectCommand"),
                ("Set-StrictMode","System.Management.Automation","Microsoft.PowerShell.Commands.SetStrictModeCommand"),
            })commands.Add(command,Load(module).GetType(type,true)!);
            AuditLoaded();
        }
        void Observe(IDictionary x){
            AuditLoaded();
            const string root=@"C:\Program Files\dotnet";
            string Text(string key)=>x[key] as string??throw new InvalidDataException();
            static string VersionAt(string path)=>(FileVersionInfo.GetVersionInfo(path).ProductVersion??
                throw new InvalidDataException()).Split(" @Commit: ",StringSplitOptions.None)[0];
            string fw=Environment.Version.ToString(),fx=Text("fxr");
            Need(x.Count==8&&Text("architecture")=="X64"&&Text("root")==root&&Text("framework")==fw&&
                 Environment.ProcessPath==Path.Combine(root,"dotnet.exe")&&VersionAt(Environment.ProcessPath!)==Text("muxer"));
            var expected=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase){
                ["dotnet.exe"]=Environment.ProcessPath!,
                ["hostfxr.dll"]=Path.Combine(root,"host","fxr",fx,"hostfxr.dll"),
                ["hostpolicy.dll"]=Path.Combine(root,"shared","Microsoft.NETCore.App",fw,"hostpolicy.dll"),
                ["coreclr.dll"]=Path.Combine(root,"shared","Microsoft.NETCore.App",fw,"coreclr.dll")
            };
            Need(Text("corePath")==expected["coreclr.dll"]&&Text("policyPath")==expected["hostpolicy.dll"]&&
                 Text("fxrPath")==expected["hostfxr.dll"]&&VersionAt(Text("fxrPath"))==fx&&VersionAt(Text("policyPath"))==fw);
            foreach(string path in expected.Values)Need(grant.Registered.Single(p=>p.Path==path).Length>0);
            using var self=Process.GetCurrentProcess();
            foreach(ProcessModule module in self.Modules){
                using(module){
                    if(expected.ContainsKey(module.ModuleName!))Need(expected.Remove(module.ModuleName!,out string? path)&&module.FileName==path);
                    if(Package05.ContainsKey(module.ModuleName!))
                        Need(module.FileName==libraries[Path.GetFileNameWithoutExtension(module.ModuleName!)].Path);
                }
            }
            Need(expected.Count==0);
            CheckOriginal();
        }
    }
}
