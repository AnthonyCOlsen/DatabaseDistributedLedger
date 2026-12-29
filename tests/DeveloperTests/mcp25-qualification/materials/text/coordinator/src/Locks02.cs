#nullable enable
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Pin=Site02.Authority03.Pin;

internal static partial class Coordinator01 {
    // Parent-owned locks only. Each success immediately transfers an original
    // handle to this ledger, before checking its identity or touching children.
    sealed class Locks02:IDisposable {
        [DllImport("kernel32.dll",ExactSpelling=true,CharSet=CharSet.Unicode,SetLastError=true)]
        static extern nint CreateFileW(string path,uint access,uint share,nint sa,uint mode,uint flags,nint template);
        [DllImport("kernel32.dll",ExactSpelling=true,CharSet=CharSet.Unicode,SetLastError=true)]
        static extern uint GetFinalPathNameByHandleW(nint file,StringBuilder path,uint length,uint flags);
        [DllImport("kernel32.dll",SetLastError=true)]
        static extern bool GetFileInformationByHandle(nint h,[Out] uint[] info);
        [DllImport("kernel32.dll",SetLastError=true)] static extern bool CloseHandle(nint h);
        readonly Dictionary<string,(nint Handle,string Id)> directories=new(StringComparer.Ordinal);
        readonly Dictionary<string,(Pin Pin,FileStream Stream)> files=new(StringComparer.Ordinal);
        readonly List<nint> anchors=new();
        readonly List<FileStream> streams=new();
        readonly Action fresh;
        bool disposed,failed;
        internal Locks02(Action check){fresh=check;}
        static string Identity(nint h,string name,bool directory){
            uint[] v=new uint[13];var canonical=new StringBuilder(32768);
            Need(GetFinalPathNameByHandleW(h,canonical,32768,0) is >4 and <32768&&
                 canonical.ToString()==@"\\?\"+name&&GetFileInformationByHandle(h,v)&&
                 (v[0]&0x410)==(directory?16u:0u)&&(v[11]|v[12])!=0&&(directory||v[10]==1));
            return FormattableString.Invariant($"{v[7]:X8}{v[11]:X8}{v[12]:X8}{v[2]:X8}{v[1]:X8}");
        }
        internal string DirectoryId(string path){
            fresh();Need(!disposed&&Path.IsPathFullyQualified(path)&&path.Length>=3&&
                path[1]==':'&&path[2]=='\\'&&Path.GetFullPath(path)==path);
            if(directories.TryGetValue(path,out var entry)){
                Need(Identity(entry.Handle,path,true)==entry.Id);
                return entry.Id;
            }
            if(path.Length>3)DirectoryId(Path.GetDirectoryName(path)??throw new InvalidDataException());
            var h=CreateFileW(path,0x80,3,0,3,0x02200000,0);
            Need(h!=0&&h!=-1);anchors.Add(h);
            var id=Identity(h,path,true);directories.Add(path,(h,id));return id;
        }
        static void Match(Pin p,FileStream f){
            var h=f.SafeFileHandle;
            Need(!h.IsInvalid&&!h.IsClosed&&f.CanRead&&!f.CanWrite&&f.Name==p.Path&&
                 Identity(h.DangerousGetHandle(),p.Path,false)==p.Id&&
                 p.Length>0&&RandomAccess.GetLength(h)==p.Length);
        }
        internal FileStream Hold(Pin p){
            fresh();Need(!disposed);
            if(files.TryGetValue(p.Path,out var row)){
                Need(row.Pin==p);Match(p,row.Stream);return row.Stream;
            }
            DirectoryId(Path.GetDirectoryName(p.Path)??throw new InvalidDataException());
            // Anchor the leaf without following a reparse point before opening
            // its named read stream. FileStream.Name is checked by Authority03.
            var h=CreateFileW(p.Path,0x80,1,0,3,0x02200000,0);
            Need(h!=0&&h!=-1);anchors.Add(h);Need(Identity(h,p.Path,false)==p.Id);
            var f=new FileStream(p.Path,FileMode.Open,FileAccess.Read,FileShare.Read,4096,FileOptions.RandomAccess);
            streams.Add(f);Match(p,f);
            using var digest=IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] part=new byte[65536];
            for(long at=0;at<p.Length;){
                fresh();int n=RandomAccess.Read(f.SafeFileHandle,part.AsSpan(0,(int)Math.Min(part.Length,p.Length-at)),at);
                Need(n>0);digest.AppendData(part,0,n);at+=n;
            }
            fresh();Need(Hex(digest.GetHashAndReset())==p.Hash);Match(p,f);
            files.Add(p.Path,(p,f));return f;
        }
        internal void Check(){
            fresh();Need(!disposed);
            foreach(var (path,row) in directories)Need(Identity(row.Handle,path,true)==row.Id);
            foreach(var row in files.Values)Match(row.Pin,row.Stream);
            fresh();
        }
        public void Dispose(){
            if(!disposed){
                disposed=true;
                for(int i=streams.Count-1;i>=0;i--){
                    var stream=streams[i];
                    SafeFileHandle? f=null;
                    try{f=stream.SafeFileHandle;if(f.IsClosed||f.IsInvalid)failed=true;}
                    catch{failed=true;}
                    try{stream.Dispose();if(f==null||!f.IsClosed)failed=true;}
                    catch{failed=true;}
                }
                for(int i=anchors.Count-1;i>=0;i--)
                    try{if(!CloseHandle(anchors[i]))failed=true;}catch{failed=true;}
            }
            Need(!failed);
        }
    }
}
