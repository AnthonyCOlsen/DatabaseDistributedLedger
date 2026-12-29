#nullable enable
using Microsoft.Win32.SafeHandles;
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
internal sealed partial class Site02 {
    internal sealed partial class Authority03 {
        [DllImport("kernel32",EntryPoint="DuplicateHandle",SetLastError=true)]
        static extern bool CopyPin(nint owner,SafeFileHandle h,SafeProcessHandle child,
            out nint remote,uint rights,bool inherit,uint flags);
        bool sent;
        internal unsafe void TransferD(nint page,SafeProcessHandle target){
            Live();Need(d&&armed&&!sent&&page!=0&&ReferenceEquals(target,Source.observer)&&
                WaitForSingleObject(target,0)==258&&Hex(journal.Head)==previous);
            sent=true;
            (Source.physical06??throw new InvalidDataException()).Prepare07();
            byte* m=(byte*)page+33579008;
            Need(new ReadOnlySpan<byte>(m,2048+1056*pins.Length).IndexOfAnyExcept((byte)0)<0);
            // Wire03 reads [48,1072) as the prearmed UTF-16 working directory.
            Need(dir.Length>0&&dir.Length<260&&!dir.Contains('\0')&&
                 Path.IsPathFullyQualified(dir)&&Path.GetFullPath(dir)==dir&&
                 pins[map[0][0]].Path.Length<260);
            var working=new Span<char>(m+48,512);
            dir.AsSpan().CopyTo(working);working[dir.Length]='\0';
            *(int*)(m+4)=pins.Length;*(long*)(m+8)=deadline;
            Convert.FromHexString(grant).CopyTo(new Span<byte>(m+16,32));
            for(int i=0;i<roles;i++)for(int j=0;j<map[i].Length;j++)*(int*)(m+1072+4*(6*i+j))=map[i][j];
            for(int k=0;k<pins.Length;k++){
                Live();var lockFile=Source.lockedPins![k];
                CheckFile(lockFile,pins[k],false);
                byte* r=m+2048+k*1056;
                string name=lockFile.Path;
                Need(name.Length>0&&name.Length<512&&!name.Contains('\0'));
                name.AsSpan().CopyTo(new Span<char>(r+32,512));
                var handle=lockFile.Lock.SafeFileHandle;
                var id=new byte[24];
                Need(GetFileInformationByHandleEx(handle,18,id,24));
                id.CopyTo(new Span<byte>(r+8,24));
                Need(CopyPin(-1,handle,target,out var remote,0,false,2));*(nint*)r=remote;
            }
            Live();
            Need(working[..dir.Length].SequenceEqual(dir.AsSpan())&&working[dir.Length]=='\0'&&
                 *(int*)(m+1072)==map[0][0]&&WaitForSingleObject(target,0)==258);
            Volatile.Write(ref *(int*)m,1);
        }
    }
}
