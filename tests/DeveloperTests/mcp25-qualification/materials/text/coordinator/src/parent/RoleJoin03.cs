#nullable enable
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Globalization;
using System.IO;
using System.Text;
using System.Security.Cryptography;
using Frame=ScopedFeed.Frame;
using T=ScopedFeed.Tag;
using Origin=AcquisitionAudit.Origin;

internal sealed partial class Site02 {
    internal sealed partial class Authority03 {
        // In-process translation of Observer03 adapter.resolve (B only).
        // Reuse the single actual Join-Buffered05 projection, not a second
        // policy run or an ID supplied by the observer. Retain original rows.
        static byte[] Pack(IEnumerable<object> fields){
            var b=new StringBuilder();
            foreach(object x in fields){
                var text=Convert.ToString(x,CultureInfo.InvariantCulture)!;
                Need(text.Length>0&&text.Length<=128&&text.All(c=>c>=32&&c<=126));b.Append(text).Append('\n');
            }
            return Encoding.ASCII.GetBytes(b.ToString());
        }
        static string Token(params object[] fields)=>Hex(SHA256.HashData(Pack(fields)));
        readonly Dictionary<string,byte[]> roleBytes=new(StringComparer.Ordinal);
        string JoinB(Origin actor,Frame[] rows,object original,object linked){
            Live();Need(!d&&Source.capturedBy==actor&&Source.submitted&&Source.hq==original&&
                rows.SequenceEqual(Source.originalRows!)&&retained.Count==6&&roleBytes.Count==0);
            var facts=(IDictionary)original;var projection=(IDictionary)linked;
            var clock=(long[])facts["start"]!;
            var parsed=(IList)projection["roles"]!;
            Need(parsed.Count==6&&(long)projection["arm"]! ==clock[0]&&(long)projection["creator"]! ==clock[1]&&
                0<clock[0]&&clock[0]<clock[1]&&clock[1]<Q(retained[0].Start,32)&&clock[6]<deadline);
            var timelines=(IList)facts["timeline"]!;
            string watcher=Token("OBSERVER",grant,actor.Pid,actor.CreationFileTime);
            object[] scope={"B",plan.Fixture,plan.Allocation,plan.Boot,previous,plan.RuntimePlan,watcher};
            var words=new List<object>{"MCP25-CAPTURE-03"};
            words.AddRange(scope);foreach(string k in new[]{"architecture","muxer","fxr","framework"})words.Add(runtime[k]!);
            words.AddRange(new object[]{clock[0],clock[1],deadline});
            long outer=Q(retained[0].Start,56),inner=Q(retained[1].Start,64);
            Need(outer!=0&&inner!=0&&inner!=outer);
            words.Add(Token("OUTER",grant,outer));words.Add(Token("INNER",grant,inner));
            string Handle(int i){
                var x=rows.Single(f=>f.Kind==T.Take&&I(f,0)==1&&I(f,4)==i);
                Need(Q(x,8)==Q(retained[i].Start,48));return Convert.ToHexString(x.Data.Span[16..48]);
            }
            var names=new[]{"wrapper","worker","helper","probe0","probe3","probe4"};
            var seen=new HashSet<string>{watcher};
            var keys=Enumerable.Range(0,6).Select(Handle).ToArray();
            Need(keys.All(k=>Digest02(k)&&seen.Add(k)));
            long[] eof=new long[6],exit=new long[6];
            var pids=new HashSet<long>();
            for(int i=0;i<6;i++){
                var row=(IList)parsed[i]!;var t=(IDictionary)timelines[i]!;
                var start=retained[i].Start;var parent=i<=1?0:1;
                long pid=Q(start,0),birth=Q(start,16),created=Q(start,32);
                eof[i]=(long)(i==1?facts["outEnd"]!:t["outEOF"]!);exit[i]=(long)t["exited"]!;
                Need(pid>0&&pid<=uint.MaxValue&&pids.Add(pid)&&birth>0&&row.Count==6&&
                    (string)row[0]! ==names[i]&&(long)row[1]! ==pid&&(long)row[2]! ==birth&&
                    (long)row[3]! ==created&&(long)row[4]! ==exit[i]&&(long)row[5]! ==eof[i]&&
                    exit[i]<deadline&&eof[i]<deadline&&outer==Q(start,56)&&
                    (i==0?Q(start,8)==actor.Pid&&Q(start,24)==actor.CreationFileTime:
                        inner==Q(start,64)&&Q(start,8)==Q(retained[parent].Start,0)&&
                        Q(start,24)==Q(retained[parent].Start,16)&&birth>=Q(retained[i-1].Start,16)&&
                        created>Q(retained[i-1].Start,32)&&exit[i]<exit[parent]&&(i<3||exit[i-1]<created)));
                if(i==1){Need(eof[1]==eof[0]);continue;}
                if(i!=0){
                    var f=rows.Single(x=>x.Kind==T.Offered&&x.Role==i&&I(x,0)==1);
                    Need(Q(f,4)==eof[i]);words.Add(keys[i]);
                    string reference=Token("STREAM",grant,i,f.Mac);
                    Need(seen.Add(reference));words.Add(reference);
                }else{
                    Need(Source.physical!=null&&Source.physical.Out==eof[i]&&seen.Add(Source.physical.Stream));
                    words.Add(keys[0]);words.Add(keys[1]);words.Add(Source.physical!.Stream);
                }
                words.Add(eof[i]);
            }
            for(int i=0;i<6;i++){
                var x=retained[i];var s=x.Start;long begin=Q(x.Capture,48),end=Q(x.Capture,56),stored=Q(x.Retained,0);
                Need(Q(s,32)<begin&&begin<=end&&end<=stored&&stored<eof[i]&&stored<exit[i]&&
                    (i==0||Q(retained[i-1].Retained,0)<begin)&&seen.Add(x.Id));
                var raw=new List<object>{"MCP25-ROLE-01"};raw.AddRange(scope);
                raw.AddRange(new object[]{names[i],Q(s,0),Q(s,16),keys[i],i==0?watcher:keys[i==1?0:1],
                    begin,end,Q(x.Capture,64),i==1?Report(x.Reported):"-",x.Id});
                string[] kinds=i switch{0 or 2=>new[]{"image"},1=>new[]{"image","entry","hostfxr","hostpolicy","coreclr"},
                    _=>new[]{"image","nethost","hostfxr","hostpolicy","coreclr"}};
                foreach(string kind in kinds){
                    var file=kind=="entry"?pins.Single(p=>p.Path==Path.Combine(dir,"app","Proof.dll")):
                       kind=="image"?pins[map[i][0]]:map[i].Select(k=>pins[k]).Single(p=>
                          String.Equals(Path.GetFileName(p.Path),kind+".dll",StringComparison.OrdinalIgnoreCase));
                    var token=Hex(SHA256.HashData(Encoding.UTF8.GetBytes("PIN|"+names[i]+"|"+kind+"|"+file.Path+"|"+file.Id+"|"+file.Hash)));
                    string version=kind switch{"hostfxr"=>(string)runtime["fxr"]!,
                        "hostpolicy" or "coreclr"=>(string)runtime["framework"]!,"image" when i==1=>(string)runtime["muxer"]!,_=>"PIN"};
                    raw.AddRange(new object[]{kind,token,version});
                }
                // Both original snapshots and all matched final path records.
                int pass=x.Scan.Where(f=>f.Kind==T.ModulePath).Max(f=>I(f,0));
                var lists=x.Scan.Where(f=>f.Kind==T.Modules&&I(f,0)==pass).ToArray();
                var paths=x.Scan.Where(f=>f.Kind==T.ModulePath&&I(f,0)==pass&&I(f,4)>=0).ToArray();
                if(map[i].Length==1)Need(lists.Length==0&&paths.Length==0);
                else{
                    Need(lists.Length==2&&I(lists[0],4)==0&&I(lists[1],4)==1&&paths.Length>0&&paths.Length<=512&&
                         I(lists[0],8)==8*paths.Length&&lists[0].Data.Length==12+8*paths.Length&&
                         lists[0].Data.Span[8..].SequenceEqual(lists[1].Data.Span[8..]));
                    var values=new HashSet<long>();
                    for(int j=0;j<paths.Length;j++){
                        long v=Q(lists[0],12+j*8);
                        Need(v!=0&&values.Add(v)&&I(paths[j],4)==j&&Q(paths[j],20)==v&&
                             lists[0].Position<paths[j].Position&&paths[j].Position<lists[1].Position);
                    }
                }
                var data=Pack(raw);var rd=Hex(SHA256.HashData(data));Need(data.Length<=4096&&seen.Add(rd));
                roleBytes.Add(x.Id,data);words.Add(rd);words.Add(stored);words.Add(eof[i]);
            }
            Live();return Token(words.ToArray());
        }
    }
}
