#nullable enable
using System;
using System.IO;
using System.Linq;
using System.Collections;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Diagnostics;
using T=ScopedFeed.Tag;
using Frame=ScopedFeed.Frame;

// Trusted PowerShell gets an immutable-by-copy projection at the post-challenge cut.
// Match authenticated role MACs against the records independently resolved while
// original process handles were held. The caller cannot supply a second timeline.
internal sealed partial class Site02 {
    internal sealed partial class Authority03 {
        bool read05;
        public object[] Roles05(object[] frames,string cHead,string allocation,string boot,string release){
            Live();
            Need(!read05&&d&&resolution!=null&&retained.Count==(c06?4:5)&&previous==cHead&&
                plan.Allocation==allocation&&plan.Boot==boot&&plan.Release==release);
            read05=true;
            var rows=frames.Cast<Frame>().ToArray();
            var observed=cuts.Single();
            Need(terminalSeen&&Source.normal&&Source.sealedCut&&observed.Length==rows.Length);
            for(int j=0;j<rows.Length;j++){
                var left=observed[j];var right=rows[j];
                Need(left.Kind==right.Kind&&left.Role==right.Role&&left.Position==j&&right.Position==j&&
                     left.Mac==right.Mac&&left.Observed==right.Observed&&left.Data.Span.SequenceEqual(right.Data.Span));
            }
            (Source.physical06??throw new InvalidDataException()).Project(this,rows);
            var ids=new HashSet<string>(StringComparer.Ordinal);
            var answer=new List<object>();
            for(int i=0;i<roles;i++){
                var r=retained[i];
                var subset=rows.Where(x=>x.Role==i&&(x.Kind is T.Started or T.ModulePath or T.Modules or
                    T.Image or T.Captured or T.Retained)).ToArray();
                Need(r.Image==r.Pinned&&ids.Add(r.Id)&&r.Scan.Length==subset.Length&&subset.Length>=4);
                for(int j=0;j<subset.Length;j++){
                    var a=r.Scan[j];var b=subset[j];
                    Need(a.Position==b.Position&&a.Mac==b.Mac&&a.Observed==b.Observed&&a.Kind==b.Kind&&
                         a.Data.Span.SequenceEqual(b.Data.Span));
                }
                answer.Add(new Hashtable(StringComparer.Ordinal){
                    ["id"]=r.Id,["image"]=r.Image,["pinned"]=r.Pinned,
                    ["pid"]=Q(r.Start,0),["birth"]=Q(r.Start,16),["created"]=Q(r.Start,32),
                    ["saved"]=Q(r.Retained,0)
                });
            }
            Live();return answer.ToArray();
        }
    }
}
