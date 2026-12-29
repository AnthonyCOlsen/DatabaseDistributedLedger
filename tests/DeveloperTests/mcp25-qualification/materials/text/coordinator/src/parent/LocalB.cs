#nullable enable
using System;
using System.IO;
using System.Threading;

// In the trusted same-VM coordinator only. Never linked into a counted fixture.
// The common journal, one-use allocation and verifier outlive this stage.
internal static class LocalB
{
    internal interface ICollector : BoundB.IIndependent
    {
        // Authenticate original allocation, attempt, boot, role pins, predecessor and
        // fixed deadlines. Arm independent capture before returning. No worker RPC.
        void Prearm(BParent.Plan plan,WinHost.Image observer,string predecessor,
                    AcquisitionAudit acquisitions,BRecords records,CancellationToken loss);
        // After original observer exit. Verify all retained handles, streams and
        // capture sources retired and seal the immutable cut before ConfirmReturned.
        void JoinVerified(BParent.Plan plan,string provisional);
        // Idempotent refusal and bounded remaining cleanup, never acceptance.
        void Lost(BParent.Plan plan);
    }
    internal static byte[] Run(Attempt04 common,BParent.Plan plan,byte[] boundHead,
                               WinHost.Image observer,ICollector collector,CancellationToken loss)
    {
        try {
            byte[] prior=(byte[])boundHead.Clone();
            common.BindB04(plan);
            common.EnterLocalB(prior,plan.Until);
            var stage=new BoundB(common,plan,prior,plan.Until,plan.Cleanup,collector);
            var audit=new AcquisitionAudit(plan,observer);
            var records=new BRecords(plan,observer,audit);
            var host=new WinHost(plan,observer,records,loss);
            string predecessor=Convert.ToHexString(prior);
            host.CheckLive();
            collector.Prearm(plan,observer,predecessor,audit,records,loss);
            host.CheckLive();
            string provisional=BParent.Run(plan,host,stage,predecessor,((Collector02)collector).Connect(common,host));
            host.CheckLive();
            collector.JoinVerified(plan,provisional);
            host.CheckLive();
            stage.ConfirmReturned(provisional);
            host.CheckLive();
            byte[] next=common.Head;
            if(Convert.ToHexString(next)!=provisional)throw new InvalidDataException();
            host.CheckLive();
            return next;
        } catch {
            common.VetoProgression();
            try {collector.Lost(plan);} catch { /* preserve first refusal, no cleanup credit */ }
            throw;
        }
    }
}
