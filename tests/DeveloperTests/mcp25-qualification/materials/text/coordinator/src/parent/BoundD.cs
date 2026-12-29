#nullable enable
using System;
using System.IO;
using System.Security.Cryptography;

// Same-runner independent coordinator outside counted jobs. StageB04 contract.
// Require the pre-existing external reservation and reconcile terminal evidence
// independently afterward. CLOSED is local only and cannot grant qualification.
// IBoundB is the exact stage-limited proxy contract. D has a distinct proxy,
// plan and verifier. No instance of the B gateway is ever repurposed for D.
internal sealed class BoundD : IBoundB
{
    readonly Attempt04 journal;
    readonly BoundB.IIndependent verify;
    readonly BParent.Plan plan;
    readonly long expiry,cleanup;
    readonly byte[] priorC;
    readonly object gate=new();
    enum Phase { Fresh,Claimed,Proposed,Returned,Adverse,Terminal }
    Phase phase;
    byte[]? proposal;

    internal BoundD(Attempt04 retained,BParent.Plan frozenD,byte[] confirmedC,
                    long until,long cleanupUntil,BoundB.IIndependent independent)
    {
        journal=retained;plan=frozenD;verify=independent;
        expiry=until;cleanup=cleanupUntil;priorC=(byte[])confirmedC.Clone();
        Need(until==plan.Until && cleanupUntil==plan.Cleanup && until<cleanupUntil && Same(priorC,journal.Head));
    }
    static bool Same(byte[] x,byte[] y)=>x.Length==32 && y.Length==32 &&
        !CryptographicOperations.FixedTimeEquals(x,new byte[32]) &&
        CryptographicOperations.FixedTimeEquals(x,y);
    static void Need(bool ok){if(!ok)throw new InvalidDataException("D evidence HOLD");}
    void Require(string kind,byte[] head,byte[] value,long end,int sequence=-1)
    {
        Need(Environment.TickCount64<end && Same(head,journal.Head) && value.Length==32);
        verify.Require(plan,kind,(byte[])head.Clone(),(byte[])value.Clone(),sequence);
        Need(Environment.TickCount64<end && Same(head,journal.Head) && phase!=Phase.Terminal);
    }
    public void Claim(BParent.Plan supplied,byte[] predecessor){
        lock(gate)try{
            Need(phase==Phase.Fresh && supplied==plan && Same(priorC,predecessor));
            // Verify the exact external reservation, actual confirmed C return and same B/C machine, allocation,
            // immutable expiry, D release and runtime plan before granting D.
            Require("C_PARENT_RETURNED",priorC,Convert.FromHexString(plan.Boot),expiry);
            phase=Phase.Claimed;
        }catch{Invalidate();throw;}
    }
    public byte[] Commit(byte[] checkedEvidence,byte[] predecessor){
        lock(gate)try{
            Need(phase==Phase.Claimed && Same(priorC,predecessor));
            var capture=(byte[])checkedEvidence.Clone();
            // Resolve the one frozen Join-D03 projection, checks, ticket and cleanup.
            Require("D",priorC,capture,expiry);
            proposal=journal.Accept("D",capture,priorC,expiry);
            phase=Phase.Proposed;
            return (byte[])proposal.Clone();
        }catch{Invalidate();throw;}
    }
    public void Finish(byte[] returned){
        lock(gate)try{
            Need(phase==Phase.Proposed && proposal!=null && Same(proposal,returned));
            Require("D_ACK_EXIT_CLOSED",proposal!,priorC,expiry);
            phase=Phase.Returned;
        }catch{Invalidate();throw;}
    }
    // The parent proxy cannot close the journal. A lost reply cannot qualify.
    internal byte[] ConfirmReturned(string returned,byte[] attestation){
        lock(gate)try{
            Need(phase==Phase.Returned && proposal!=null &&
                 String.Equals(returned,Convert.ToHexString(proposal),StringComparison.Ordinal));
            Require("D_PARENT_RETURNED",proposal!,priorC,expiry);
            var closing=(byte[])attestation.Clone();
            Require("CLOSED",proposal!,closing,expiry);
            var terminal=journal.Accept("CLOSED",closing,proposal!,expiry);
            phase=Phase.Terminal;
            return terminal;
        }catch{Invalidate();throw;}
    }
    public byte[] Reject(byte[] failure,byte[] predecessor){
        lock(gate)try{
            Need(phase==Phase.Claimed && Same(priorC,predecessor));
            var value=(byte[])failure.Clone();
            Require("UNRESOLVED",priorC,value,cleanup);
            var result=journal.Reject(value,priorC);
            Need(Environment.TickCount64<cleanup);
            phase=Phase.Adverse;
            return result;
        }catch{Invalidate();throw;}
    }
    public byte[] ObserveCleanup(int sequence,byte[] proof,byte[] previous,bool terminal){
        lock(gate)try{
            Need(phase==Phase.Adverse);
            var head=(byte[])previous.Clone();var value=(byte[])proof.Clone();
            Require(terminal?"RETIRED_ONLY":"PENDING",head,value,cleanup,sequence);
            var result=journal.ObserveCleanup(sequence,value,head,terminal);
            Need(Environment.TickCount64<cleanup);
            if(terminal)phase=Phase.Terminal;
            return result;
        }catch{Invalidate();throw;}
    }
    public void Invalidate(){
        lock(gate){phase=Phase.Terminal;journal.VetoProgression();}
    }
}
