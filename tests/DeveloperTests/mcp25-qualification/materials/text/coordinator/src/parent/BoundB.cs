#nullable enable
using System;
using System.IO;
using System.Security.Cryptography;

// Parent receives only this stage capability over the trusted transport.
// Never pass a journal handle, key or coordinator tick values to a worker.
internal interface IBoundB {
    void Claim(BParent.Plan plan,byte[] predecessor);
    byte[] Commit(byte[] checkedEvidence,byte[] predecessor);
    byte[] Reject(byte[] failure,byte[] predecessor);
    byte[] ObserveCleanup(int sequence,byte[] proof,byte[] previous,bool terminal);
    void Finish(byte[] returned);
    void Invalidate();
}

// Lives only at the independent local coordinator, alongside the *existing* Attempt04.
// One serialized stage owner. No allocation, key generation, BOUND append or Dispose here.
internal sealed class BoundB : IBoundB {
    internal interface IIndependent {
        // Reconcile the authenticated original allocation, stage, boot, roles and full evidence.
        void Require(BParent.Plan plan,string kind,byte[] prior,byte[] evidence,int sequence);
    }
    readonly Attempt04 attempt;
    readonly IIndependent verifier;
    readonly BParent.Plan frozen;
    readonly byte[] bound;
    readonly long until,cleanup; // fixed coordinator-local clock, same boot as observer
    bool claimed,failed,closed,finished;
    byte[]? proposal;
    readonly object gate=new();
    internal BoundB(Attempt04 coordinator,BParent.Plan plan,byte[] boundHead,
                    long expires,long cleanupExpires,IIndependent independent) {
        attempt=coordinator;frozen=plan;bound=(byte[])boundHead.Clone();
        verifier=independent;until=expires;cleanup=cleanupExpires;
        Need(until==plan.Until&&cleanup==plan.Cleanup&&until<cleanup&&bound.Length==32&&CryptographicOperations.FixedTimeEquals(bound,attempt.Head));
    }
    static void Need(bool ok){if(!ok)throw new InvalidDataException("B predecessor or evidence HOLD");}
    void Check(string kind,byte[] prior,byte[] value,long end,int sequence=-1){
        Need(!closed&&Environment.TickCount64<end&&prior.Length==32&&value.Length==32&&
             CryptographicOperations.FixedTimeEquals(attempt.Head,prior));
        verifier.Require(frozen,kind,(byte[])prior.Clone(),(byte[])value.Clone(),sequence);
        Need(Environment.TickCount64<end);
    }
    public void Claim(BParent.Plan plan,byte[] predecessor){
        lock(gate)try{
            Need(!claimed&&plan==frozen&&CryptographicOperations.FixedTimeEquals(bound,predecessor));
            Check("BOUND",bound,Convert.FromHexString(frozen.Boot),until);
            claimed=true;
        }catch{Invalidate();throw;}
    }
    public byte[] Commit(byte[] checkedEvidence,byte[] predecessor){
        lock(gate)try{
            Need(claimed&&!failed&&proposal==null&&CryptographicOperations.FixedTimeEquals(bound,predecessor));
            var copy=(byte[])checkedEvidence.Clone();
            Check("B",bound,copy,until);
            proposal=attempt.Accept("B",copy,bound,until);
            return (byte[])proposal.Clone();
        }catch{Invalidate();throw;}
    }
    public byte[] Reject(byte[] failure,byte[] predecessor){
        lock(gate)try{
            Need(claimed&&!failed&&proposal==null&&CryptographicOperations.FixedTimeEquals(bound,predecessor));
            failed=true;
            var copy=(byte[])failure.Clone();
            Check("UNRESOLVED",bound,copy,cleanup);
            return attempt.Reject(copy,bound);
        }catch{Invalidate();throw;}
    }
    public byte[] ObserveCleanup(int sequence,byte[] proof,byte[] previous,bool terminal){
        lock(gate)try{
            Need(failed);
            var value=(byte[])proof.Clone();var prior=(byte[])previous.Clone();
            Check(terminal?"RETIRED_ONLY":"PENDING",prior,value,cleanup,sequence);
            var result=attempt.ObserveCleanup(sequence,value,prior,terminal);
            Need(Environment.TickCount64<cleanup);
            closed=terminal;return result;
        }catch{Invalidate();throw;}
    }
    public void Finish(byte[] returned){
        lock(gate)try{
            Need(!finished&&!failed&&proposal!=null&&CryptographicOperations.FixedTimeEquals(proposal,returned));
            Check("B_ACK_EXIT_CLOSED",proposal!,bound,until);
            finished=true; // no successor until the independent return has arrived
        }catch{Invalidate();throw;}
    }
    // Coordinator only, never part of the runner proxy. Lost reply leaves C blocked.
    internal void ConfirmReturned(string returned){
        lock(gate)try{
            Need(finished&&!failed&&proposal!=null&&Convert.ToHexString(proposal)==returned);
            Check("B_PARENT_RETURNED",proposal!,bound,until);
            attempt.ConfirmB(proposal!,until);
            closed=true;
        }catch{Invalidate();throw;}
    }
    // Abort on timeout, disconnect, ambiguous durable append or missing final ACK.
    // Poison in memory only. Never append over an uncertain write or restore authority.
    public void Invalidate(){lock(gate){closed=true;attempt.VetoProgression();}}
}

