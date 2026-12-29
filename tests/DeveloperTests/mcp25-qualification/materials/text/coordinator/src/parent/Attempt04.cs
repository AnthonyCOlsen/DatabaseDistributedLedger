using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

// Independent local coordinator only. No counted-role access, no resume or reopen API.
// Root is an independently verified, handle-pinned local NTFS directory.
// Mirror the already spent independent allocation. No authority to dispatch.
internal sealed partial class Attempt04 : IDisposable
{
    private readonly FileStream file;
    private readonly object gate = new();
    private readonly byte[] key;
    private readonly string admission;
    private byte[] link = new byte[32];
    private int index;
    private bool poisoned, failed, writing;
    private int observations;
    private bool awaitingB,enteredB;
    internal void EnterLocalB(byte[] previous,long until){
        lock(gate){
            if(enteredB||index!=2||poisoned||writing||failed||awaitingB||
               Environment.TickCount64>=until||!CryptographicOperations.FixedTimeEquals(link,previous)){
                poisoned=true;throw new InvalidDataException();
            }
            enteredB=true;
        }
    }
    internal void VetoProgression(){lock(gate){poisoned=true;writing=true;}}
    internal void ConfirmB(ReadOnlySpan<byte> proposal,long until){
        lock(gate){
            if(poisoned||failed||!awaitingB||index!=3||Environment.TickCount64>=until||
                !CryptographicOperations.FixedTimeEquals(link,proposal)){
                poisoned=true;throw new InvalidDataException();
            }
            awaitingB=false;
        }
    }
    private static readonly string[] Order = {"SPENT","BOUND","B","C","D","CLOSED"};
    private static string Digest(ReadOnlySpan<byte> bytes)
    {
        if(bytes.Length!=32 || bytes.SequenceEqual(new byte[32])) throw new InvalidDataException();
        return Convert.ToHexString(bytes);
    }
    internal Attempt04(string trustedDirectory, ReadOnlySpan<byte> authorization,
                       ReadOnlySpan<byte> immutablePlan, ReadOnlySpan<byte> externalKey)
    {
        admission=Digest(authorization);
        _=Digest(externalKey);
        key=externalKey.ToArray();
        file=new FileStream(Path.Combine(trustedDirectory,admission+".spent"),
            FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None,4096,FileOptions.WriteThrough);
        try { Append("SPENT",immutablePlan,link); }
        catch { Dispose(); throw; } // any partial reservation remains consumed
    }
    internal byte[] Head { get {lock(gate){return (byte[])link.Clone();}} }
    // Caller has already independently reconstructed, authenticated and
    // validated evidence against the original fixed plan and machine session.
    private byte[] Append(string stage,ReadOnlySpan<byte> evidence,ReadOnlySpan<byte> expectedHead)
    {
        lock(gate)
        {
            if(poisoned) throw new InvalidOperationException();
            poisoned=true;
            if(index>=Order.Length || !String.Equals(stage,Order[index],StringComparison.Ordinal)
                || !CryptographicOperations.FixedTimeEquals(expectedHead,link)) throw new InvalidDataException();
            byte[] next=WriteRecord(stage,evidence);
            index++;
            poisoned=index==Order.Length;
            return next;
        }
    }
    private byte[] WriteRecord(string stage,ReadOnlySpan<byte> evidence)
    {
            string body="HQ05|"+admission+"|"+stage+"|"+Convert.ToHexString(link)+"|"+Digest(evidence);
            byte[] mac=HMACSHA256.HashData(key,Encoding.ASCII.GetBytes(body));
            byte[] record=Encoding.ASCII.GetBytes(body+"|"+Convert.ToHexString(mac)+"\n");
            long pos=file.Position;
            if(file.Length!=pos)throw new InvalidDataException();
            file.Write(record);file.Flush(true);
            if(file.Length!=pos+record.Length)throw new IOException();
            file.Position=pos;
            byte[] checkedBytes=new byte[record.Length];
            file.ReadExactly(checkedBytes);
            if(!checkedBytes.AsSpan().SequenceEqual(record))throw new IOException();
            link=SHA256.HashData(checkedBytes);
            if(stage=="B")recordB02=(byte[])checkedBytes.Clone();
            if(stage=="C")recordC02=(byte[])checkedBytes.Clone();
            return (byte[])link.Clone();
    }
    // External coordinator only. Caller owns canonical, independently
    // recomputed facts, locked clock, original context and reservation.
    internal byte[] Accept(string stage,ReadOnlySpan<byte> verified,ReadOnlySpan<byte> expectedHead,
                           long absoluteDeadline)
    {
        lock(gate){
            if((stage=="B"&&!enteredB) || stage=="C" ||
               ((stage=="D"||stage=="CLOSED")&&!consumed07) || failed || poisoned || awaitingB || Environment.TickCount64>=absoluteDeadline){
                poisoned=true;throw new InvalidOperationException();
            }
            byte[] head=Append(stage,verified,expectedHead);
            awaitingB=stage=="B";
            // Even a flushed record cannot authorize progression after expiry.
            if(Environment.TickCount64>=absoluteDeadline){
                poisoned=true;throw new TimeoutException();
            }
            return head;
        }
    }
    // Append-only adverse evidence. No restoration of normal progression.
    // Do not call after an uncertain journal write or lost coordinator.
    internal byte[] Reject(ReadOnlySpan<byte> firstFailure,ReadOnlySpan<byte> expectedHead)
    {
        lock(gate){
            if(poisoned || failed)throw new InvalidOperationException();
            failed=poisoned=true;
            writing=true;
            if(!CryptographicOperations.FixedTimeEquals(expectedHead,link))throw new InvalidDataException();
            var head=WriteRecord("UNRESOLVED",firstFailure);
            writing=false;
            return head;
        }
    }
    internal byte[] ObserveCleanup(int sequence,ReadOnlySpan<byte> independentlyChecked,
                                   ReadOnlySpan<byte> expectedHead,bool allRetired)
    {
        lock(gate){
            if(!failed || writing)throw new InvalidOperationException();
            writing=true;
            if(sequence!=observations || sequence>=128 ||
               !CryptographicOperations.FixedTimeEquals(expectedHead,link))throw new InvalidDataException();
            var head=WriteRecord(allRetired ? "RETIRED_ONLY" : "PENDING",independentlyChecked);
            observations++;
            writing=allRetired;
            return head;
        }
    }
    public void Dispose()
    {
        lock(gate){poisoned=true;CryptographicOperations.ZeroMemory(key);file.Dispose();}
    }
}
