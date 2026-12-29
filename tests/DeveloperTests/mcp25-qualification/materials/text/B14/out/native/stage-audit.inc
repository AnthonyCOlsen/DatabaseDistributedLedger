// #error PRIVATE_STAGE_B_SNAPSHOT_REQUIRES_AUDITOR
/* Included after StageB04 stage-unit.c. Only published values cross the C boundary.
   Serial owner. Never copy unjoined stream memory or a live Stage structure. */
static int word01(DWORD *out,DWORD *n,DWORD kind,DWORD index,DWORD op,DWORD result,
                  DWORD error,DWORD value,DWORD total,DWORD active,DWORD terminated){
    if(*n>16384-9)return 0;
    DWORD *p=out+*n;
    p[0]=kind;p[1]=index;p[2]=op;p[3]=result;p[4]=error;p[5]=value;
    p[6]=total;p[7]=active;p[8]=terminated;*n+=9;return 1;
}
static int event01(DWORD *out,DWORD *n,DWORD kind,DWORD index,Event04 *e,
                   const JOBOBJECT_BASIC_ACCOUNTING_INFORMATION *stats){
    if(!InterlockedCompareExchange(&e->complete,0,0))return 1;
    const int measured=stats&&e->result&&e->value==sizeof(*stats);
    return word01(out,n,kind,index,(DWORD)e->op,e->result,e->error,e->value,
                  measured?stats->TotalProcesses:0,measured?stats->ActiveProcesses:0,
                  measured?stats->TotalTerminatedProcesses:0);
}
int b_published01(void *owner,DWORD *out,DWORD *n){
    Stage *s=&oneB;
    if(!owner||owner!=s->observerB||!out||!n)return 0;
    *n=0;
    const LONG count=InterlockedCompareExchange(&issued04,0,0);
    if(count<0||count>1024||InterlockedCompareExchange(&overflow04,0,0))return 0;
    for(LONG i=0;i<count;i++)if(!event01(out,n,1,(DWORD)i,&records04[i],NULL))return 0;
    for(unsigned i=0;i<EV_COUNT;i++){
        Evidence *e=&s->log[i];
        if(InterlockedCompareExchange(&e->complete,0,0)&&
           !word01(out,n,2,i,0,(DWORD)e->success,e->error,0,0,0,0))return 0;
    }
    for(unsigned i=0;i<2;i++)if(!event01(out,n,3,i,&s->account[i],&s->stats[i]))return 0;
    for(unsigned i=0;i<s->observations&&i<128;i++)
        if(!event01(out,n,4,i,&s->later[i],&s->after[i]))return 0;
    for(unsigned i=0;i<3;i++)if(!event01(out,n,5,i,&s->acquire[i],NULL))return 0;
    if(s->readersJoined){
        Drain04 *drain[2]={&s->stdoutPipe,&s->stderrPipe};
        for(unsigned j=0;j<2;j++)for(unsigned i=0;i<3;i++)
            if(!event01(out,n,6,j*3+i,&drain[j]->close[i],NULL))return 0;
    }
    return word01(out,n,7,0,0,(DWORD)s->processExitKnown,(DWORD)InterlockedCompareExchange(&s->first_failure,0,0),
                  s->processExitKnown?s->processExit:MAXDWORD,(DWORD)s->joined,(DWORD)s->readersJoined,(DWORD)s->retiredOnly);
}

int b_terminal01(void* owner,DWORD* final){
    if(!owner||oneB.observerB!=owner||!final||!oneB.refused)return 0;
    *final=oneB.retiredOnly?1u:0u;return 1;
}

int b_startup06(void* owner,LONGLONG out[8]){
    if(owner!=oneB.observerB||!owner||!oneB.joined||!oneB.readersJoined||
       !oneB.processExitKnown||oneB.processExit||!startup06[7]||!oneB.log[EV_PROCESS].success)return 0;
    memcpy(out,startup06,sizeof(startup06));return 1;
}
