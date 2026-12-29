// #error PRIVATE_REQUIRES_JOINED_PHYSICAL_READERS
#pragma once
// Included after streams04.h. No competing read or inferred stderr.
static int freezeDrain02(const Drain04* o,const Drain04* e,ULONGLONG out[7],const BYTE **data){
    const Drain04* d[2]={o,e};
    if(!o||!e||!o->reader||!e->reader||o->reader==e->reader||
       !o->used||o->used>sizeof(o->data)||e->used||o->lastByte.QuadPart<=0||
       o->lastByte.QuadPart>=o->eof.QuadPart)return 0;
    for(unsigned i=0;i<2;i++){
        if(!d[i]->began||!d[i]->joined||!d[i]->ended||!d[i]->broken||
           !d[i]->accepted||!d[i]->retired||d[i]->overflow||d[i]->error||d[i]->eof.QuadPart<=0)return 0;
        for(unsigned j=0;j<3;j++){
            const Event04* p=&d[i]->close[j];
            if(!p->attempted||p->op!=E_CLOSE||!p->complete||!p->result||p->error)return 0;
        }
        out[i]=(ULONG_PTR)d[i]->reader;
        out[i+2]=d[i]->used;
        out[i+5]=(ULONGLONG)d[i]->eof.QuadPart;
    }
    out[4]=(ULONGLONG)o->lastByte.QuadPart;
    *data=o->data;
    return 1;
}
