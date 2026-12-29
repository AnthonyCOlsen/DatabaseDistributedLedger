#pragma once
namespace stage_d {
struct ReceiptTap01 {
 virtual bool take01(unsigned,unsigned,HANDLE) noexcept=0;
 virtual bool close01(unsigned,unsigned,HANDLE,bool,DWORD) noexcept=0;
};
struct Retirement final {
 ReceiptTap01* tap=nullptr;
 enum Kind {Port,Process,InnerJob,LockedFile};
 struct Slot { HANDLE h; Kind kind; unsigned index; bool attempted,closed; DWORD error; };
 Slot* rows; unsigned capacity;
 unsigned count=0;
 bool invalid=false,finalized=false;
 Retirement(Slot* storage,unsigned limit):rows(storage),capacity(limit){}
 Retirement(const Retirement&)=delete;
 bool take(HANDLE h,Kind kind,unsigned index){
  if(finalized||!h||h==INVALID_HANDLE_VALUE||!rows||count>=capacity||kind>LockedFile){invalid=true;return false;}
  for(unsigned i=0;i<count;++i)
   if(rows[i].h==h||(rows[i].kind==kind&&rows[i].index==index)){invalid=true;return false;}
  if(!tap||!tap->take01(kind,index,h))invalid=true;
  // Keep the handle even on lost evidence. Never duplicate the owning slot.
  rows[count++]={h,kind,index,false,false,0};return true;
 }
 // Invoked only once the receiver has stopped using the handles. Store every
 // actual CloseHandle result before returning, including failures.
 bool finish(bool pumpJoined,bool readersJoined){
  if(!pumpJoined||!readersJoined)return false;
  if(!finalized){
   finalized=true;
   for(unsigned i=count;i>0;--i){
    Slot& s=rows[i-1];
    s.attempted=true;
    const BOOL ok=CloseHandle(s.h);
    s.error=ok?0:GetLastError();
    s.closed=ok!=FALSE;
    if(!tap||!tap->close01(s.kind,s.index,s.h,s.closed,s.error))invalid=true;
   }
  }
  if(invalid)return false;
  for(unsigned i=0;i<count;++i)if(!rows[i].attempted||!rows[i].closed)return false;
  return true;
 }
 bool complete(unsigned lockedCount) const {
  if(!finalized||invalid||!lockedCount||count<8||count-8!=lockedCount)return false;
  for(unsigned i=0;i<count;++i){
   const Slot& s=rows[i];
   if(!s.closed||!s.attempted||s.error||
      s.index>=(s.kind==Process?6u:s.kind==LockedFile?lockedCount:1u))return false;
  }
  return true;
 }
};

}
