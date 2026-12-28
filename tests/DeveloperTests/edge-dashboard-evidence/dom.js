// Read-only WebDriver body. No state changes.
return (() => {
  const pick = document.getElementById('database');
  const d = {index:pick.selectedIndex,label:pick.selectedOptions[0]?.textContent,
    focus:document.activeElement?.id,width:innerWidth,height:innerHeight,
    fits:document.documentElement.scrollWidth<=innerWidth,
    pause:document.getElementById('pause').getAttribute('aria-pressed'),
    scrollX:scrollX,scroll:scrollY,disabled:pick.disabled,visible:true,unclipped:true,rects:{}};
  for (const id of ['database','sequence','count','status','revision','membershipRevision',
                    'membership','applied','freshness','observed','pause']) {
    const e=document.getElementById(id), r=e.getBoundingClientRect();
    d.rects[id]=[r.x,r.y,r.width,r.height];
    if(id!=='database' && id!=='pause') d[id]=e.textContent;
    if(!e.checkVisibility({opacityProperty:true,visibilityProperty:true}) ||
       r.width<=0 || r.height<=0) d.visible=false;
    if(r.left < -1 || r.right>innerWidth+1 || e.scrollWidth>e.clientWidth+1 && e.clientWidth>0)
      d.unclipped=false;
  }
  // Only the pinned synthetic page may be released. Normalize its already
  // independently checked dynamic fields on a detached copy, never the page.
  const copy=document.body.cloneNode(true);
  for (const key of ["status", "count", "database", "membership", "freshness", "revision", "applied", "observed", "membershipRevision", "sequence"]) copy.querySelector('#'+key).textContent='@';
  d.synthetic=pick.options.length===1 && pick.value==='No registrations observed' &&
    !document.querySelector('iframe,frame,canvas,object,embed,video,audio,img,svg,input,textarea,[contenteditable]') &&
    copy.textContent.trim().replace(/\s+/g,' ')==="Skip to registration UDDL Ledger Dashboard @ Registrations@ Retained block copiesUnavailable Live peersUnavailable MCP calls / hourUnavailable OverviewDatabases BlocksProjection Read gateDiagnostics Physical registration @ @ Refresh Block activity Last 60 s \u00b7 blocks/s CreatedUnavailable ReceivedUnavailable VerifiedUnavailable Projection @ Sample revision@ Applied events at sample@ Sample time@ Applied events/s \u00b7 60 sUnavailable Pending by age, authority and dependency unknown \u00b7 Categories may overlap Recent blocks Coverage and drops unknownFilterPause scrolling ObservedBlockOriginKindBlock stateProjection Block observations unavailable Selected blockNo selection. Origin, sizes, verification and timeline unavailable. Read gate unknown Generation, checkpoint and last apply time unavailable Diagnostics Service state unknown Membership revision@ Delivery sequence@ Peer discoveryUnavailable Network transfersUnavailable MCP activityUnavailable AI telemetryUnavailable";
  return d;
})();

