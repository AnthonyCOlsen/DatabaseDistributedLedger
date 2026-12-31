// Read-only WebDriver body. No state changes.
return (() => {
  const pick = document.getElementById('database');
  const d = {index:pick.selectedIndex,label:pick.selectedOptions[0]?.textContent,
    focus:document.activeElement?.id,width:innerWidth,height:innerHeight,
    fits:document.documentElement.scrollWidth<=innerWidth,
    pause:document.getElementById('pause').getAttribute('aria-pressed'),
    scrollX:scrollX,scroll:scrollY,disabled:pick.disabled,visible:true,unclipped:true,rects:{}};
  const visible = e => e.checkVisibility({opacityProperty:true,visibilityProperty:true});
  d.visible = pick.options.length===1 && pick.value==='Choose a registration' &&
    visible(document.querySelector('header')) && visible(document.getElementById('availability')) &&
    ['panes','activity','projection','recent','blockDetails','reads','blocksLink','projectionLink','readsLink']
      .every(id => !visible(document.getElementById(id))) &&
    document.getElementById('blockInfo').textContent==='No selection.';
  for (const id of ['database','sequence','count','status','revision','membershipRevision',
                    'membership','applied','freshness','observed','pause']) {
    const e=document.getElementById(id), r=e.getBoundingClientRect();
    d.rects[id]=[r.x,r.y,r.width,r.height];
    if(id!=='database' && id!=='pause') d[id]=e.textContent;
    if(['revision','applied','freshness','observed','pause'].includes(id)) continue;
    if(!e.checkVisibility({opacityProperty:true,visibilityProperty:true}) ||
       r.width<=0 || r.height<=0) d.visible=false;
    if(r.left < -1 || r.right>innerWidth+1 || e.scrollWidth>e.clientWidth+1 && e.clientWidth>0)
      d.unclipped=false;
  }
  // Only the pinned synthetic page may be released. Normalize its already
  // independently checked dynamic fields on a detached copy, never the page.
  const copy=document.body.cloneNode(true);
  for (const key of ["status", "count", "database", "membership", "freshness", "revision", "applied", "observed", "membershipRevision", "sequence"]) copy.querySelector('#'+key).textContent='@';
  d.synthetic=pick.options.length===1 && pick.value==='Choose a registration' &&
    !document.querySelector('iframe,frame,canvas,object,embed,video,audio,img,svg,input,textarea,[contenteditable]') &&
    copy.textContent.trim().replace(/\s+/g,' ')==="Skip to registration UDDL Ledger Dashboard @ Registrations@ Retained block copiesUnavailable Live peersUnavailable MCP calls / hourUnavailable OverviewDatabases BlocksProjection Read gateDiagnostics Physical registration @ @ Refresh Block activity Local publications Blocks published in the last minuteUnavailable Received \u00b7 blocks/sUnavailable Verified \u00b7 blocks/sUnavailable No current block observation. Projection @ Sample revision@ Applied events at sample@ Sample time@ Applied events/s \u00b7 60 sUnavailable Pending by age, authority and dependency unknown \u00b7 Categories may overlap Recent blocks Coverage unknown Filter All localRows SchemaAuthority Pause scrolling ObservedBlockOriginKindBlock stateProjection Block observations unavailable Selected blockNo selection. Read gate unknown Generation, checkpoint and last apply time unavailable Diagnostics Service state unknown Membership revision@ Delivery sequence@ Peer discoveryUnavailable Network transfersUnavailable MCP activityUnavailable AI telemetryUnavailable";
  return d;
})();

