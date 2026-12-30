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
  return d;
})();

