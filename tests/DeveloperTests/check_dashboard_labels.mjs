// In-memory handoff through the shipped browser receiver. No host or network.
import assert from 'node:assert/strict';
import {receiver} from '../../src/UDDL.DashboardHost/Assets/receiver.mjs';

const nodes = new Map();
const node = () => ({
  dataset:{}, value:'all', setAttribute(){}, contains:()=>false, querySelectorAll:()=>[],
  addEventListener(name, fn){this[name]=fn;}, append(){},
  replaceChildren(...items){this.children=items;},
  set innerHTML(value){assert.fail('Labels must remain text');}
});
function get(id) {
  if (!nodes.has(id)) nodes.set(id,node());
  return nodes.get(id);
}
let chosen;
const page=receiver({getElementById:get,createElement:node},fn=>fn(),(key,bind)=>{chosen={key,bind};});
const uuid=n=>'00000000-0000-0000-0000-'+String(n).padStart(12,'0');
const activation=uuid(1),hostRun=uuid(2),feed=uuid(3);
const row=(key,label)=>({key,label,freshness:'unknown',historicalApplied:null,
  observedUtcMs:null,sampleRevision:null,activity:null});
function stream(key,bind,id) {
  const subscription=uuid(id);
  const channel=bind({activation,hostRun,feed,subscription});
  let baseline=true;
  return (sequence,rows,registeredPath)=>{
    const snapshot={activation,hostRun,feed,sequence,historyGap:false,membershipRevision:sequence,
      membershipObservedAt:'2026-12-28T00:00:00+00:00',rows,registeredPath};
    const accepted=channel.receive(JSON.stringify({activation,subscription,key,sequence,
      baseline,historyGap:false,snapshot}));
    baseline=false;
    return accepted;
  };
}
const prompt='Choose a registration';
const list=get('database');
function scoped(hidden) {
  for (const id of ['panes','recent','reads','blocksLink','projectionLink','readsLink'])
    assert.equal(get(id).hidden,hidden);
  if (hidden) {
    assert.equal(get('registeredPath').textContent,'');
    assert.equal(get('databaseLocation').hidden,true);
  }
  assert.notEqual(get('availability').hidden,true);
}
// The empty catalog status is distinct from the selector's only prompt.
const empty = stream(null,page.begin(),9);
assert(empty('1',[]));
scoped(true);
assert.equal(list.disabled,true);
assert.equal(list.children.length,1);
assert.equal(list.children[0].textContent,prompt);
assert.equal(get('status').textContent,'No registrations observed');
assert.equal(get('count').textContent,'0');

const first=stream(null,page.begin(),4);
const name='<img src=x onerror=bad()>';
assert(first('2',[row('north',name)]));
scoped(true);
assert.equal(list.children[0].textContent,'Choose a registration');
assert.equal(list.children[1].textContent,name);
list.selectedIndex=1;
list.change();
assert.equal(chosen.key,'north');
const selected=stream(chosen.key,chosen.bind,5);
const path='/private/North/'+name+'.DLDB';
assert(selected('3',[row('south','South/'+name),row('north','North/'+name)],path));
assert.equal(get('registeredPath').textContent,path);
assert.equal(get('databaseLocation').hidden,false);
scoped(false);
assert.equal(list.selectedIndex,2);
assert.equal(list.children[2].textContent,'North/'+name);
assert(selected('4',[row('north',name)],path));
assert.equal(get('registeredPath').textContent,path);
assert.equal(list.selectedIndex,1);
assert.equal(selected('5',[row('replacement',name)],path),false);
scoped(true);
assert.equal(list.disabled,true);
assert.equal(selected('6',[row('north',name)],path),false);
scoped(true);

// A real filename may match the prompt or any of its alternatives.
const catalog=stream(null,page.begin(),6);
assert(catalog('7',[row('unrelated','North')]));
assert.equal(list.children[0].textContent,prompt);
const occupied=Array.from({length:64},(_,i)=>row('id'+i,i ? prompt+' (prompt '+i+')' : prompt));
assert(catalog('8',occupied));
assert.equal(list.children[0].textContent,prompt+' (prompt 64)');
assert.deepEqual(list.children.slice(1).map(o=>o.textContent),occupied.map(r=>r.label));
list.selectedIndex=1;
list.change();
assert.equal(chosen.key,'id0');
const keep=stream(chosen.key,chosen.bind,7);
assert(keep('9',[row('sibling','South/'+prompt),row('id0','North/'+prompt)]));
assert.equal(list.children[0].textContent,prompt);
assert.equal(list.selectedIndex,2);
assert(keep('10',[row('id0',prompt)]));
assert.equal(list.children[0].textContent,prompt+' (prompt 1)');
assert.equal(list.children[1].textContent,prompt);
assert.equal(list.selectedIndex,1);
assert.equal(keep('11',[row('replacement',prompt)]),false);
assert.equal(list.disabled,true);

// Switch before the next delivery. Even a late update with a valid old key must be ignored.
const pair=[row('north','North/ABC'),row('south','South/ABC')];
assert(stream(null,page.begin(),10)('12',pair));
list.selectedIndex=1;
list.change();
const north=stream(chosen.key,chosen.bind,11);
assert(north('13',pair,'/private/North/ABC.DLDB'));
list.selectedIndex=2;
list.change();
scoped(true);
const south=stream(chosen.key,chosen.bind,12);
assert(south('14',pair,'/private/South/ABC.DLDB'));
assert.equal(north('15',pair,'/private/North/ABC.DLDB'),false);
assert.equal(get('registeredPath').textContent,'/private/South/ABC.DLDB');
list.selectedIndex=0;
list.change();
scoped(true);
assert.equal(south('16',pair,'/private/South/ABC.DLDB'),false);
scoped(true);
