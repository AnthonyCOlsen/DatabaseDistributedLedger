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
  return (sequence,rows)=>{
    const snapshot={activation,hostRun,feed,sequence,historyGap:false,membershipRevision:sequence,
      membershipObservedAt:'2026-12-28T00:00:00+00:00',rows};
    const accepted=channel.receive(JSON.stringify({activation,subscription,key,sequence,
      baseline,historyGap:false,snapshot}));
    baseline=false;
    return accepted;
  };
}
const list=get('database');
const first=stream(null,page.begin(),4);
const name='<img src=x onerror=bad()>';
assert(first('1',[row('north',name)]));
assert.equal(list.children[1].textContent,name);
list.selectedIndex=1;
list.change();
assert.equal(chosen.key,'north');
const selected=stream(chosen.key,chosen.bind,5);
assert(selected('2',[row('south','South/'+name),row('north','North/'+name)]));
assert.equal(list.selectedIndex,2);
assert.equal(list.children[2].textContent,'North/'+name);
assert(selected('3',[row('north',name)]));
assert.equal(list.selectedIndex,1);
assert.equal(selected('4',[row('replacement',name)]),false);
assert.equal(list.disabled,true);
assert.equal(selected('5',[row('north',name)]),false);

// A real filename may match the prompt or any of its alternatives.
const prompt='Choose a registration';
const catalog=stream(null,page.begin(),6);
assert(catalog('6',[row('unrelated','North')]));
assert.equal(list.children[0].textContent,prompt);
const occupied=Array.from({length:64},(_,i)=>row('id'+i,i ? prompt+' (prompt '+i+')' : prompt));
assert(catalog('7',occupied));
assert.equal(list.children[0].textContent,prompt+' (prompt 64)');
assert.deepEqual(list.children.slice(1).map(o=>o.textContent),occupied.map(r=>r.label));
list.selectedIndex=1;
list.change();
assert.equal(chosen.key,'id0');
const keep=stream(chosen.key,chosen.bind,7);
assert(keep('8',[row('sibling','South/'+prompt),row('id0','North/'+prompt)]));
assert.equal(list.children[0].textContent,prompt);
assert.equal(list.selectedIndex,2);
assert(keep('9',[row('id0',prompt)]));
assert.equal(list.children[0].textContent,prompt+' (prompt 1)');
assert.equal(list.children[1].textContent,prompt);
assert.equal(list.selectedIndex,1);
assert.equal(keep('10',[row('replacement',prompt)]),false);
assert.equal(list.disabled,true);
