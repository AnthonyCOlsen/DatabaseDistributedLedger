// In-memory handoff through the shipped browser receiver. No host or network.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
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
const writes=[];
const clipboard={writeText(value){writes.push(value);}};
const defaultView={navigator:{clipboard}};
const page=receiver({getElementById:get,createElement:node,defaultView},fn=>fn(),(key,bind)=>{chosen={key,bind};});
const uuid=n=>'00000000-0000-0000-0000-'+String(n).padStart(12,'0');
const activation=uuid(1),hostRun=uuid(2),feed=uuid(3);
const row=(key,label)=>({key,label,freshness:'unknown',historicalApplied:null,
  observedUtcMs:null,sampleRevision:null,activity:null});
function stream(key,bind,id) {
  const subscription=uuid(id);
  const channel=bind({activation,hostRun,feed,subscription});
  let baseline=true;
  return (sequence,rows,registeredPath,telemetry)=>{
    const snapshot={activation,hostRun,feed,sequence,historyGap:false,membershipRevision:sequence,
      membershipObservedAt:'2026-12-28T00:00:00+00:00',rows,registeredPath};
    const accepted=channel.receive(JSON.stringify({activation,subscription,key,sequence,
      baseline,historyGap:false,snapshot,telemetry}));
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

// The native button is keyboard accessible and shares the path's hidden container.
const html=readFileSync(new URL('../../src/UDDL.DashboardHost/Assets/index.html',import.meta.url),'utf8');
assert.match(html,/<div id="databaseLocation" hidden>\s*<div>Database path <bdi id="registeredPath"><\/bdi><\/div>\s*<button type="button" id="copyPath" aria-label="Copy database path"/);
assert.match(html,/<span id="copyStatus" role="status"><\/span>/);
const copy=get('copyPath'), status=get('copyStatus');
const exact='C:\\North & East\\'+'長い名前 '.repeat(18)+'ABC.DLDB';
assert(stream(null,page.begin(),13)('17',pair,exact));
await copy.click();
list.selectedIndex=1;
list.change();
const a=stream(chosen.key,chosen.bind,14);
assert(a('18',pair,''));
await copy.click();
assert(a('19',pair,exact));
assert.deepEqual(writes,[]);
await copy.click();
assert(a('20',pair,exact));
assert.equal(status.textContent,'Copied');
assert.deepEqual(writes,[exact]);

// A pending write captures the displayed value immediately. Late feedback cannot
// follow the selection, even if another database is already visible.
let finish;
clipboard.writeText=value=>new Promise(resolve=>{writes.push(value);finish=resolve;});
const pending=copy.click();
assert.deepEqual(writes,[exact,exact]);
assert(a('21',pair,'C:\\North\\Moved.DLDB'));
assert.equal(status.textContent,'');
list.selectedIndex=2;
list.change();
await copy.click();
const b=stream(chosen.key,chosen.bind,15);
const next='/private/South/ABC.DLDB';
assert(b('22',pair,next));
clipboard.writeText=async value=>{writes.push(value);throw new Error('Denied');};
await copy.click();
finish();
await pending;
assert.equal(status.textContent,'Copy failed');
defaultView.navigator.clipboard=undefined;
await copy.click();
assert.equal(status.textContent,'Copy failed');
assert.equal(b('23',[pair[0]],next),false);
scoped(true);
assert.equal(status.textContent,'');
await copy.click();
assert.deepEqual(writes,[exact,exact,next]);

// Reports follow the same subscription as the path, including gaps and late frames.
const full={state:'available',partial:false,known_drops:0};
const machine={query:full,agent:full,query_outcomes:{success:1},query_duration_ms:5,
  response_count:1,response_usage:{input:9,cached_input:4,output:1,total:10},turn_count:1,turn_usage:{total:10}};
const selectedReport={query:full,query_outcomes:{success:0},query_duration_ms:0,
  agent:{...full,partial:true},response_count:null};
const reports={machine,selected:selectedReport};
const all=stream(null,page.begin(),16);
assert(all('24',pair,undefined,reports));
assert.equal(get('queryCount').textContent,'1');
assert.match(get('machineResponses').textContent,/10 tokens .*9 input .*4 cached/);
assert.match(get('machineTurns').textContent,/10 tokens/);
assert.equal(get('registrationReport').hidden,true);
const northReports=stream(pair[0].key,page.begin(pair[0].key),17);
assert(northReports('25',pair,path,reports));
assert.equal(get('registrationReport').hidden,false);
assert.match(get('selectedQueries').textContent,/^0 calls .*0 ms total/);
assert.match(get('selectedResponses').textContent,/Unknown tokens .*partial/);
const southReports=stream(pair[1].key,page.begin(pair[1].key),18);
assert.equal(get('registrationReport').hidden,true);
assert.equal(get('selectedQueries').textContent,'Unavailable');
assert.equal(northReports('26',pair,path,reports),false);
for (const [seq,state] of [['26','disabled'],['27','unsupported'],['28','unavailable'],['29','stale']]) {
  const source={state,partial:true,known_drops:2};
  assert(southReports(seq,pair,next,{machine,selected:{agent:source,query:source}}));
  assert(get('selectedResponses').textContent.includes(state + ' · partial · known drops 2'));
}
assert(southReports('30',pair,next));
assert.equal(get('machineResponses').textContent,'Unavailable');
assert.equal(get('selectedResponses').textContent,'Unavailable');
assert(southReports('31',pair,next,reports));
assert.equal(southReports('33',pair,next,reports),false);
assert.equal(get('registrationReport').hidden,true);
assert.equal(get('queryCount').textContent,'Unavailable');
console.log('PASS scoped reports, late delivery, loss, unavailable and gap clearing');
