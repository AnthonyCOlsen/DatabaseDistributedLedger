// In-memory SSE and receiver controls. No browser, clock, fetch or external packages.
import assert from 'node:assert/strict';
import {receiver} from '../../src/UDDL.DashboardHost/Assets/receiver.mjs';
import {attempt} from '../../src/UDDL.DashboardHost/Assets/bootstrap.mjs';
import {target} from '../../src/UDDL.DashboardHost/Assets/wire.mjs';

const uuid = n => '00000000-0000-0000-0000-' + String(n).padStart(12,'0');
const activation = uuid(1), hostRun = uuid(2), feed = uuid(3);
const block = n => ({position:String(n), reference:'01234567..89abcdef', kind:1, bytes:240,
  signedUtcMs:'1', validatedUtcMs:'2', durableUtcMs:'3'});
const windowOf = (evicted = 0n, size = 16) => ({
  worker:'1', gap:false, capturedUtcMs:'4', evicted:String(evicted), seconds:['0'],
  recent:Array.from({length:size}, (_,i) => block(evicted+BigInt(i+1)))
});
const row = (activity, key='north') => ({key,label:key,freshness:'unknown',
  historicalApplied:null,sampleRevision:null,observedUtcMs:null,activity});

function fixture(loadDetail) {
  const nodes = new Map(), paints = [];
  const node = () => ({dataset:{},value:'all',addEventListener(name,fn){this[name]=fn;},setAttribute(){},
    contains(item){return !!item && this.children?.some(x=>x===item || x.contains(item));},
    querySelectorAll:()=>[], append(x){(this.children??=[]).push(x);}, replaceChildren(...xs){this.children=xs;}});
  function get(id) {
    if (!nodes.has(id)) nodes.set(id,node());
    return nodes.get(id);
  }
  const page = receiver({getElementById:get,createElement:node}, f=>paints.push(f), assert.fail, loadDetail);
  const paint = () => { while (paints.length) paints.shift()(); };
  let seq = 0, expired = 0;
  function stream(key) {
    const subscription = uuid(seq+4), origin = 'local', route = '/events';
    const channel = attempt({origin,route,key,bind:page.begin(key),current:()=>true,
      expired:()=>false,expire:()=>expired++,progress(){}});
    assert.equal(channel.headers({status:200,redirected:false,url:origin+target(route,key),
      type:'text/event-stream',cacheControl:'no-store',headers:[
        ['Dashboard-Activation',activation],['Dashboard-Host-Run',hostRun],
        ['Dashboard-Feed',feed],['Dashboard-Subscription',subscription]]}),true);
    let baseline = true;
    return (rows, historyGap = false) => {
      const sequence = String(++seq);
      const snapshot = {activation,hostRun,feed,sequence,historyGap:false,membershipRevision:'1',
        membershipObservedAt:'2026-12-28T00:00:00+00:00',rows};
      const frame = {activation,subscription,key,sequence,baseline,historyGap,snapshot};
      baseline = false;
      return channel.bytes(new TextEncoder().encode('data: '+JSON.stringify(frame)+'\n\n'));
    };
  }
  assert.equal(stream(null)([row(null)]),true);
  paint();
  const send = stream('north');
  function refuse(rows) {
    assert.equal(send(rows),false);
    paint();
    assert.equal(expired,1);
    assert.equal(get('status').textContent,'Stale · Browser delivery gap · Fresh snapshot required');
    assert.equal(get('coverage').textContent,'Coverage unknown');
    assert.equal(get('created').textContent,'Unavailable');
    assert.equal(send([row(windowOf())]),false);
  }
  return {send,refuse,paint,page,get,stream,text:id=>get(id).textContent};
}

// The older browser sample has no block observation. The field is still mandatory.
const sample = {key:'north',label:'Observed',freshness:'unknown',sampleRevision:null,
  observedUtcMs:null,historicalApplied:null,activity:null};
const unknown = fixture();
assert.equal(unknown.send([sample]),true);
unknown.paint();
assert.equal(unknown.text('coverage'),'Coverage unknown');
assert.equal(unknown.text('created'),'Unavailable');
const missing = {...sample};
delete missing.activity;
unknown.refuse([missing]);

// The count is independent of the 16 displayed rows, even when paused.
const minute = fixture();
function measured(seconds, value) {
  assert(minute.send([row({...windowOf(5n),seconds})]));
  minute.paint();
  assert.equal(minute.text('created'),value);
}
measured(Array(59).fill('0'),'Warming up');
minute.page.pauseScrolling(true);
measured(['21',...Array(59).fill('0')],'21');
measured([...Array(53).fill('0'),...Array(7).fill('1')],'7');
measured(Array(60).fill('0'),'0');
assert(minute.send([row(null)]));
minute.paint();
assert.equal(minute.text('created'),'Unavailable');

// Delivery continuity, worker coverage and bounded retention are independent.
for (const delivery of [false,true]) for (const gap of [false,true]) for (const evicted of [0n,1n]) {
  const f = fixture();
  assert.equal(f.send([row({...windowOf(evicted),gap})],delivery),true);
  f.paint();
  for (const paused of [false,true]) {
    if (paused) f.page.pauseScrolling(true);
    assert.equal(f.text('status'),'Membership snapshot' + (delivery ? ' · Browser delivery gap' : ''));
    assert.equal(f.text('coverage'),(gap ? 'Worker observation gap · ' : '') +
      evicted + ' evicted from recent window · ' + (paused ? 'Table paused' : '16 recent local publications'));
  }
}

const max = 9223372036854775807n;
const wide = {...windowOf(max-16n),seconds:[String(max)]};
const rows = Array.from({length:64},(_,i)=>row(wide,i?'r'+i:'north'));
const bounded = fixture();
assert.equal(bounded.send(rows),true);
bounded.refuse([...rows,row(wide,'extra')]);
for (const invalid of [
  {...wide,seconds:[String(max),'1']}, {...wide,seconds:[String(max),String(max)]},
  {...windowOf(0n,0),seconds:['1']}, {...windowOf(0n,1),seconds:['1','1']}
]) fixture().refuse([row(invalid)]);

const moving = fixture();
for (const a of [windowOf(), windowOf(), windowOf(1n), null, windowOf(2n),
                 {...windowOf(0n,1),worker:'2',gap:true}])
  assert.equal(moving.send([row(a)]),true);
moving.paint();
for (const change of [{reference:'11111111..22222222'}, {kind:2}, {bytes:241},
                      {signedUtcMs:'0'}, {validatedUtcMs:'1'}, {durableUtcMs:'4'}]) {
  for (const skip of [0n,1n]) {
    const f = fixture();
    assert.equal(f.send([row(windowOf())]),true);
    if (!skip) { f.paint(); f.page.pauseScrolling(true); }
    const altered = windowOf(skip);
    Object.assign(altered.recent[6],change);
    f.refuse([row(altered)]);
  }
}
// A paused table must not retain expired detail, even if the old reply arrives late.
let resolve;
const inspected = fixture((key, worker, position) => new Promise(done => {
  resolve = detail => done({key, activation, snapshot:{hostRun,feed,worker,position,detail}});
}));
assert(inspected.send([row(windowOf())]));
inspected.paint();
const select = () => inspected.get('blocks').children[0].children[1].children[0].click();
select();
resolve('TEXT "<tag>" [Truncated]');
await new Promise(done => setImmediate(done));
assert.match(inspected.text('blockInfo'), /TEXT "<tag>" \[Truncated\]/);
select();
assert.match(inspected.text('blockInfo'), /Unavailable/);
inspected.page.pauseScrolling(true);
assert(inspected.send([row(windowOf(16n))]));
inspected.paint();
resolve('expired');
await new Promise(done => setImmediate(done));
assert.equal(inspected.text('blockInfo'),'No selection.');
assert.equal(inspected.get('blockDetails').open,false);

for (const lost of [true,false]) {
  const view = fixture(async (key,worker,position) =>
    ({key,activation,snapshot:{hostRun,feed,worker,position,detail:'prior row'}}));
  const south = row(windowOf(),'south');
  assert(view.send([row(windowOf()),south]));
  view.paint();
  view.get('blocks').children[0].children[1].children[0].click();
  await new Promise(done => setImmediate(done));
  assert.match(view.text('blockInfo'),/prior row/);
  if (lost) assert.equal(view.send([south]),false);
  else assert(view.stream('south')([south]));
  view.paint();
  assert.equal(view.text('blockInfo'),'No selection.');
  assert.equal(view.get('blockDetails').open,false);
  assert.equal(view.get('recent').hidden,lost);
}

const observed = fixture();
const projection = {state:'ready',reason:null,availability:'available',generation:uuid(8),
  checkpoint:uuid(9),age:'0',authority:'2',dependency:null};
const ready = {...row(null),freshness:'historical',sampleRevision:'1',observedUtcMs:'42',
  historicalApplied:'6',projection};
assert(observed.send([ready]));
observed.paint();
assert.equal(observed.text('gate'),'Read gate at sample: open');
assert.match(observed.text('pending'),/Age 0, authority 2, dependency Unavailable/);
assert(observed.text('progress').includes(uuid(8)) && observed.text('progress').includes(uuid(9)));
assert(observed.send([{...ready,freshness:'invalidated'}]));
observed.paint();
assert.match(observed.text('gate'),/stale sample/);
assert.match(observed.text('pending'),/stale sample/);
const blocked = {...ready,sampleRevision:'2',historicalApplied:null,projection:{...projection,
  state:'rebuilding',reason:'REPLAY_IN_PROGRESS',generation:null,checkpoint:null,age:null,dependency:'3'}};
assert(observed.send([blocked]));
observed.paint();
assert.match(observed.text('gate'),/blocked \(REPLAY_IN_PROGRESS\)/);
assert.match(observed.text('progress'),/Generation Unavailable .* Checkpoint Unavailable/);
assert.match(observed.text('pending'),/Age Unavailable, authority 2, dependency 3/);
assert.equal(observed.text('applied'),'Unknown');
assert.equal(observed.send([]),false);
observed.paint();
assert.equal(observed.text('gate'),'Read gate unknown');
assert.equal(observed.get('reads').hidden,true);
assert(!observed.text('pending').includes('dependency 3'));

// Block position stays fixed as evidence changes. A paused table must shed stale effects too.
const effects = fixture();
const effectFrame = (revision, effect, freshness = 'historical') => ({...ready,
  sampleRevision:String(revision), freshness, activity:{...windowOf(0n,1),
    recent:[effect ? {...block(1),effect} : block(1)]}});
const effectCell = () => effects.get('blocks').children[0].children[5].textContent;
assert(effects.send([effectFrame(1,'pending')]));
effects.paint();
effects.get('blocks').children[0].children[1].children[0].click();
assert.equal(effectCell(),'Pending (at sample)');
assert(effects.send([effectFrame(2,'applied')]));
effects.paint();
assert.equal(effectCell(),'Applied (at sample)');
assert(effects.text('blockInfo').includes('Projection applied (at sample)'));
effects.page.pauseScrolling(true);
assert(effects.send([effectFrame(2,null,'invalidated')]));
effects.paint();
assert.equal(effectCell(),'Unknown');
assert(effects.text('blockInfo').includes('Projection unknown'));
assert(effects.send([effectFrame(3,'omitted')]));
effects.paint();
assert.equal(effectCell(),'Omitted (at sample)');
effects.refuse([effectFrame(4,'applied','invalidated')]);

const delayed = fixture();
assert.equal(delayed.send([row(windowOf())]),true);
assert.equal(delayed.send([row(null)]),true);
const conflict = windowOf();
conflict.recent[15].bytes++;
delayed.refuse([row(conflict)]);
