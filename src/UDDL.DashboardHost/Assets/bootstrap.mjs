// Validate response identity and enforce monotonic deadlines supplied by the page.
import {target,assembler} from './wire.mjs';
const fields=['Dashboard-Activation','Dashboard-Host-Run','Dashboard-Feed','Dashboard-Subscription'];
const guid=/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
function tuple(headers) {
  const map=new Map();
  for (const [name,value] of headers) {
    const lower=name.toLowerCase();
    if (!lower.startsWith('dashboard-')) continue;
    if (map.has(lower) || typeof value!=='string' || value.length!==36 ||
        !guid.test(value) || !/[1-9a-f]/.test(value)) throw new Error();
    map.set(lower,value);
  }
  const values=fields.map(f=>map.get(f.toLowerCase()));
  if (map.size!==4 || values.some(x=>!x)) throw new Error();
  const [activation,hostRun,feed,subscription]=values;
  return {activation,hostRun,feed,subscription};
}

// Exact compact envelope produced by DashboardRoutes. The final member is
// the borrowed snapshot. Do not estimate its size by reserializing JSON.
function fits(raw) {
  const marker=',"snapshot":';
  const offset=raw.indexOf(marker);
  if (offset<0 || offset>4096 || raw[offset+marker.length]!=='{' || !raw.endsWith('}}')) return false;
  return new TextEncoder().encode(raw.slice(offset+marker.length,-1)).length<=520192;
}

export function attempt({origin,route,key,bind,current,expire,progress,expired}) {
  const events=route==='/events';
  const path=target(route,key);
  let done=false, channel=null, parser=null, previous=null;
  function fail(){
    if (!done && current()) {done=true;expire();}
    return false;
  }
  function eligible(){return !done && current() && (!expired() || fail());}
  function receive(raw){
    if (!eligible() || !fits(raw) || !channel.receive(raw)) return fail();
    if (previous!==raw) {previous=raw;progress();}
    if (!events) done=true;
    return true;
  }
  function headers(response){
    if (!eligible()) return false;
    if (channel || response.status!==200 || response.redirected!==false ||
        response.url!==origin+path || response.type!==(events?'text/event-stream':'application/json') ||
        response.cacheControl!=='no-store') return fail();
    try { channel=bind(tuple(response.headers)); } catch {return fail();}
    if (!channel) {done=true;return false;}
    if (events) parser=assembler({receive,gap:fail});
    return true;
  }
  function bytes(chunk){
    if (!eligible()) return false;
    if (!channel || !(chunk instanceof Uint8Array)) return fail();
    if (events) return parser.push(chunk);
    // One complete, already capped snapshot body from the caller.
    if (chunk.length>524288) return fail();
    try {return receive(new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(chunk));}
    catch {return fail();}
  }
  return {headers,bytes,end:fail,check:eligible};
}
