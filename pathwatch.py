#!/usr/bin/env python3
"""pathwatch: hop-by-hop path monitor with a visual report.

  python3 pathwatch.py run HOST [--port 22]     # collect + keep report.html fresh
  python3 pathwatch.py report                   # regenerate report.html from the log

Every --trace-interval seconds it runs traceroute (per-hop IPs, loss, RTT).
Every --tcp-interval seconds it times a TCP connect to HOST:PORT (what SSH needs).
Open report.html in a browser; it auto-refreshes while `run` is going.
"""
import argparse, json, re, socket, subprocess, threading, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
LOG = HERE / "pathwatch.jsonl"
REPORT = HERE / "report.html"
TOKEN = re.compile(r"(\*)|(\d{1,3}(?:\.\d{1,3}){3})|(\d+(?:\.\d+)?) ms")
lock = threading.Lock()


def log(rec):
    rec["t"] = time.time()
    with lock, LOG.open("a") as f:
        f.write(json.dumps(rec) + "\n")


def parse_traceroute(out):
    hops = []
    for line in out.splitlines():
        m = re.match(r"\s*(\d+)\s+(.*)", line)
        if not m:
            continue
        ips, rtts, lost = [], [], 0
        for star, ip, rtt in TOKEN.findall(m.group(2)):
            if star:
                lost += 1
            elif ip:
                if ip not in ips:
                    ips.append(ip)
            elif rtt:
                rtts.append(float(rtt))
        hops.append({"n": int(m.group(1)), "ips": ips, "rtts": rtts, "lost": lost})
    return hops


def do_trace(host, dest_ip):
    try:
        out = subprocess.run(["traceroute", "-n", "-q", "3", "-w", "1", "-m", "25", host],
                             capture_output=True, text=True, timeout=120).stdout
    except subprocess.TimeoutExpired:
        out = ""
    hops = parse_traceroute(out)
    log({"type": "trace", "hops": hops, "reached": any(dest_ip in h["ips"] for h in hops)})


def do_tcp(host, port):
    t0 = time.time()
    try:
        with socket.create_connection((host, port), timeout=3):
            pass
        log({"type": "tcp", "ms": round((time.time() - t0) * 1000, 1), "err": None})
    except OSError as e:
        log({"type": "tcp", "ms": None, "err": str(e)})


def run(a):
    dest_ip = socket.gethostbyname(a.host)
    end = time.time() + a.duration if a.duration else None
    stop = threading.Event()

    def tcp_loop():
        while not stop.is_set():
            do_tcp(a.host, a.port)
            stop.wait(a.tcp_interval)

    threading.Thread(target=tcp_loop, daemon=True).start()
    print(f"watching {a.host} ({dest_ip}) tcp/{a.port}; open {REPORT}  (Ctrl-C to stop)")
    try:
        while not (end and time.time() >= end):
            do_trace(a.host, dest_ip)
            make_report(a.hours, a.host, a.port)
            stop.wait(a.trace_interval)
    except KeyboardInterrupt:
        pass
    stop.set()
    make_report(a.hours, a.host, a.port)


def make_report(hours, host="", port=""):
    meta = HERE / "pathwatch.meta.json"
    if host:
        meta.write_text(json.dumps({"host": host, "port": port}))
    elif meta.exists():
        m = json.loads(meta.read_text())
        host, port = m.get("host", ""), m.get("port", "")
    traces, tcp = [], []
    cutoff = time.time() - hours * 3600
    if LOG.exists():
        for line in LOG.read_text().splitlines():
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r["t"] < cutoff:
                continue
            (traces if r["type"] == "trace" else tcp).append(r)
    data = {"host": host, "port": port, "traces": traces[-1500:], "tcp": tcp[-20000:]}
    REPORT.write_text(HTML.replace("__DATA__", json.dumps(data)))
    print(f"report: {REPORT} ({len(traces)} traces, {len(tcp)} tcp probes)")


HTML = r"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta http-equiv="refresh" content="30">
<title>pathwatch</title>
<style>
body{font:14px/1.45 -apple-system,system-ui,sans-serif;margin:24px;color:#111}
h1{font-size:20px;margin:0 0 4px}h2{font-size:15px;margin:26px 0 6px}
.sub{color:#555;margin-bottom:14px}.stats{display:flex;gap:12px;flex-wrap:wrap}
.stat{border:1px solid #ddd;border-radius:8px;padding:8px 14px;min-width:120px}
.stat b{display:block;font-size:20px}.bad{color:#dc2626}
table{border-collapse:collapse;width:100%;max-width:1180px}td,th{padding:4px 8px;border-bottom:1px solid #eee;text-align:left}
th{color:#555;font-weight:600}canvas{display:block;max-width:100%}
.key span{display:inline-block;width:12px;height:12px;vertical-align:-2px;margin:0 4px 0 12px;border-radius:2px}
.path{position:relative;padding:6px 0 10px}
.path.flat{display:flex;flex-wrap:wrap;align-items:flex-start}
.row{display:flex;align-items:flex-start;margin-top:46px}.row:first-child{margin-top:0}
.unit{display:flex;align-items:flex-start;gap:6px;margin-right:6px;flex:none}
.pathlines{position:absolute;left:0;top:0;width:100%;height:100%;pointer-events:none;overflow:visible}
.pathlines path{fill:none;stroke:#9ca3af;stroke-width:1.5;stroke-linejoin:round}
.col{min-width:132px}.col h4{margin:0 0 4px;font-size:12px;color:#555;font-weight:600}
.node{border-radius:8px;padding:5px 8px;margin-bottom:6px;font-size:12px;border:1px solid;font-family:ui-monospace,monospace}
.node small{display:block;color:#555;font-family:-apple-system,system-ui,sans-serif}
.node.on{background:#dcfce7;border-color:#16a34a}.node.off{background:#fee2e2;border-color:#dc2626}
.node.warn{background:#fef3c7;border-color:#f59e0b}.node.none{background:#f3f4f6;border-color:#d1d5db;color:#6b7280}
.arrow{align-self:flex-start;color:#9ca3af;padding-top:22px}.flap{font-size:11px;color:#555}.flap.hot{color:#b45309;font-weight:600}
#tip{position:fixed;background:#111;color:#fff;padding:5px 8px;border-radius:5px;font-size:12px;pointer-events:none;display:none;white-space:pre}
.note{color:#555;font-size:13px;max-width:900px}
</style></head><body>
<h1>pathwatch</h1><div class="sub" id="sub"></div>
<div class="stats" id="stats"></div>
<h2>Live path <span class="key"><span style="background:#16a34a"></span>answering now
<span style="background:#dc2626"></span>alternate router, not answering now<span style="background:#f59e0b"></span>hop silent in latest trace</span></h2>
<div class="path" id="path"></div>
<p class="note">Each column is a hop; routers seen at that hop in the last 6 hours are stacked. Two boxes at one hop means traffic is
alternating between them (usually your ISP load-balancing). "Flapped" is when the active router at that hop last changed.</p>
<h2>Path timeline <span class="key"><span style="background:#16a34a"></span>responding
<span style="background:#f59e0b"></span>partial loss<span style="background:#dc2626"></span>no reply
<span style="background:#2563eb"></span>different router than usual (reroute)</span></h2>
<canvas id="hm"></canvas>
<p class="note">Each column is one traceroute, each row a hop. Blue means that hop answered from a different IP than
it normally does. Many routers rate-limit ICMP, so red/amber on a middle hop is only a real problem if the hops after it
(and the last row) are red too. Load-balanced paths can also show blue without anything being wrong.</p>
<h2>SSH port connect time</h2><canvas id="tcp"></canvas>
<h2>Route changes</h2><table id="ev"></table>
<h2>Per-hop summary</h2><table id="hops"></table>
<div id="tip"></div>
<script>
const D=__DATA__,T=D.traces,P=D.tcp;
const fmt=t=>new Date(t*1000).toLocaleString();
const $=id=>document.getElementById(id);
const maxHop=Math.max(1,...T.map(t=>t.hops.length));
const mode={};
for(let n=1;n<=maxHop;n++){const c={};T.forEach(t=>{const h=t.hops[n-1];if(h&&h.ips[0])c[h.ips[0]]=(c[h.ips[0]]||0)+1});
  const e=Object.entries(c).sort((a,b)=>b[1]-a[1]);mode[n]=e.length?e[0][0]:null;}
const last={},events=[];
T.forEach(t=>t.hops.forEach(h=>{const ip=h.ips[0];if(!ip)return;
  if(last[h.n]&&last[h.n]!==ip)events.push({t:t.t,n:h.n,from:last[h.n],to:ip});last[h.n]=ip;}));
const okP=P.filter(p=>p.ms!=null),failP=P.length-okP.length;
const ms=okP.map(p=>p.ms).sort((a,b)=>a-b),q=f=>ms.length?ms[Math.min(ms.length-1,Math.floor(ms.length*f))]:0;
// Many hosts/firewalls ignore traceroute at the last hop, so "traceroute didn't reach" alone is not an outage.
// Count a trace as down only if the SSH port also failed in the 15s around it (skip traces with no TCP data nearby).
const Ps=P.slice().sort((a,b)=>a.t-b.t);
function lowerBound(x){let lo=0,hi=Ps.length;while(lo<hi){const m=(lo+hi)>>1;Ps[m].t<x?lo=m+1:hi=m}return lo}
function hostDown(t){if(t.reached)return false;let i=lowerBound(t.t-15),n=0;
  for(;i<Ps.length&&Ps[i].t<=t.t+15;i++){n++;if(Ps[i].ms!=null)return false}return n>0}
const unreached=T.filter(hostDown).length;
$('sub').textContent=`${D.host}:${D.port} · ${T.length?fmt(T[0].t):'no data yet'} → ${T.length?fmt(T[T.length-1].t):''}`;
$('stats').innerHTML=[
 ['TCP probes',P.length],['TCP failures',failP,failP>0],['Median connect',q(.5).toFixed(0)+' ms'],
 ['p95 connect',q(.95).toFixed(0)+' ms'],['Traces',T.length],['Route changes',events.length,events.length>0],
 ['Host down (trace + SSH port)',unreached,unreached>0]
].map(([k,v,b])=>`<div class="stat">${k}<b class="${b?'bad':''}">${v}</b></div>`).join('');

function cell(h,n){if(!h)return'#e5e7eb';const s=h.rtts.length+h.lost;
  if(s&&h.lost===s)return'#dc2626';const ip=h.ips[0];
  if(ip&&mode[n]&&ip!==mode[n])return'#2563eb';if(h.lost>0)return'#f59e0b';return'#16a34a';}
const hm=$('hm'),L=170,W=1000,RH=20,dpr=window.devicePixelRatio||1;
hm.width=W*dpr;hm.height=(maxHop*RH+22)*dpr;hm.style.width=W+'px';hm.style.height=(maxHop*RH+22)+'px';
const g=hm.getContext('2d');g.scale(dpr,dpr);g.font='12px ui-monospace,monospace';
const cw=(W-L)/Math.max(1,T.length);
for(let n=1;n<=maxHop;n++){g.fillStyle='#333';g.fillText(String(n).padStart(2)+'  '+(mode[n]||'*'),0,(n-1)*RH+14);
  T.forEach((t,i)=>{g.fillStyle=cell(t.hops[n-1],n);g.fillRect(L+i*cw,(n-1)*RH+1,Math.ceil(cw),RH-2);});}
g.fillStyle='#555';if(T.length){g.fillText(fmt(T[0].t),L,maxHop*RH+16);g.textAlign='right';g.fillText(fmt(T[T.length-1].t),W,maxHop*RH+16);}
const tip=$('tip');
hm.onmousemove=e=>{const r=hm.getBoundingClientRect(),x=e.clientX-r.left-L,y=e.clientY-r.top;
  const i=Math.floor(x/cw),n=Math.floor(y/RH)+1,t=T[i],h=t&&t.hops[n-1];
  if(!h||x<0){tip.style.display='none';return}
  tip.textContent=`${fmt(t.t)}\nhop ${n}: ${h.ips.join(', ')||'no reply'}\n${h.rtts.map(v=>v+' ms').join('  ')}  lost ${h.lost}/${h.rtts.length+h.lost}`;
  tip.style.display='block';tip.style.left=e.clientX+12+'px';tip.style.top=e.clientY+12+'px';};
hm.onmouseleave=()=>tip.style.display='none';

const tc=$('tcp'),H=170;tc.width=W*dpr;tc.height=H*dpr;tc.style.width=W+'px';tc.style.height=H+'px';
const c=tc.getContext('2d');c.scale(dpr,dpr);c.font='12px ui-monospace,monospace';
if(P.length>1){const t0=P[0].t,t1=P[P.length-1].t||t0+1,top=Math.max(50,q(.99)*1.2),X=t=>L+(t-t0)/(t1-t0||1)*(W-L),Y=v=>H-24-Math.min(v,top)/top*(H-34);
  c.strokeStyle='#e5e7eb';c.fillStyle='#555';[0,.5,1].forEach(f=>{const y=Y(top*f);c.beginPath();c.moveTo(L,y);c.lineTo(W,y);c.stroke();c.fillText((top*f).toFixed(0)+' ms',0,y+4)});
  c.strokeStyle='#2563eb';c.beginPath();let pen=false;
  P.forEach(p=>{if(p.ms==null){pen=false;return}const x=X(p.t),y=Y(p.ms);pen?c.lineTo(x,y):c.moveTo(x,y);pen=true});c.stroke();
  c.strokeStyle='#dc2626';c.lineWidth=2;P.filter(p=>p.ms==null).forEach(p=>{c.beginPath();c.moveTo(X(p.t),10);c.lineTo(X(p.t),H-24);c.stroke()});
  c.fillStyle='#555';c.fillText(fmt(t0),L,H-6);c.textAlign='right';c.fillText(fmt(t1),W,H-6);}
const lastSeen={},flapAt={},flapCnt={};
T.forEach(t=>t.hops.forEach(h=>h.ips.forEach(ip=>{(lastSeen[h.n]=lastSeen[h.n]||{})[ip]=t.t})));
events.forEach(e=>{flapAt[e.n]=e.t;flapCnt[e.n]=(flapCnt[e.n]||0)+1});
const ago=s=>{s=Math.max(0,Math.round(s));const h=Math.floor(s/3600),m=Math.floor(s%3600/60),r=s%60;return h?`${h}h ${m}m`:m?`${m}m ${r}s`:`${r}s`};
// Pack the hop "units" into rows ourselves (indenting rows 2+) and draw a connector line from the end of
// each row to the start of the next, so a wrapped path still reads as one continuous chain.
function layoutPath(c){
  const IND=44,kids=Array.from(c.children),ws=kids.map(k=>k.offsetWidth+8),avail=c.clientWidth;
  const rows=[[]];let used=0;
  kids.forEach((k,i)=>{const lim=avail-(rows.length>1?IND:0);
    if(used+ws[i]>lim&&rows[rows.length-1].length){rows.push([]);used=0}
    rows[rows.length-1].push(k);used+=ws[i]});
  c.innerHTML='';c.className='path';
  const els=rows.map((r,i)=>{const d=document.createElement('div');d.className='row';if(i)d.style.marginLeft=IND+'px';
    r.forEach(k=>d.appendChild(k));c.appendChild(d);return d});
  if(els.length<2)return;
  const NS='http://www.w3.org/2000/svg',svg=document.createElementNS(NS,'svg'),cr=c.getBoundingClientRect();
  svg.setAttribute('class','pathlines');
  const rel=e=>{const r=e.getBoundingClientRect();return{l:r.left-cr.left,r:r.right-cr.left,t:r.top-cr.top,b:r.bottom-cr.top,m:(r.top+r.bottom)/2-cr.top}};
  for(let i=1;i<els.length;i++){
    const prev=els[i-1],cur=els[i],pa=prev.querySelector('.arrow'),ca=cur.querySelector('.arrow');
    const pr=rel(prev),cu=rel(cur),last=rel(prev.lastElementChild);
    const y1=pa?rel(pa).m:pr.t+34,y2=ca?rel(ca).m:cu.t+34,x2=ca?rel(ca).l:cu.l;
    const x1=last.r+2,xR=Math.min(x1+14,cr.width-2),ym=(pr.b+cu.t)/2,xL=IND/2;
    const p=document.createElementNS(NS,'path');
    p.setAttribute('d',`M${x1} ${y1} H${xR} V${ym} H${xL} V${y2} H${x2-1}`);svg.appendChild(p);}
  c.appendChild(svg);
}
function renderPath(){
  if(!T.length){$('path').textContent='No traces yet.';return}
  const now=Date.now()/1000,Lt=T[T.length-1];
  let html='<div class="unit"><div class="col"><h4>start</h4><div class="node none">this Mac</div></div></div>';
  let lastAns=0;for(let n=1;n<=maxHop;n++)if(Object.keys(lastSeen[n]||{}).length)lastAns=n;
  for(let n=1;n<=Math.min(maxHop,lastAns+1);n++){
    const h=Lt.hops[n-1],cur=h?h.ips:[];
    const known=Object.keys(lastSeen[n]||{}).filter(ip=>cur.includes(ip)||Lt.t-lastSeen[n][ip]<=21600)
      .sort((a,b)=>(cur.includes(b)-cur.includes(a))||(lastSeen[n][b]-lastSeen[n][a]));
    let nodes='';
    if(!known.length)nodes='<div class="node none">no reply<small>hop ignores traceroute</small></div>';
    const act=known.filter(ip=>cur.includes(ip)),alt=known.filter(ip=>!cur.includes(ip)),more=Math.max(0,alt.length-3);
    act.concat(alt.slice(0,3)).forEach(ip=>{const on=cur.includes(ip),cls=on?'on':(cur.length?'off':'warn');
      const sub=on?(h.rtts.length?(h.rtts.reduce((a,b)=>a+b)/h.rtts.length).toFixed(1)+' ms':'answering'):`last seen ${ago(now-lastSeen[n][ip])} ago`;
      nodes+=`<div class="node ${cls}">${ip}<small>${sub}</small></div>`});
    if(more)nodes+=`<div class="flap">+${more} more seen</div>`;
    const fl=flapCnt[n]?`<div class="flap ${now-flapAt[n]<600?'hot':''}">flapped ${ago(now-flapAt[n])} ago · ${flapCnt[n]}×</div>`:'<div class="flap">stable</div>';
    html+=`<div class="unit"><div class="arrow">→</div><div class="col"><h4>hop ${n}</h4>${nodes}${fl}</div></div>`;
  }
  if(maxHop>lastAns+1)html+=`<div class="unit"><div class="arrow">→</div><div class="col"><h4>hops ${lastAns+2}–${maxHop}</h4><div class="node none">no reply<small>silent, ignores traceroute</small></div></div></div>`;
  if(!Lt.hops.some(h=>h.ips.includes(D.host))){const lp=Ps[Ps.length-1],up=lp&&lp.ms!=null;
    html+=`<div class="unit"><div class="arrow">→</div><div class="col"><h4>destination</h4><div class="node ${lp?(up?'on':'off'):'none'}">${D.host}<small>${lp?(up?'SSH port '+lp.ms+' ms':'SSH port not answering'):'no TCP data'}</small></div></div></div>`}
  const pc=$('path');pc.className='path flat';pc.innerHTML=html;layoutPath(pc);
}
renderPath();setInterval(renderPath,1000);window.addEventListener('resize',renderPath);
$('ev').innerHTML=events.length?'<tr><th>Time</th><th>Hop</th><th>Was</th><th>Now</th></tr>'+events.slice(-50).reverse()
 .map(e=>`<tr><td>${fmt(e.t)}</td><td>${e.n}</td><td>${e.from}</td><td>${e.to}</td></tr>`).join(''):'<tr><td>None observed.</td></tr>';
let rows='<tr><th>Hop</th><th>Usual router</th><th>Loss</th><th>Avg RTT</th><th>Max RTT</th></tr>';
for(let n=1;n<=maxHop;n++){let s=0,l=0,r=[];T.forEach(t=>{const h=t.hops[n-1];if(h){s+=h.rtts.length+h.lost;l+=h.lost;r.push(...h.rtts)}});
  rows+=`<tr><td>${n}</td><td>${mode[n]||'*'}</td><td>${s?(100*l/s).toFixed(0):0}%</td><td>${r.length?(r.reduce((a,b)=>a+b)/r.length).toFixed(1):'-'} ms</td><td>${r.length?Math.max(...r).toFixed(1):'-'} ms</td></tr>`}
$('hops').innerHTML=rows;
</script></body></html>
"""

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("host")
    r.add_argument("--port", type=int, default=22)
    r.add_argument("--trace-interval", type=float, default=30)
    r.add_argument("--tcp-interval", type=float, default=5)
    r.add_argument("--hours", type=float, default=24, help="history shown in the report")
    r.add_argument("--duration", type=float, default=0, help="stop after N seconds (0 = until Ctrl-C)")
    p = sub.add_parser("report")
    p.add_argument("--hours", type=float, default=24)
    args = ap.parse_args()
    run(args) if args.cmd == "run" else make_report(args.hours)
