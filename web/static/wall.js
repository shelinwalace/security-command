"use strict";
const THEMES={
  neon: {CPU:"#22e5ff",RAM:"#3d8bff",ZFS:"#ffe14d",PUR:"#b07bff",ORA:"#ff9f1c",OK:"#3dff8f",BAD:"#ff4d5e",OFF:"#56606b",RING:"#2aa8ff",
         TRACK:"#16202b",LINE:"#1d2a36",TEXT:"#f2fbff",MUTED:"#a9c1d4",BG:"#000000",GRID:"#0a1017",CORE:"#1f7fe0"},
  amber:{CPU:"#ffc23a",RAM:"#4dffe0",ZFS:"#ffe45c",PUR:"#4dffe0",ORA:"#ffc23a",OK:"#4dffe0",BAD:"#ff5a4a",OFF:"#6e6450",RING:"#ffc23a",
         TRACK:"#2a2210",LINE:"#3d3218",TEXT:"#fff4d6",MUTED:"#c9ad7c",BG:"#070604",GRID:"#211a0d",CORE:"#ffc23a"}};
let C=THEMES.neon;
/* reactor palettes: config.json "reactor_theme" */
const REACTORS={
  stark:  {CPU:"#e8f6ff",RAM:"#ff3b30",ZFS:"#ffc531",ACC:"#ff3b30",OK:"#9fe8ff",RING:"#7fd8ff",CORE:"#3fb4ff",HI:"#ff3b30",MID:"#ffc531",LO:"#cfeeff"},
  arc:    {CPU:"#22e5ff",RAM:"#3d8bff",ZFS:"#ffe14d",ACC:"#ff9f1c",OK:"#3dff8f",RING:"#2aa8ff",CORE:"#1f7fe0",HI:"#ff9f1c",MID:"#3d8bff",LO:"#22e5ff"},
  inferno:{CPU:"#ffb020",RAM:"#ff4d1a",ZFS:"#ffe14d",ACC:"#ff2a00",OK:"#ffd27a",RING:"#ff7a1a",CORE:"#d94a00",HI:"#ff2a00",MID:"#ffb020",LO:"#ffd27a"}};
let RC=REACTORS.stark;
const F="Bahnschrift, 'DejaVu Sans Condensed', sans-serif", NS="http://www.w3.org/2000/svg", S=document.getElementById("s");

function defs(){return`<defs>
<filter id="glow" x="-100%" y="-100%" width="300%" height="300%"><feGaussianBlur stdDeviation="4" result="b"/><feComponentTransfer in="b" result="b"><feFuncA type="linear" slope="1.7"/></feComponentTransfer><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
<filter id="glow2" x="-300%" y="-300%" width="700%" height="700%"><feGaussianBlur stdDeviation="12" result="b"/><feComponentTransfer in="b" result="b"><feFuncA type="linear" slope="1.9"/></feComponentTransfer><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
<radialGradient id="core"><stop offset="0" stop-color="${RC.CORE}" stop-opacity=".55"/><stop offset=".55" stop-color="${RC.CORE}" stop-opacity=".10"/><stop offset="1" stop-color="${C.CORE}" stop-opacity="0"/></radialGradient>
<radialGradient id="coreBad"><stop offset="0" stop-color="${C.BAD}" stop-opacity=".6"/><stop offset=".55" stop-color="${C.BAD}" stop-opacity=".1"/><stop offset="1" stop-color="${C.BAD}" stop-opacity="0"/></radialGradient>
<linearGradient id="fCPU" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${C.CPU}" stop-opacity=".4"/><stop offset="1" stop-color="${C.CPU}" stop-opacity="0"/></linearGradient>
<linearGradient id="fRAM" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${C.RAM}" stop-opacity=".4"/><stop offset="1" stop-color="${C.RAM}" stop-opacity="0"/></linearGradient>
<linearGradient id="therm" x1="0" y1="1" x2="0" y2="0"><stop offset="0" stop-color="${C.OK}"/><stop offset=".4" stop-color="${C.CPU}"/><stop offset=".7" stop-color="${C.ZFS}"/><stop offset="1" stop-color="${C.BAD}"/></linearGradient>
<pattern id="grid" width="24" height="24" patternUnits="userSpaceOnUse"><path d="M24 0H0V24" fill="none" stroke="${C.GRID}"/></pattern>
<linearGradient id="sweep" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="${RC.LO}" stop-opacity="0"/><stop offset="1" stop-color="${RC.LO}" stop-opacity=".35"/></linearGradient>
<radialGradient id="plasma"><stop offset="0" stop-color="${RC.LO}" stop-opacity=".35"/><stop offset=".7" stop-color="${RC.CORE}" stop-opacity=".12"/><stop offset="1" stop-color="#05060a" stop-opacity="0"/></radialGradient></defs>`;}

let TARGET=null;
function el(tag,a,parent){const e=document.createElementNS(NS,tag);for(const k in a)e.setAttribute(k,a[k]);(parent||TARGET||S).appendChild(e);return e;}
function txt(x,y,t,size,fill,anchor,extra){const e=el("text",Object.assign({x,y,"font-size":size,fill:fill||C.TEXT,"text-anchor":anchor||"start","font-family":F},extra||{}));e.textContent=t;return e;}
function polar(cx,cy,r,a){const t=(a-90)*Math.PI/180;return[cx+r*Math.cos(t),cy+r*Math.sin(t)];}
function arc(cx,cy,r,a0,a1){a1=Math.min(a1,a0+359.9);const[x0,y0]=polar(cx,cy,r,a0),[x1,y1]=polar(cx,cy,r,a1);return`M${x0} ${y0} A${r} ${r} 0 ${a1-a0>180?1:0} 1 ${x1} ${y1}`;}
function head(x,y,t,w,c){txt(x,y,t,16,c,"start",{"letter-spacing":5,filter:"url(#glow)"});el("line",{x1:x+t.length*14+12,y1:y-5,x2:x+w,y2:y-5,stroke:c,"stroke-opacity":.35});}
function mini(x,y,w,val,color,n){n=n||10;const g=2,sw=(w-(n-1)*g)/n,on=val==null||isNaN(val)?0:Math.max(1,Math.round(n*Math.min(val,100)/100));for(let i=0;i<n;i++)el("rect",{x:x+i*(sw+g),y,width:sw,height:9,fill:i<on?color:C.TRACK,filter:i<on?"url(#glow)":""});}
function led(x,y,state,r){const c=state===true?C.OK:state===false?C.BAD:C.OFF;el("circle",{cx:x,cy:y,r:r||6,fill:c,filter:state==null?"":"url(#glow2)"});}
function spark(x,y,w,h,vals,color,fill,max){if(!vals||vals.length<2)return;const m=max||Math.max(...vals)*1.15||1;const p=vals.map((v,i)=>[x+i*w/(vals.length-1),y+h-Math.min(v,m)/m*h]);
  el("path",{d:"M"+p.map(q=>q.join(" ")).join(" L")+` L${x+w} ${y+h} L${x} ${y+h} Z`,fill});el("path",{d:"M"+p.map(q=>q.join(" ")).join(" L"),fill:"none",stroke:color,"stroke-width":2,filter:"url(#glow)"});}
function donut(cx,cy,r,v,c,big,label,sub,subColor){el("circle",{cx,cy,r,fill:"none",stroke:C.TRACK,"stroke-width":11});if(v!=null&&!isNaN(v))el("path",{d:arc(cx,cy,r,0,Math.max(1,v*3.6)),fill:"none",stroke:c,"stroke-width":11,filter:"url(#glow)"});
  txt(cx,cy+8,big,big.length>3?19:24,C.TEXT,"middle",{filter:"url(#glow)"});txt(cx,cy+r+24,label,13,c,"middle",{"letter-spacing":2});txt(cx,cy+r+41,sub,12,subColor||C.MUTED,"middle");}
function kv(x,y,k,v,c,size){txt(x,y,k,12,C.MUTED,"start",{"letter-spacing":2});txt(x,y+(size||20)+2,v,size||20,c||C.TEXT,"start",{filter:"url(#glow)"});}


/* ---------- animated decoration (drawn once per theme) ---------- */
const RX=990, RY=252; let DECO_THEME=null;
function spin(g,secs,dir){const a=document.createElementNS(NS,"animateTransform");a.setAttribute("attributeName","transform");a.setAttribute("type","rotate");
  a.setAttribute("from",`0 ${RX} ${RY}`);a.setAttribute("to",`${dir<0?-360:360} ${RX} ${RY}`);a.setAttribute("dur",secs+"s");a.setAttribute("repeatCount","indefinite");g.appendChild(a);}
function pulse(node,attr,vals,secs){const a=document.createElementNS(NS,"animate");a.setAttribute("attributeName",attr);a.setAttribute("values",vals);a.setAttribute("dur",secs+"s");a.setAttribute("repeatCount","indefinite");node.appendChild(a);}
function drawDeco(G){
  
  TARGET=G;
  
  const at=(r,a)=>polar(RX,RY,r,a);
  
  const glowA=el("circle",{cx:RX,cy:RY,r:236,fill:"url(#core)"});pulse(glowA,"opacity","0.6;1;0.6",4);
  /* shockwaves rippling out from the core */
  for(let i=0;i<3;i++){const w=el("circle",{cx:RX,cy:RY,r:94,fill:"none",stroke:RC.LO,"stroke-width":2,opacity:0});
    [["r","94;232"],["opacity","0.7;0"],["stroke-width","3;0.5"]].forEach(([k,vals])=>{const a=document.createElementNS(NS,"animate");a.setAttribute("attributeName",k);a.setAttribute("values",vals);a.setAttribute("dur","3s");a.setAttribute("begin",`${i}s`);a.setAttribute("repeatCount","indefinite");w.appendChild(a);});}
  /* outer dotted ring and orbiting chevrons */
  let g=el("g",{});for(let i=0;i<90;i++){const[x,y]=at(231,i*4);el("circle",{cx:x,cy:y,r:i%5?1.2:2.2,fill:RC.LO,"fill-opacity":i%5?.45:.9},g);}spin(g,90,1);
  g=el("g",{});for(let i=0;i<3;i++){const a=i*120;const[x1,y1]=at(240,a-3),[x2,y2]=at(230,a),[x3,y3]=at(240,a+3);el("path",{d:`M${x1} ${y1} L${x2} ${y2} L${x3} ${y3}`,fill:"none",stroke:RC.ACC,"stroke-width":2.5,filter:"url(#glow)"},g);}spin(g,12,-1);
  /* dashed ring and radar sweep */
  g=el("g",{});el("circle",{cx:RX,cy:RY,r:192,fill:"none",stroke:RC.RING,"stroke-width":2,"stroke-dasharray":"14 10","stroke-opacity":.55},g);spin(g,45,-1);
  g=el("g",{});const[sx,sy]=at(226,38);el("path",{d:`M${RX} ${RY} L${RX} ${RY-226} A226 226 0 0 1 ${sx} ${sy} Z`,fill:"url(#sweep)",opacity:.55},g);spin(g,7,1);
  /* energy pulses running round the CPU, RAM and ZFS tracks */
  [[176,"tCPU",2.2],[156,"tRAM",3],[136,"tZFS",3.6]].forEach(([r,id,secs])=>{el("path",{id,d:arc(RX,RY,r,0,359.9),fill:"none",stroke:"none"});
    for(let k=0;k<2;k++){const dot=el("circle",{r:3.2,fill:"#fff",filter:"url(#glow)",opacity:.9});const m=document.createElementNS(NS,"animateMotion");
      m.setAttribute("dur",secs+"s");m.setAttribute("repeatCount","indefinite");m.setAttribute("begin",`${-k*secs/2}s`);const mp=document.createElementNS(NS,"mpath");mp.setAttribute("href","#"+id);m.appendChild(mp);dot.appendChild(m);}});
  /* arc-reactor blades */
  g=el("g",{});for(let i=0;i<8;i++){const a0=i*45+6,a1=i*45+36;const[o0x,o0y]=at(122,a0),[o1x,o1y]=at(122,a1),[i1x,i1y]=at(102,a1-6),[i0x,i0y]=at(102,a0+6);
    el("path",{d:`M${o0x} ${o0y} A122 122 0 0 1 ${o1x} ${o1y} L${i1x} ${i1y} A102 102 0 0 0 ${i0x} ${i0y} Z`,fill:RC.RING,"fill-opacity":.18,stroke:RC.RING,"stroke-width":1.5,filter:"url(#glow)"},g);}spin(g,20,1);
  /* core, plasma and swirls */
  const core=el("circle",{cx:RX,cy:RY,r:94,fill:"#05060a",stroke:RC.RING,"stroke-width":2.5,filter:"url(#glow2)"});pulse(core,"stroke-opacity","0.55;1;0.55",3);
  const pl=el("circle",{cx:RX,cy:RY,r:90,fill:"url(#plasma)"});pulse(pl,"opacity","0.5;1;0.5",2.4);
  for(let i=0;i<3;i++){const sg=el("g",{});const c=i==1?RC.RING:RC.LO;
    el("path",{d:arc(RX,RY,70-i*14,0,110),fill:"none",stroke:c,"stroke-width":2,"stroke-linecap":"round","stroke-opacity":.4,filter:"url(#glow)"},sg);
    el("path",{d:arc(RX,RY,70-i*14,180,290),fill:"none",stroke:c,"stroke-width":2,"stroke-linecap":"round","stroke-opacity":.4,filter:"url(#glow)"},sg);spin(sg,[6,4,3][i],i%2?-1:1);}
  TARGET=null;
}
const LAND=[[[-168,66],[-162,70],[-140,70],[-125,72],[-95,75],[-80,73],[-65,62],[-55,52],[-66,45],[-70,42],[-76,35],[-81,31],[-80,25],[-82,29],[-90,30],[-97,27],[-97,22],[-92,18],[-87,21],[-84,15],[-78,8],[-81,7],[-86,12],[-92,14],[-105,20],[-110,24],[-115,30],[-118,34],[-124,40],[-124,48],[-133,56],[-150,60],[-165,60]],
[[-55,60],[-45,60],[-20,70],[-18,80],[-40,83],[-65,80],[-58,75],[-52,68]],[[-80,8],[-72,12],[-60,10],[-50,0],[-35,-5],[-38,-13],[-48,-25],[-58,-35],[-65,-42],[-68,-55],[-74,-50],[-73,-40],[-71,-20],[-81,-5]],
[[-10,36],[-9,43],[-2,44],[-5,48],[2,51],[8,54],[10,58],[5,62],[14,68],[25,71],[40,68],[45,60],[40,45],[28,41],[26,38],[22,37],[18,40],[12,44],[8,44],[3,42],[-2,36]],
[[-6,50],[1.5,51],[2,53],[-2,57],[-5,59],[-7,56],[-5,54]],[[-10,52],[-6,52],[-6,55],[-10,54]],
[[-17,15],[-17,21],[-10,30],[-5,36],[10,37],[20,32],[32,31],[34,28],[43,12],[51,12],[42,-2],[40,-15],[35,-25],[20,-35],[17,-29],[12,-17],[9,-1],[9,4],[-5,5],[-13,8]],[[44,-13],[50,-15],[47,-25],[43,-20]],
[[26,41],[36,36],[35,30],[44,12],[56,22],[60,25],[67,24],[72,20],[77,8],[80,15],[88,22],[92,20],[98,15],[100,3],[104,1],[105,10],[109,13],[108,21],[117,24],[122,31],[121,40],[127,39],[130,43],[140,48],[143,58],[156,58],[162,62],[180,66],[180,72],[140,73],[110,77],[80,74],[68,70],[60,68],[45,67],[40,60],[45,42],[40,43]],
[[130,32],[134,34],[140,36],[142,40],[141,45],[139,38],[132,34]],[[95,5],[105,-6],[115,-8],[125,-9],[140,-5],[150,-6],[140,-1],[120,2],[110,2]],
[[114,-22],[122,-18],[130,-12],[137,-12],[142,-11],[146,-19],[153,-26],[151,-33],[145,-39],[138,-35],[132,-32],[115,-34]],[[172,-34],[178,-38],[174,-42],[167,-46],[171,-41]]];
const inP = (x, y, p) => { let c = false; for (let i = 0, j = p.length - 1; i < p.length; j = i++) { const [xi, yi] = p[i], [xj, yj] = p[j]; if ((yi > y) !== (yj > y) && x < (xj - xi) * (y - yi) / (yj - yi) + xi) c = !c; } return c; };
let DOTS = null;
const dots = () => { if (DOTS) return DOTS; DOTS = ''; for (let lat = 80; lat > -58; lat -= 3) for (let lon = -178; lon < 180; lon += 3) if (LAND.some(p => inP(lon, lat, p))) DOTS += `<circle cx="${(lon + 180) * 2.5}" cy="${(85 - lat) * 2.5}" r="1.6"/>`; return DOTS; };
const P = (lon, lat) => [(lon + 180) * 2.5, (85 - lat) * 2.5];
/* ===================== STRAWHATS WALL · 1920×1080 stage, scaled to the TV (4K draws it 2×) =====================
   Read-only. Data comes from /api/wall?k=<link token> every 20 s; text is set with textContent only. */
const W=1920,H=1080,K=1.42,CX=960,CY=470;
const KEY=(new URLSearchParams(location.search).get("k")||"").replace(/[^A-Za-z0-9_-]/g,"");
C=THEMES.neon;RC=REACTORS.stark;
document.getElementById("defs").innerHTML=defs();
const DECO=document.getElementById("deco"),DATA=document.getElementById("s"),FX=document.getElementById("fx");
const LV=["CALM","ELEVATED","HIGH","LOCKDOWN"],LVC=()=>[C.OK,C.ZFS,C.ORA,C.BAD];
const n0=v=>v==null||v===""||(typeof v==="number"&&isNaN(v));
const dash=v=>n0(v)?"—":String(v);
const pad=n=>String(n).padStart(2,"0");
function ago(t){if(!t)return"—";const s=Date.now()/1000-t;if(s<0)return"now";if(s<3600)return Math.round(s/60)+"m";if(s<172800)return Math.round(s/3600)+"h";return Math.round(s/86400)+"d";}
function dur(s){if(n0(s))return"—";s=Math.floor(s);const d=Math.floor(s/86400),h=Math.floor(s%86400/3600);return d?`${d}d ${pad(h)}h`:`${h}h ${pad(Math.floor(s%3600/60))}m`;}
function clip(s,n){s=String(s||"");return s.length>n?s.slice(0,n-1)+"…":s;}
function padlock(x,y,on){const c=on?C.OK:C.BAD;el("rect",{x:x-7,y:y-9,width:14,height:11,rx:2,fill:c,filter:"url(#glow)"});
  el("path",{d:on?`M${x-4} ${y-9} v-4 a4 4 0 0 1 8 0 v4`:`M${x-4} ${y-9} v-4 a4 4 0 0 1 8 0`,fill:"none",stroke:c,"stroke-width":2});}

/* ---------- static layer: background, reactor, headings (drawn once) ---------- */
const gR=el("g",{transform:`translate(${CX-RX*K} ${CY-RY*K}) scale(${K})`},DECO);
DECO.insertBefore(el("rect",{width:W,height:H,fill:"url(#grid)",opacity:.8},DECO),gR);DECO.insertBefore(el("rect",{width:W,height:H,fill:"#000"},DECO),DECO.firstChild);
drawDeco(gR);
const COND=el("g",{},DECO);                       // conduits, rebuilt when the machine list changes
const BADGLOW=el("circle",{cx:CX,cy:CY,r:236*K,fill:"url(#coreBad)",opacity:0},DECO);pulse(BADGLOW,"r",`${200*K};${236*K};${200*K}`,2);
TARGET=DECO;
txt(40,52,"STRAWHATS",34,C.TEXT,"start",{"letter-spacing":14,"font-weight":700,filter:"url(#glow)"});
["PVE","KERNEL","UPTIME","GUESTS","ALLOC CPU","ALLOC RAM","POWER","£/MONTH"].forEach((k,i)=>txt(400+i*128,36,k,11,C.MUTED,"start",{"letter-spacing":2}));
txt(1424,74,"THREAT LEVEL",10,C.MUTED,"start",{"letter-spacing":3});
el("line",{x1:40,y1:96,x2:1880,y2:96,stroke:C.RING,"stroke-opacity":.25});
head(40,128,"MACHINES",520,C.CPU);
["","CPU","RAM","NET 1H","SEC","FW","BACKUP"].forEach((h,i)=>txt([40,212,300,388,478,520,560][i],148,h,10,C.MUTED,i>3?"middle":"start",{"letter-spacing":2}));
head(40,600,"HEAT",250,C.ORA);head(300,600,"ATTACKS / HOUR",270,C.BAD);
txt(CX,852,"DEFENCE · LAST 24 H",12,C.MUTED,"middle",{"letter-spacing":4});
const RXc=1380;head(RXc,128,"SECURITY",500,C.BAD);head(RXc,450,"BACKUPS",500,C.OK);head(RXc,612,"STORAGE",500,C.ZFS);
const MX=1380,MY=800,MW=500,MH=165;head(MX,MY,"EDGE · LIVE",500,C.CPU);
const mp=([lon,lat])=>[MX+(lon+30)/90*MW,MY+16+(72-lat)/40*MH];
{let d="";for(let lat=71;lat>30;lat-=1.2)for(let lon=-29;lon<60;lon+=1.2)if(LAND.some(p=>inP(lon,lat,p))){const[x,y]=mp([lon,lat]);d+=`<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="1.6" fill="#24506a"/>`;}el("g",{},DECO).innerHTML=d;}
el("line",{x1:40,y1:1030,x2:1880,y2:1030,stroke:C.RING,"stroke-opacity":.25});
txt(40,1058,"SECURITY COMMAND · WALL · read-only · home network only",12,C.MUTED,"start",{"letter-spacing":2});
const clk=txt(1880,58,"--:--",40,C.TEXT,"end",{filter:"url(#glow)"}),dte=txt(1880,80,"",12,C.MUTED,"end",{"letter-spacing":3});

/* ---------- data layer ---------- */
let D=null,LAST_OK=0,ROWS=[],CONDUITS=[],LOG=["[--:--] WALL ▸ waiting for data"],condKey="";
function rows(d){const g=(d.guests||[]).slice().sort((a,b)=>Number(a.id)-Number(b.id));
  const host={id:"host",label:"HOST",name:"strawhats",sub:"PVE "+dash(d.m&&d.m.pve),up:true,state:d.host&&d.host.fw?"ok":"bad",sec:d.host&&d.host.sec||0,fw:!!(d.host&&d.host.fw),bk:null};
  return [host,...g.map(x=>({id:x.id,label:(x.type==="lxc"?"LXC ":"VM ")+x.id,name:x.name||x.title,sub:x.sub,up:x.up,state:x.state,sec:x.sec||0,fw:x.fw,bk:x.bk}))].slice(0,8);}
function buildConduits(){COND.innerHTML="";CONDUITS=ROWS.map(r=>{const ry=r.y-6,R=232*K,dy=Math.max(-R+10,Math.min(R-10,ry-CY)),ex=CX-Math.sqrt(R*R-dy*dy);
  return el("path",{d:`M${ex} ${ry} C ${ex-40} ${ry}, 640 ${ry}, 596 ${ry}`,fill:"none",stroke:RC.RING,"stroke-width":2,"stroke-opacity":.4,filter:"url(#glow)"},COND);});}

function draw(d){
  DATA.textContent="";TARGET=DATA;const m=d.m||{},lvl=Math.max(0,LV.indexOf((d.threat&&d.threat.level)||"CALM"));
  const g=d.guests||[],up=g.filter(x=>x.up).length,L=d.layers||{},bk=d.backups||{};
  /* top bar */
  const pw=d.power||{};
  [m.pve,(m.kernel||"").split("-")[0]||null,dur(m.uptime),`${up}/${g.length}`,n0(m.alloc_cpu)?null:m.alloc_cpu+"%",n0(m.alloc_ram)?null:m.alloc_ram+"%",n0(pw.watts)?null:Math.round(pw.watts)+" W",n0(pw.month_gbp)?null:Number(pw.month_gbp).toFixed(2)]
   .forEach((v,i)=>txt(400+i*128,58,dash(v),19,i>5?C.ORA:C.TEXT,"start",{filter:"url(#glow)"}));
  LV.forEach((l,i)=>{const x=1424+i*82,on=i===lvl,c=LVC()[i];el("rect",{x,y:24,width:78,height:30,rx:4,fill:on?"#0b1a14":"#0b1219",stroke:on?c:C.LINE,"stroke-width":on?1.5:1,filter:on?"url(#glow)":""});
    txt(x+39,44,l,10,on?c:"#2b3a47","middle",{"letter-spacing":2,"font-weight":700});});
  BADGLOW.setAttribute("opacity",lvl>=2?.9:0);
  /* machines */
  const R=rows(d),gap=R.length>7?50:56;ROWS=R.map((r,i)=>Object.assign(r,{y:180+i*gap}));
  const key=ROWS.map(r=>r.id).join();if(key!==condKey){condKey=key;buildConduits();}
  ROWS.forEach(r=>{const y=r.y,cpu=(m.cpu||{})[r.id],ram=(m.ram||{})[r.id],net=(m.net||{})[r.id];
    const st=!r.up?null:r.state==="bad"?false:true;led(46,y-5,st,6);if(r.up&&r.state==="warn")el("circle",{cx:46,cy:y-5,r:6,fill:C.ZFS,filter:"url(#glow2)"});
    txt(60,y,r.label,17,r.up?C.TEXT:C.OFF,"start",{"font-weight":700});txt(60,y+17,clip(r.name+" · "+(r.sub||""),24),11,C.MUTED);
    mini(212,y-12,76,cpu,C.CPU,10);txt(212,y+14,n0(cpu)?"—":cpu+"%",11,C.CPU);
    mini(300,y-12,76,ram,C.RAM,10);txt(300,y+14,n0(ram)?"—":ram+"%",11,C.RAM);
    if(net&&net.length>1)spark(388,y-16,80,26,net,C.PUR,"url(#fCPU)");else txt(388,y,"—",13,C.MUTED);
    txt(478,y,String(r.sec),17,r.sec?C.ZFS:C.OK,"middle",{filter:"url(#glow)"});
    padlock(520,y-1,r.fw);
    txt(560,y,r.id==="host"?"—":ago(r.bk),13,r.bk?C.TEXT:C.MUTED,"middle");});
  /* heat */
  const T=(m.temps||[]).slice(0,6);T.forEach(([l,v],i)=>{const x=48+i*40,top=622,h=96,f=n0(v)?0:Math.min(1,v/100);
    el("rect",{x,y:top,width:12,height:h,rx:6,fill:C.TRACK});if(f)el("rect",{x:x+1,y:top+h-h*f,width:10,height:h*f,rx:5,fill:"url(#therm)",filter:"url(#glow)"});
    txt(x+6,top+h+18,n0(v)?"—":v+"°",12,v>=80?C.BAD:C.TEXT,"middle");txt(x+6,top+h+32,clip(l,5),10,C.MUTED,"middle");});
  if(!T.length)txt(48,680,"no sensors",13,C.MUTED);
  kv(48,780,"FANS RPM",dash(m.fans),C.ORA,22);kv(180,780,"IO WAIT",n0(m.iowait)?"—":m.iowait+"%",C.PUR,22);
  /* attacks per hour */
  const ah=d.per_hour||[],amax=Math.max(3,...ah);ah.forEach((v,i)=>{const h=v/amax*110;el("rect",{x:302+i*11,y:740-h,width:8,height:Math.max(2,h),rx:2,fill:v>amax*.66?C.BAD:v>amax*.25?C.ORA:v?C.ZFS:"#1a2632",filter:v?"url(#glow)":"",opacity:.9});});
  txt(302,758,"-24H",10,C.MUTED);txt(434,758,"-12H",10,C.MUTED);txt(560,758,"NOW",10,C.MUTED,"end");
  const top=(d.top||[])[0],bi=ah.indexOf(Math.max(...ah));
  kv(300,790,"BUSIEST",ah.some(v=>v)?`${pad(new Date(Date.now()-(23-bi)*3600e3).getHours())}:00`+(top?` · ${clip(top.org||"",12)} ${top.cc||""}`:""):"quiet",ah.some(v=>v)?C.BAD:C.OK,18);
  /* reactor data layer */
  TARGET=el("g",{transform:`translate(${CX-RX*K} ${CY-RY*K}) scale(${K})`},DATA);
  const c24=(m.cpu24||[]).filter(v=>!n0(v));if(c24.length){const hm=Math.max(...c24,5)*1.1;c24.forEach((v,i)=>{const a=i*360/c24.length,f=v/hm,len=4+f*26,[x1,y1]=polar(RX,RY,196,a),[x2,y2]=polar(RX,RY,196+len,a);
    el("line",{x1,y1,x2,y2,stroke:f>.66?RC.HI:f>.33?RC.MID:RC.LO,"stroke-width":3,"stroke-linecap":"round"});});}
  const patched=g.length?Math.round(100*g.filter(x=>!x.sec).length/g.length):null,score=d.score;
  [[176,score,RC.CPU],[156,d.compliance,RC.RAM],[136,patched,RC.ZFS]].forEach(([r,val,c])=>{el("circle",{cx:RX,cy:RY,r,fill:"none",stroke:c,"stroke-opacity":.12,"stroke-width":13});
    if(n0(val)||val<=0)return;const end=Math.min(100,val)*3.6;el("path",{d:arc(RX,RY,r,0,end),fill:"none",stroke:c,"stroke-width":13,"stroke-linecap":"round",filter:"url(#glow)"});
    const[ex,ey]=polar(RX,RY,r,end);const cap=el("circle",{cx:ex,cy:ey,r:9,fill:c,filter:"url(#glow2)"});pulse(cap,"r","8;11;8",1.5);el("circle",{cx:ex,cy:ey,r:4,fill:"#fff"});});
  ROWS.forEach((r,i)=>{const a=-60+i*120/Math.max(1,ROWS.length-1);const[x,y]=polar(RX,RY,76,a);const l=el("circle",{cx:x,cy:y,r:4.5,fill:!r.up?C.OFF:r.state==="bad"?C.BAD:r.state==="warn"?C.ZFS:C.OK,filter:"url(#glow2)"});pulse(l,"opacity","1;0.35;1",3);});
  const lc=LVC()[lvl];txt(RX,RY-36,"SECURITY",13,RC.RING,"middle",{"letter-spacing":6});
  const sc=txt(RX,RY+16,dash(score),62,lvl?lc:RC.OK,"middle",{filter:"url(#glow2)"});pulse(sc,"opacity","1;0.82;1",3);
  txt(RX,RY+40,`${LV[lvl]} · ${L.got_in||0} GOT IN`,11,lvl?lc:C.MUTED,"middle",{"letter-spacing":2});
  txt(RX,RY+56,`${d.alerts||0} ALERTS · ${up}/${g.length} UP`,11,d.alerts?C.BAD:C.MUTED,"middle",{"letter-spacing":2});
  txt(RX,RY+74,bk.ok===false?"LAST BACKUP FAILED":`${bk.streak||0} NIGHTS CLEAN`,10,bk.ok===false?C.BAD:C.OK,"middle",{"letter-spacing":2,filter:"url(#glow)"});
  TARGET=DATA;
  [[`SCORE ${dash(score)}`,RC.CPU],[`CIS ${n0(d.compliance)?"—":d.compliance+"%"}`,RC.RAM],[`PATCHED ${n0(patched)?"—":patched+"%"}`,RC.ZFS],["CPU 24H",RC.MID]].forEach(([t,c],i)=>{const x=CX-300+i*170;el("circle",{cx:x,cy:124,r:5,fill:c,filter:"url(#glow2)"});txt(x+12,129,t,13,c,"start",{"letter-spacing":2});});
  if(d.threat&&d.threat.reasons&&d.threat.reasons.length&&lvl)txt(CX,160,clip(d.threat.reasons.join(" · "),90),14,lc,"middle",{"letter-spacing":1,filter:"url(#glow)"});
  /* defence funnel */
  const FY=900;[["CLOUDFLARE",L.cloudflare,C.ORA],["FIREWALL",L.firewall,C.ZFS],["AUTHELIA",L.authelia,C.CPU],["GOT IN",L.got_in,(L.got_in?C.BAD:C.OK)]].forEach(([l,v,c],i)=>{const x=CX-330+i*220,last=i==3;
    el("rect",{x:x-90,y:FY-30,width:180,height:76,rx:8,fill:"#05090d",stroke:last?c:C.LINE,filter:last?"url(#glow)":""});
    txt(x,FY+14,dash(v),38,c,"middle",{filter:"url(#glow)"});txt(x,FY+36,l,11,C.MUTED,"middle",{"letter-spacing":3});if(!last)txt(x+110,FY+10,"›",30,"#25455a","middle");});
  /* security list */
  const dc=d.decoy||{},ex=d.exposure_ports;
  [["Tripwires",L.got_in?`${L.got_in} touched`:"untouched",L.got_in?C.BAD:C.OK],
   ["Decoy · backup-server-old",!dc.installed?"not set up":dc.hits?`${dc.hits} touches`:"quiet",!dc.installed?C.OFF:dc.hits?C.BAD:C.OK],
   [`Canary tokens`,d.canaries?`${d.canaries} armed`:"none yet",d.canaries?C.OK:C.OFF],
   [`Honeypot ports`,d.honeypots?`${d.honeypots} listening`:"off",d.honeypots?C.OK:C.OFF],
   ["Exposure (outside)",n0(ex)?"not checked":`${ex} open ports`,n0(ex)?C.OFF:ex?C.BAD:C.OK],
   ["Baselines",d.baselines_new?`${d.baselines_new} new`:"normal",d.baselines_new?C.ZFS:C.OK],
   ["Change detection",`${d.changes||0} pending`,d.changes?C.ZFS:C.OK],
   ["Unknown LAN devices",String(d.lan_unknown||0),d.lan_unknown?C.ZFS:C.OK],
   ["Quarantined",String(d.quarantined||0),d.quarantined?C.BAD:C.OK],
   ["Self-healed · 7d",String(d.healed_7d||0),d.healed_7d?C.CPU:C.OK]].forEach(([k,v,c],i)=>{const y=160+i*27;
    el("circle",{cx:RXc+6,cy:y-5,r:4,fill:c,filter:"url(#glow2)"});txt(RXc+20,y,k,14,C.TEXT);txt(1880,y,v,14,c,"end",{filter:"url(#glow)"});});
  /* backups: last 7 nights from the streak */
  const s=bk.streak||0;for(let i=0;i<7;i++){const x=RXc+i*70,ago_=6-i,day=new Date(Date.now()-ago_*864e5);
    const c=ago_<s?C.OK:(ago_===0&&bk.ok===false)?C.BAD:C.TRACK;el("rect",{x,y:466,width:62,height:24,rx:4,fill:c,opacity:.9,filter:c===C.TRACK?"":"url(#glow)"});
    txt(x+31,506,"SMTWTFS"[day.getDay()],10,C.MUTED,"middle");}
  kv(RXc,528,"NEXT BACKUP","--:--:--",C.ZFS,30);CD=DATA.lastChild;
  kv(RXc+200,528,"VERIFY",bk.verify_bad?"FAILED":`${dash(bk.snapshots)} OK`,bk.verify_bad?C.BAD:C.OK,22);kv(RXc+350,528,"B2 OFF-SITE",ago(bk.offsite_ts),C.CPU,22);
  /* storage */
  const st=(m.storage||[]).slice(0,4);for(let i=0;i<4;i++){const x=RXc+50+i*125,v=st[i];
    if(v)donut(x,672,38,v[1],v[1]>85?C.BAD:[C.ZFS,C.CPU,C.ORA,C.OK][i],v[1]+"%",clip(v[0],8),clip(v[2],10));else donut(x,672,38,null,C.OFF,"—","—","");}
  /* edge map */
  const[hx,hy]=mp([(d.home||{}).lon||-0.13,(d.home||{}).lat||51.51]);const tun=m.tunnel||[];
  tun.slice().sort((a,b)=>b[2]-a[2]).forEach(([n,lon,lat],i)=>{const[x,y0]=mp([lon,lat]),y=y0,ly=y0+(i%2?14:-6);el("line",{x1:hx,y1:hy,x2:x,y2:y,stroke:"#f6821f","stroke-width":2,"stroke-dasharray":"4 4",filter:"url(#glow)"});
    el("circle",{cx:x,cy:y,r:5,fill:"#f6821f",filter:"url(#glow2)"});txt(x-8,ly,n,11,"#f6821f","end",{"letter-spacing":1});});
  let off=0;(d.top||[]).forEach(a=>{if(n0(a.lat)||n0(a.lon))return;if(a.lon>58||a.lon<-28||a.lat<32||a.lat>71){off+=a.n;return;}const[x,y]=mp([a.lon,a.lat]);
    const p=el("path",{d:`M${x} ${y} Q${(x+hx)/2} ${Math.min(y,hy)-40} ${hx} ${hy}`,fill:"none",stroke:C.BAD,"stroke-width":1.5,"stroke-dasharray":"6 5"});
    const an=document.createElementNS(NS,"animate");an.setAttribute("attributeName","stroke-dashoffset");an.setAttribute("from","22");an.setAttribute("to","0");an.setAttribute("dur","1.2s");an.setAttribute("repeatCount","indefinite");p.appendChild(an);
    el("circle",{cx:x,cy:y,r:4,fill:C.BAD,filter:"url(#glow2)"});});
  el("circle",{cx:hx,cy:hy,r:6,fill:C.CPU,filter:"url(#glow2)"});
  const conns=tun.reduce((a,t)=>a+(t[3]||0),0);
  txt(MX+MW,MY+MH+52,"Cloudflare tunnel"+(conns?` · ${conns} conns`:"")+" · "+tun.map(t=>t[0]+(t[3]?" ×"+t[3]:"")).join(" · "),12,"#f6821f","end",{"letter-spacing":1});
  txt(MX+MW,MY+MH+34,(d.attacks_24h?`● ${d.attacks_24h} attacks → home`:"● quiet: nothing blocked")+(off?` · ${off} from further away`:""),12,d.attacks_24h?C.BAD:C.OK,"end",{"letter-spacing":1});
  /* bottom strip */
  [["CERT",n0(d.cert_days)?"—":Math.floor(d.cert_days)+" d",d.cert_days<14?C.BAD:C.OK],["SEC UPDATES",dash(d.sec_updates),d.sec_updates?C.ZFS:C.OK],["SIGN-INS 24H",dash(d.logins_24h),C.CPU],
   ["TRIVY CRITICAL",dash(d.trivy_crit),d.trivy_crit?C.BAD:C.OK],["HONEYPOT HITS",dash(d.tripwires),d.tripwires?C.ORA:C.OK],["TAILSCALE",d.ts_total?`${d.ts_online}/${d.ts_total}`:"—",C.CPU]].forEach(([k,v,c],i)=>{const x=40+i*218;
    txt(x,1004,v,24,c,"start",{filter:"url(#glow)"});txt(x+String(v).length*14+12,1004,k,11,C.MUTED,"start",{"letter-spacing":2});});
  if(d.lockdown){el("rect",{x:CX-260,y:40,width:520,height:44,rx:6,fill:"#2a0508",stroke:C.BAD,filter:"url(#glow)"});txt(CX,70,"LOCKDOWN · every change is blocked",20,C.BAD,"middle",{"letter-spacing":3});}
  LOG=(d.events||[]).map(e=>{const t=new Date(e.t*1000);return`[${pad(t.getHours())}:${pad(t.getMinutes())}] ${clip(e.kind,10)} ▸ ${clip(e.msg,92)}`;});if(!LOG.length)LOG=["[--:--] all quiet"];
}
let CD=null;
function nextBackup(){if(!D)return"";const[hh,mm]=(D.backup_time||"01:30").split(":").map(Number),n=new Date(),t=new Date(n);t.setHours(hh,mm,0,0);if(t<=n)t.setDate(t.getDate()+1);
  const s=Math.floor((t-n)/1000);return`${pad(Math.floor(s/3600))}:${pad(Math.floor(s%3600/60))}:${pad(s%60)}`;}

async function load(){
  if(!KEY){DATA.textContent="";TARGET=DATA;txt(CX,CY,"This wall link is missing its key. Make one in Security Command → Wall display.",24,C.BAD,"middle");return;}
  try{const r=await fetch("/api/wall?k="+encodeURIComponent(KEY),{cache:"no-store",credentials:"omit"});
    if(r.status===403){D=null;DATA.textContent="";TARGET=DATA;txt(CX,CY+330,"WALL LINK REVOKED OR NOT ON THE HOME NETWORK",22,C.BAD,"middle",{"letter-spacing":3});return;}
    if(!r.ok)throw new Error(r.status);D=await r.json();LAST_OK=Date.now();draw(D);}
  catch(e){/* keep the last picture; the footer says it is stale */}
}

/* ---------- engine: packets along conduits, clock, countdown, typing log ---------- */
const fe=(t,a)=>{const e=document.createElementNS(NS,t);for(const k in a)e.setAttribute(k,a[k]);FX.appendChild(e);return e;};
let pk=[],last=performance.now(),logI=0,logT=performance.now(),lastSec=-1;
function frame(now){const dt=Math.min(.1,(now-last)/1000);last=now;FX.textContent="";
  const m=(D&&D.m)||{};
  CONDUITS.forEach((p,i)=>{const L=p.getTotalLength(),r=ROWS[i];if(!r||!r.up)return;const net=((m.net||{})[r.id]||[]),avg=net.length?net.reduce((a,b)=>a+b,0)/net.length:20;
    pk[i]=((pk[i]||Math.random()*400)+dt*(60+Math.min(240,Math.log2(1+avg)*22)))%L;
    for(let k=0;k<3;k++){const pt=p.getPointAtLength(L-(pk[i]+k*L/3)%L);fe("circle",{cx:pt.x,cy:pt.y,r:k?3:4,fill:k?(r.state==="bad"?C.BAD:RC.LO):"#fff",filter:"url(#glow2)"});}});
  if(now-logT>6500){logI=(logI+1)%Math.max(1,LOG.length);logT=now;}const line=LOG[logI%LOG.length]||"",n=Math.min(line.length,Math.floor((now-logT)/22));
  const t=fe("text",{x:1880,y:1058,"text-anchor":"end","font-size":15,fill:/block|bad|fail|threat|touch/i.test(line)?C.ORA:RC.MID,"font-family":F,filter:"url(#glow)","letter-spacing":1});
  t.textContent=line.slice(0,n)+(Math.floor(now/400)%2?"█":" ");
  const stale=LAST_OK&&Date.now()-LAST_OK>90e3;if(stale||!LAST_OK){const s=fe("text",{x:640,y:1058,"font-size":12,fill:C.BAD,"font-family":F,"letter-spacing":2});
    s.textContent=LAST_OK?`● OFFLINE · last data ${Math.round((Date.now()-LAST_OK)/60e3)} min ago`:"● connecting…";}
  const d=new Date();if(d.getSeconds()!==lastSec){lastSec=d.getSeconds();clk.textContent=`${pad(d.getHours())}:${pad(d.getMinutes())}`;
    dte.textContent=d.toLocaleDateString("en-GB",{weekday:"short",day:"numeric",month:"short"}).toUpperCase().replace(",","");if(CD)CD.textContent=nextBackup();}
  requestAnimationFrame(frame);}
/* fit the 1920×1080 stage to any screen; drift 2px every 10 min so a TV that runs 24/7 doesn't burn in */
let drift=[0,0];function fit(){const sc=Math.min(innerWidth/W,innerHeight/H);document.getElementById("stage").style.transform=`translate(${drift[0]}px,${drift[1]}px) scale(${sc})`;}
setInterval(()=>{drift=[Math.round(Math.random()*4-2),Math.round(Math.random()*4-2)];fit();},600e3);
addEventListener("resize",fit);fit();load();setInterval(load,20e3);requestAnimationFrame(frame);
