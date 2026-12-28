(function(){
"use strict"
const demoOutcome=false, muted="#9fb4b1"
function box(x,y,w,h,c,b='none',r=0){return '<rect x="'+x+'" y="'+y+'" width="'+w+'" height="'+h+'" rx="'+r+'" fill="'+c+'" stroke="'+b+'"/>'}
function path(d,c=muted,n=1.6){return '<path d="'+d+'" stroke="'+c+'" stroke-linecap="round" stroke-linejoin="round" stroke-width="'+n+'" fill="none"/>'}
function group(x,y,s){return '<g transform="translate('+x+' '+y+')">'+s+'</g>'}
const fur=[
 ['362b26','684330','95643e','b98250','d89b60','e9b579','f8cf98','ffe3b7','f0bb70'],
 ['23272d','42444b','63666b','87898a','b7b6ac','e3ddcd','f4efe0','fffbed','84d6ee'],
 ['282321','463932','635047','7d624f','a28366','bc9a75','daba92','f1d8b3','66dfbe'],
 ['595550','80776e','a49685','c3b9a5','ded6be','f3ecd9','faf4e5','fffef8','dcb8ef'],
 ['352725','5b3324','8e4727','b86333','ce8250','e6aa77','f2cca2','ffe8c8','ffac79']
].map(p=>p.map(c=>'#'+c))
function pose(id,f){
 const on=f>=0,t=on?f%60:0,at=(a,b)=>t>=a&&t<=b
 const turn=on?[at(4,17)?-1:at(27,42)?1:0,at(5,15)||at(30,37)?-1:at(18,27)||at(42,49)?1:0,at(3,14)?-1:at(18,39)?1:at(43,48)?-1:0,at(8,15)||at(26,33)||at(43,51)?1:at(17,21)?-1:0,at(3,18)?-1:at(24,36)?1:0][id]:0
 const tilt=on?[at(6,14)?-1:0,at(9,13)?-1:at(42,46)?1:0,at(21,34)?2:0,at(7,14)||at(27,31)?1:0,at(5,15)?-2:at(27,32)?1:0][id]:0
 const down=on&&[at(7,20)||at(29,45),at(10,14)||at(30,36),at(5,9)||at(41,47),at(4,16)||at(22,35)||at(40,52),at(20,23)||at(29,33)||at(45,48)][id]
 const speak=on&&id===4&&at(25,53)&&[0,1,2,5,6].includes(t%9)
 return {t,on,turn,tilt,down,speak}
}
function portrait(id,f=-1,headOnly=false){
 const {t,on,turn,tilt,down,speak}=pose(id,f),at=(a,b)=>t>=a&&t<=b
 const col=['',...fur[id],'#080f14','#15181d','#24262b','#383739','#505052','#716b64','#9f9281','#b19b7d','#e1d3bb','#f5edde','#fffbeb','#8b5933','#ce8b48','#f1b76e','#18292d','#294246','#416465','#7a9690','#58dac2','#854f4b','#c37c70','#643623','#9b572f','#c18752','#d8a873']
 const plane=()=>new Uint8Array(48*48)
 let pix=plane()
 function set(x,y,c){if(x>=0&&y>=0&&x<48&&y<48)pix[x+y*48]=c}
 function R(x,y,w,h,c){for(let j=y;j<y+h;j++)for(let k=x;k<x+w;k++)set(k,j,c)}
 function D(x,y,w,h,c){R(x,y,w,h,c);R(48-x-w,y,w,h,c)}
 function P(c,...v){
  let y0=48,y1=0
  for(let n=1;n<v.length;n+=2){y0=Math.min(y0,v[n]);y1=Math.max(y1,v[n])}
  for(let y=y0;y<y1;y++){
    let xs=[],yy=y+.5
    for(let n=0;n<v.length;n+=2){
      let a=v[n],b=v[n+1],e=v[(n+2)%v.length],g=v[(n+3)%v.length]
      if((yy<b)!=(yy<g))xs.push(Math.round(a+(e-a)*(yy-b)/(g-b)))
    }
    xs.sort((a,b)=>a-b)
    for(let j=0;j<xs.length;j+=2)R(xs[j],y,xs[j+1]-xs[j],1,c)
  }
 }
 function S(c,...v){P(c,...v);P(c,...v.map((x,j)=>j%2?x:48-x))}
 // Plain, short-haired neck above a work vest. No mane or pointed wolf ears.
 S(2,10,22,24,24,24,48,3,48,6,36,9,31)
 S(4,10,23,24,25,24,45,5,40,9,29)
 S(6,10,26,18,34,24,39,24,42,15,37,8,33)
 S(18,9,32,24,38,24,48,14,46)
 S(10,6,33,12,36,24,41,24,47,5,39)
 S(25,6,34,24,42,24,45,6,38)
 S(10,0,43,6,38,13,39,22,48,0,48)
 S(24,0,45,6,39,12,40,20,48,0,48)
 S(26,1,44,6,39,12,40,14,43,7,41)
 D(6,42,5,1,9);D(4,44,4,1,25)
 R(20,41,8,6,10);R(21,41,6,5,9);R(22,46,4,1,9)
 R(23,42,2,3,24);R(22,43,4,1,24)
 const body=pix;pix=plane()
 // The skull is wide, the planes of the cheek run down into a square jaw.
 const shape=[
 [15,3,30,3,37,6,41,13,42,21,39,29,34,36,30,39,18,39,12,35,7,27,6,19,7,10],
 [16,3,31,3,38,7,40,14,41,20,38,29,33,36,29,39,19,39,13,34,9,28,7,21,8,12,11,6],
 [14,3,33,3,40,7,42,15,43,24,38,31,34,37,29,40,18,40,11,35,5,26,5,17,7,8],
 [15,4,30,4,37,7,40,13,41,21,39,28,33,36,28,39,19,39,11,34,7,24,8,12,10,7],
 [16,3,31,3,38,7,41,15,41,23,37,30,32,36,27,39,19,39,13,35,8,27,7,17,9,8]
 ][id]
 P(2,...shape)
 P(4,9,11,16,4,31,4,37,7,40,15,39,26,34,33,24,39,15,34,9,27,7,18)
 P(5,7,17,10,9,16,4,29,4,35,8,37,16,36,25,32,31,23,36,14,31,9,25)
 P(6,9,14,12,8,16,4,26,4,32,6,34,12,28,11,25,17,22,16,18,11,14,14)
 P(7,11,10,15,5,21,4,26,5,17,6)
 P(5,23,7,25,11,24,15,22,11)
 S(6,8,20,12,17,17,20,15,28,14,32,9,27)
 S(7,9,22,13,21,16,23,12,24,11,27)
 S(3,9,26,14,30,20,34,21,38,14,34)
 S(4,10,12,15,9,20,12,21,16,14,18,10,16)
 S(6,11,13,14,11,18,12,16,14)
 if(id===0){
   S(4,9,14,15,13,18,14,21,19,17,23,13,21)
   S(3,13,19,18,17,24,22,24,37,16,36,12,29)
   S(5,17,9,21,10,23,14,21,14)
   P(7,18,7,20,6,22,6,19,8)
 }
 if(id===1){
   P(8,19,4,25,4,29,9,24,17,29,23,32,34,16,34,15,23,21,18,18,11)
   S(3,11,8,17,6,20,13,18,19,12,20,9,16)
   S(5,12,12,14,10,18,12,18,13,15,12)
   P(8,8,22,15,20,20,26,18,32,11,28)
 }
 if(id===2){
   S(2,9,13,15,10,22,15,24,13,24,36,14,35,10,26,14,23,9,19)
   S(3,9,11,12,7,15,8,13,12)
   S(5,13,8,18,6,18,9,22,14,16,11)
   S(3,10,24,13,24,15,27,10,26)
   P(7,21,3,25,3,24,7,26,10,24,13,22,10)
   R(23,4,1,4,8)
 }
 if(id===3){
   P(8,11,8,18,5,28,5,34,9,36,17,35,24,32,33,19,34,10,26,9,14)
   P(7,20,8,23,10,22,15,21,13)
   P(3,29,5,37,8,40,14,37,21,30,22,26,18,26,13,31,9)
   P(4,32,7,36,9,37,17,31,20,27,15)
   P(2,34,15,37,18,33,20,27,18)
 }
 if(id===4){
   P(19,18,4,25,3,25,9,28,14,24,20,33,24,34,33,28,36,16,36,9,27,9,22,17,21,21,17,21,11)
   P(20,20,4,23,4,23,11,25,13,23,19,22,11)
   P(18,12,26,15,30,18,34,13,32)
   P(3,27,12,35,8,38,17,34,21,29,21)
 }
 // Small close-set ear silhouettes with a distinct folded rim and dark inside.
 for(let side of [0,1]){
  const ear=(c,...a)=>P(c,...a.map((x,j)=>j%2?x+y:side?48-x-z:x+z))
  let y=(on&&((side===1&&at(6,8))||(side===0&&at(43,45))))?-1:0
  const z=[0,1,0,1,1][id]
  const rim=id===3&&!side?7:id===4?4:id===1?4:3
  const dark=id===3&&!side?4:id===4?2:1
  if(id===2||id===0){
   ear(dark,11,7,6,6,3,8,4,15,6,18,9,14)
   ear(rim,11,7,6,6,3,8,5,14,6,10)
   ear(2,7,9,5,10,6,15,8,12)
   ear(id===0?6:5,5,6,10,6,9,7,4,8)
  }else if(id===1){
   ear(dark,10,8,5,7,2,10,3,14,7,19,9,12)
   ear(rim,10,8,6,7,2,10,4,14,5,11)
   ear(6,8,7,5,7,3,10,6,9)
   ear(3,4,11,6,12,6,16)
  }else{
   ear(dark,11,9,7,7,2,10,2,14,5,20,8,15)
   ear(rim,10,9,7,7,2,10,4,18,5,12)
   ear(rim+1,9,8,6,7,2,11,3,13,5,10)
   ear(dark+1,6,11,7,13,5,17)
  }
 }
 const skull=pix;pix=plane()
 const masked=id===0||id===2
 const opening=on&&([21,24,24,21,21][id]===t||[50,52,54,55,50][id]===t)
 const gaze=!on?0:turn||(id===3&&t%15<6?-1:id===2&&t<17?-1:id===1&&t%13<3?1:0)
 for(let s=0;s<2;s++){
  const brow=(c,...v)=>P(c,...v.map((x,j)=>j%2?x+raise:s?48-x:x))
  const raise=id===2&&on&&s===0&&at(18,36)?-2:0
  const outer=id===3&&s===0?5:masked?12:2
  brow(outer,10,17,12,14,16,13,21,16,20,21,14,20)
  brow(id===2?4:6,10,15,13,12,17,12,20,15,15,14)
  brow(id===2?5:7,12,13,14,12,16,12,17,13)
  let x=s?28:13
  R(x-1,16,9,2,outer);R(x,16,7,3,10);R(x+1,19,5,1,outer)
  if(opening){R(x,16,7,1,outer);R(x,18,7,1,outer)}
  else{
   R(x+1,17,5,2,14)
   const k=x+3+gaze
   R(k-1,16,3,3,21);R(k-1,16,2,2,10);set(k,18,11);set(k-1,16,20);set(k+1,18,22)
   set(s?x:x+6,18,outer)
  }
 }
 // The bridge is longer and less tapered; separate flews sit over a broad lower jaw.
 const light=id===1||id===3||id===4
 S(light?17:12,23,18,19,20,14,23,12,28,13,35,16,38,24,39)
 S(light?19:13,23,18,18,22,14,27,14,33,16,36,24,37)
 S(light?20:id===2?3:14,24,19,19,20,16,25,16,30,24,30)
 S(light?18:12,15,26,19,28,22,30,20,33,14,34)
 S(light?19:id===2?3:13,14,28,18,28,22,31,18,33,14,33)
 S(11,12,30,15,33,21,32,24,30,24,36,16,36,13,35)
 S(light?16:13,14,33,17,34,21,33,23,32,21,33,17,35)
 S(light?18:14,24,35,19,35,17,36,20,38,24,38)
 S(10,24,22,20,22,18,24,18,28,21,30,24,31)
 S(12,24,23,20,23,19,25,20,28,24,30)
 R(21,23,6,1,14);R(20,24,5,1,13);D(19,26,3,2,10);D(20,27,2,2,10)
 R(23,29,2,3,10)
 D(16,30,1,1,light?16:12);D(18,31,1,1,light?17:12);D(15,32,1,1,light?16:12)
 if(speak){R(18,34,12,3,10);R(20,36,8,1,29);R(21,36,4,1,30)}
 const face=pix;pix=headOnly?plane():body
 function lay(layer,x0,y0){
  for(let y=0;y<48;y++)for(let x=0;x<48;x++){
    let v=y-y0-Math.round((x-23.5)*tilt/16),u=x-x0-Math.round((20-v)*tilt/16)
    if(u<0||u>=48||v<0||v>=48)continue
    let c=layer[48*v+u]
    if(c)set(x,y,c)
  }
 }
 lay(skull,turn,down?1:0)
 lay(face,turn*2,down?2:0)
 return {pix,col}
}
function sprite(i,f=-1,headOnly=false){
 const {pix,col}=portrait(i,f,headOnly),paths={}
 for(let y=0;y<48;y++){
  for(let x=0;x<48;){
   const c=pix[y*48+x]
   let j=x+1;while(j<48&&pix[y*48+j]===c)j++
   if(c)paths[c]=(paths[c]||'')+'M'+x+' '+y+'h'+(j-x)+'v1h-'+(j-x)+'z'
   x=j
  }
 }
 return '<g shape-rendering="crispEdges">'+Object.entries(paths).map(([k,d])=>'<path fill="'+col[k]+'" d="'+d+'"/>').join('')+'</g>'
}

function mountain(id,width,height){
 const pw=196,ph=90,pal=[
 ['#152e40','#46667a','#cfaf8a','#f7daaa','#e4dfcd','#648292','#344e61','#2b4952','#17343c','#0c242a'],
 ['#102e38','#2e727f','#dabd9b','#f4e3b1','#c4dadc','#578190','#2b5869','#1e484d','#143638','#0c2628'],
 ['#101d30','#3c4c6c','#976955','#f2ca97','#b2b5c3','#566078','#303d55','#25384a','#162636','#0d2028'],
 ['#243f49','#928780','#edba82','#fbe6ae','#fff0d3','#cb9f80','#866454','#624e47','#3d3636','#192828'],
 ['#162f3d','#43616e','#cb8c71','#fbd696','#e8cac0','#8c7780','#5b5261','#394655','#203444','#0e252a']
 ][id]
 let seed=540+id*57
 const rnd=()=>((seed=seed*16807%2147483647)/2147483647)
 const P=(c,d)=>'<path fill="'+pal[c]+'" d="'+d+'"/>'
 const rect=(x,y,w,h)=>'M'+x+' '+y+'h'+w+'v'+h+'h-'+w+'Z'
 let g='<defs><linearGradient id="sky'+id+'" x2="0%" y2="100%"><stop stop-color="'+pal[0]+'"/><stop offset="45%" stop-color="'+pal[1]+'"/><stop offset="76%" stop-color="'+pal[2]+'"/></linearGradient></defs><rect width="196" height="90" fill="url(#sky'+id+')"/>'
 let stars='',clouds=''
 for(let a=0;a<27;a++)stars+=rect(Math.floor(196*rnd()),Math.floor(25*rnd()),1,1)
 for(let a=0;a<15;a++){let x=Math.floor(190*rnd()),y=Math.floor(14*rnd())+24;clouds+=rect(x,y,Math.ceil(25*rnd()),1)+rect(x+5,y-1,Math.ceil(12*rnd()),1)}
 g+='<g opacity=".45">'+P(4,stars)+'</g>'
 let sun='',sx=(width/height<1.6?[142,55,141,54,141]:[147,55,152,42,147])[id],sy=[24,28,21,29,25][id]
 for(let k=-8;k<=8;k++){let d=Math.round(Math.sqrt(70-k*k));sun+=rect(sx-d,sy+k,d*2,1)}
 g+=P(3,sun)+'<g opacity=".18">'+P(4,clouds)+'</g>'
 const peaks=[[[0,51],[18,39],[25,43],[46,24],[56,28],[65,25],[81,43],[101,39],[140,52],[161,38],[166,42],[186,29],[196,40]],
 [[0,33],[16,47],[31,39],[62,52],[90,44],[105,51],[135,37],[144,40],[161,23],[175,37],[187,34],[196,43]],
 [[0,49],[15,38],[22,40],[42,18],[49,22],[55,31],[63,34],[79,52],[92,47],[128,57],[139,43],[150,47],[161,39],[184,26],[196,42]],
 [[0,37],[10,33],[27,46],[49,44],[70,55],[89,39],[133,48],[143,39],[151,40],[169,24],[191,39],[196,34]],
 [[0,45],[20,33],[25,35],[35,28],[56,48],[67,42],[88,57],[130,55],[147,45],[158,49],[183,25],[196,35]]][id]
 function ridge(points,x){
   let j=0;while(j<points.length-2&&points[j+1][0]<x)j++
   let a=points[j],b=points[j+1]
   return Math.round(a[1]+(b[1]-a[1])*(x-a[0])/(b[0]-a[0]))
 }
 const mountainColors=['','','','','','','','','','']
 for(let x=0;x<pw;x++){
   let y=ridge(peaks,x)+Math.floor(rnd()*3)-1
   let snow=Math.max(0,Math.floor((44-y)*.62+Math.sin(x*1.25)*2+rnd()*3))
   mountainColors[6]+=rect(x,y,1,90-y)
   let sunny=ridge(peaks,x+1)<ridge(peaks,x-1)
   if(sunny)mountainColors[5]+=rect(x,y,1,Math.floor(rnd()*5+snow+6))
   if(snow>0)mountainColors[sunny?4:5]+=rect(x,y,1,snow)
   if(y<34)mountainColors[4]+=rect(x,y,1,2)
 }
 for(let c of [6,5,4])g+=P(c,mountainColors[c])
 for(let layer=0;layer<3;layer++){
   let woods=''
   for(let x=0;x<pw;x++){
    let y=Math.round(68+layer*9-Math.abs(x-95)*.19+Math.sin((x+id*17)/(16-layer*2)+layer*2)*4+rnd()*2)
    woods+=rect(x,y,1,95-y)
    if(rnd()<.22){
      const size=Math.round((1+layer*4)*(.5+rnd())+(x<19||x>176?layer*5:0))
      for(let j=0;j<size;j++){
       const w=Math.max(0,Math.floor(j/4)-Number(j%4===0))
       woods+=rect(x-w,y-size+j,1+w*2,1)
      }
    }
   }
   g+=P(7+layer,woods)
 }
 return '<svg width="'+width+'" height="'+height+'" viewBox="0 0 196 90" preserveAspectRatio="xMidYMid slice" shape-rendering="crispEdges">'+g+'</svg>'
}

// The face keeps its own 48-square grid. All points below are measured on
// the same pixel grid, with the desk surface at y=56 and crown at y=-2.
function posture(id,t,m){
 const breathing=.48*Math.sin(Math.PI*t/15)
 let x=0,y=0
 if(id===0){x=5*m.reach-1;y=1.25*m.reach-.35*m.lift}
 if(id===1){x=(m.x-43)*.19;y=(m.y-55)*.17}
 if(id===2){x=(m.r-m.l)*2;y=m.l+m.r}
 if(id===3){x=(m.hands[0][0]+m.hands[1][0]-85)*.09;y=.16*(m.hands[0][2]+m.hands[1][2])}
 if(id===4){x=-2*m.up;y=1-m.up}
 return [snap(x),snap(y+breathing)]
}
function coatChest(id,x,y){
 const c=fur[id],b=box
 let a=''
 for(const s of [-1,1]){
  const p=(j,d)=>poly(typeof j==='number'?c[j]:j,d)
  const half=p(ink,'M-1 25H16L19 32 23 35 25 40 26 47 24 56H-1')+
   p(2,'M-1 28H16L19 34 22 36 25 44 23 56H-1')+
   p(4,'M-1 28H15L20 35 23 41 18 48 15 56H-1')+
   p(6,'M-1 29L15 34 13 40 14 43 7 50 -1 54')+
   p(id===2?c[4]:'#efe4cf','M-1 36L12 39 7 46 8 49 2 54 -1 57')+
   p(ink,'M-1 54L8 47 12 40 17 36 20 39 24 48 23 53 23 57H-1')+
   p('#214044','M0 55L10 47 14 40 17 38 21 45 22 54 21 57H0')+
   p('#486161','M7 51L14 40 17 39 11 48')+
   p(ink,'M-1 41L15 32 16 37 13 41 1 47H-1')+
   p('#244244','M-1 42L15 34 14 38 -1 45')+
   p('#47615f','M3 41L14 35 14 36 3 42')
  a+='<g transform="scale('+s+' 1)">'+half+'</g>'
 }
 a+=b(-4,42,8,7,ink)+b(-3,42,6,6,c[8])+b(-2,48,4,1,c[8])+b(-1,43,2,4,ink)+b(-2,44,4,2,ink)
 return group(x,y,a)
}
// One contour for shoulder, elbow, forearm and toes. Project the upper arm
// and the forearm separately so a bent elbow can come forward in depth.
function foreleg(id,side,root,elbow,tip,angle,press=0,grip=false){
 const c=fur[id],s=Math.sin(angle),v=Math.cos(angle)
 const w=96,h=84,[ox,oy]=tip,[ex,ey]=elbow
 const edge=new Float32Array(w*h).fill(-10),depth=new Float32Array(w*h)
 let minX=w,maxX=0,minY=h,maxY=0
 function dab(px,py,r,u){
  const lo=Math.max(1,Math.floor(px-r-1)),hi=Math.min(w-2,Math.ceil(px+r+1))
  const top=Math.max(1,Math.floor(py-r+7)),bottom=Math.min(h-2,Math.ceil(py+r+9))
  minX=Math.min(minX,lo);maxX=Math.max(maxX,hi);minY=Math.min(minY,top);maxY=Math.max(maxY,bottom)
  for(let y=top;y<=bottom;y++){
   const off=(y-7.5-py)**2
   for(let x=lo;x<=hi;x++){
    const a=y*w+x,d=r-Math.sqrt((x+.5-px)**2+off)
    if(d>edge[a])edge[a]=d
    if(d>=.3)depth[a]=u
   }
  }
 }
 const radius=id===2?7.0:7.55
 const wrist=[ox-3.3*s,oy-3.3*v]
 // Round the elbow only through the middle of the bend. The lower leg
 // approaches the wrist on a shallow arc, with its own plane of light.
 const shoulder=[root[0],root[1]]
 const upper=[ex*.64+root[0]*.36,ey*.64+root[1]*.36]
 const lower=[ex*.68+wrist[0]*.32,ey*.68+wrist[1]*.32]
 function section(a,b,c,r0,r1,u0,u1){
  const samples=Math.ceil(Math.hypot(c[0]-a[0],c[1]-a[1]))+4
  for(let n=0;n<=samples;n++){
   const u=n/samples,f=1-u
   dab(a[0]*f*f+2*b[0]*f*u+c[0]*u*u,a[1]*f*f+2*b[1]*f*u+c[1]*u*u,
       mix(r0,r1,u),mix(u0,u1,u))
  }
 }
 section(shoulder,[(root[0]+upper[0])/2+side*1.28,(root[1]+upper[1])/2-.7],upper,radius,6.14,0,.33)
 section(upper,elbow,lower,6.14,5.53,.33,.52)
 section(lower,[(lower[0]+wrist[0])/2+.96*side,(lower[1]+wrist[1])/2+.85],wrist,5.53,4.28,.52,.9)
 const spread=(grip?.93:1)+press*.05
 dab(ox-.8*s,oy-.8*v,5.38*spread,1)
 for(const j of [-1,0,1]){
  const z=(j===0?3.5:2.55)-press*.55
  dab(ox+j*3.58*spread*v+z*s,oy-j*3.58*spread*s+z*v,2.58*spread,1)
 }
 const out={}
 const white=['#342e2a','#655a4e','#928473','#c0b29d','#ddd1bc','#ede5d3','#faf3df','#fff9ec']
 const hue=id===1?['#202124','#3f4146','#67686c','#858789','#a8aba7','#cfcec5','#edeae3','#fffcf0']:c
 for(let y=minY;y<=maxY;y++){
  let last='',start=0
  for(let x=minX;x<=maxX+1;x++){
   const a=y*w+x,e=edge[a],X=x+.5-ox,Y=y-7.5-oy
   let color=''
   if(e>=-.56){
    const across=(X*v-Y*s)/spread,along=X*s+Y*v
    const pal=(id===1||id===4)&&depth[a]>.87?white:hue
    const light=(edge[a+w]-edge[a-w])*.36+(edge[a+1]-edge[a-1])*.16
    let level=light>.61?6:light>.27?5:light>-.24?4:light>-.58?3:2
    if(e<1.6&&light<.29)level--
    if(depth[a]<.51&&e>1.3)level=Math.max(2,level-1)
    if(depth[a]===1&&along>-2.25){
     const u=Math.abs(across),crease=Math.abs(u-1.75)
     if(crease<.54&&along>.15)level=along>1.5?1:3
     else if(along>4.1-(u>2?.9:0)-press*.55)level=2
     else if(along>2.65-(u>2?.8:0))level=4
     else if(along>-.75)level=Math.min(7,level+1)
     else if(along< -1.32&&u<3.6)level=5
    }
    const distance=Math.hypot(x+.5-root[0],y-7.5-root[1])
    if(e<.48&&distance<radius+2&&side*(x+.5-root[0])<0&&y-8<root[1]+4)color=pal[3]
    else if(e<.48)color=ink
    else color=pal[Math.max(1,Math.min(7,level))]
   }
   if(last!==color){
    if(last)(out[last]??=[]).push('M'+start+' '+(y-8)+'h'+(x-start)+'v1h-'+(x-start)+'Z')
    start=x;last=color
   }
  }
 }
 return Object.entries(out).map(([fill,d])=>'<path fill="'+fill+'" d="'+d.join('')+'"/>').join('')
}
function straps(id,x,y){
 const c=fur[id]
 let svg=''
 for(let side of [-1,1]){
  const p=(j,d)=>poly(j,d)
  const half=p(ink,'M10 31L17 33 21 38 16 37 12 41 10 46 7 47 7 41 12 35Z')+
   p('#2a484a','M11 33L16 34 19 36 15 36 11 41 9 44 9 41 13 35Z')+
   p('#567170','M14 34L17 35 14 36 10 41 11 38Z')+
   p(c[8],'M12 37L15 38 14 39 11 38Z')+
   p('#132729','M9 42L11 39 14 40 11 43 9 44Z')
  svg+='<g transform="scale('+side+' 1)">'+half+'</g>'
 }
 return group(x,y,svg)
}

const ink='#07141b',steel='#3d5d62',slate='#18313a',glint='#9ac3c2',lime='#61e7c7',ice='#9ee5fd',amber='#ffb865',chalk='#f4f3df'
const poly=(c,d)=>'<path fill="'+c+'" d="'+d+'Z"/>'
function gear(i,t,nearOnly=false){
 const {turn,down,speak}=pose(i,t)
 const c=fur[i][8],x=24+turn,y=21+Number(down)
 let g=''
 if(i===4){
  g=poly(ink,'M-1 0V-10L4-17H8V-14H6L2-9V0')+poly(ink,'M45 0V-10L40-17H36V-14H38L42-9V0')
  if(nearOnly)g=poly(ink,'M45 0V-10L40-17H36V-14H38L42-9V0')
  for(let a of (nearOnly?[40]:[-3,40])){
   g+=box(a,-5,7,14,ink)+box(a+1,-4,5,11,steel)+box(a+2,-3,3,10,slate)+box(a+2,-1,3,4,c)
  }
  g+=poly(ink,'M43 6V12L39 16H31V14H38L41 11V6')+box(29,13,7,4,ink)+box(30,14,3,1,speak?lime:glint)
  return group(x-22,y,g)
 }
 if(i===1){
  for(let a of [5,24]){
   g+=poly(ink,'M'+a+' 14h18v7l-4 3h-10l-4-4v-5h1v5l3 3h9l3-3v-5h-16')+box(a+1,14,16,1,slate)
   g+=box(a+2+(t%24<5?2:0),15,2,1,ice)
  }
  return group(turn*2,down?2:0,g+box(21,16,5,1,ink))
 }
 return ''
}
const clamp=u=>Math.min(1,Math.max(0,u))
function ease(t,a,b){const u=clamp((t-a)/(b-a));return u*u*(3-2*u)}
const mix=(x,y,u)=>x+(y-x)*u
const snap=x=>Math.round(x*2)*.5
function arc(t,keys){
 for(let j=1;j<keys.length;j++){
  const [a,...p]=keys[j-1],[b,...q]=keys[j]
  if(t<=b)return p.map((v,k)=>mix(v,q[k],ease(t,a,b)))
 }
 return keys[keys.length-1].slice(1)
}
const route=[[32,65],[41,59],[51,65],[63,59]]
const presses=[3,16,29,42]
const strokes=[[3,2,1],[6,7,0],[9,3,0],[12,6,1],[16,2,1],[20,6,0],[23,4,0],[26,7,1],[30,3,1],[33,8,1],[36,2,0],[39,6,0],[43,3,1],[46,7,0],[49,4,1],[52,6,1]]
function gesture(i,t){
 if(i===0){
  let p=ease(t,6,16)+ease(t,19,29)+ease(t,32,42),j=Math.min(2,Math.floor(p))
  const [x,y]=route[j].map((v,k)=>mix(v,route[j+1][k],p-j))
  const lift=ease(t,45,50)-ease(t,57,63)+1-ease(t,-3,3)
  const back=ease(t,47,60)
  return {p,x:mix(x,32,back),y:mix(y,65,back)-3.6*lift-.6*Math.sin(Math.PI*back),lift,reach:p/3-back}
 }
 if(i===1){
  const [x,y]=arc(t,[[0,42,55],[9,34,55],[13,34,55],[21,51,55],[24,51,55],[31,34,62],[35,34,62],[43,51,62],[51,51,62],[60,42,55]])
  return {x,y,match:t>=42&&t<55}
 }
 if(i===2){
  const l=ease(t,1,8)-ease(t,12,19),r=ease(t,17,26)-ease(t,36,45)
  return {l,r,flag:t>=26&&t<57}
 }
 if(i===3){
  const hands=[0,1].map(side=>{
   const rest=side?55:30
   let keys=[[0,rest,59]],pressed=0
   for(const [a,k,row] of strokes)if((k>=5)===!!side){
    const x=19+k*5+row
    keys.push([a-1,x,59+row*3],[a+1,x,59+row*3])
    pressed+=ease(t,a-1.5,a)-ease(t,a+.5,a+2)
   }
   keys.push([58,rest,59])
   const [x,y]=arc(t,keys)
   return [x,y+2*pressed,pressed]
  })
  return {hands,n:strokes.filter(([a])=>t>=a).length}
 }
 const up=ease(t,1,12)-ease(t,19,30)
 const {turn,down,speak}=pose(i,Math.floor(t))
 const x=mix(23,23+turn,up)-5.35*Math.sin(Math.PI*up),y=mix(62,23+Number(down),up)
 return {up,x,y,speak}
}
function avatar(i,t,compact=true){
 let s=sprite(i,Math.floor(t))
 if(t<0)return s
 const m=gesture(i,t),b=box
 if(compact){
  if(i===0){
   s+=b(9,39,30,9,ink)+b(10,40,28,7,slate)+path('M14 44L21 42 27 45 34 42',glint,1)
   for(let j=0;j<4;j++)s+=b([13,20,26,33][j],[43,41,44,41][j],3,3,t>=presses[j]&&t<58?lime:steel)
  }
  if(i===1){
   const x=Math.round(31+(m.x-42)*.32),y=m.y>58?37:35
   s+=group(x,y,path('M0 0l9 8',ink,5)+path('M0 0l9 8',glint,2)+'<circle r="6" stroke="'+ice+'" stroke-width="2" fill="#204853"/>'+b(-3,-1,6,2,m.match?lime:ice))
  }
  if(i===2){
   s+=b(2,34,11,13,ink)+b(35,34,11,13,ink)
   for(const x of [4,37])for(let n=0;n<3;n++)s+=b(x,37+n*3,7,1,steel)
   if(demoOutcome&&t>=8&&t<57)s+=path('M4 40l3 3 4-6',lime,2)
   if(demoOutcome&&m.flag)s+=b(39,36,3,6,amber)+b(39,43,3,2,amber)
  }
  if(i===3){
   s+=b(9,40,30,8,ink)
   for(let j=0;j<7;j++)s+=b(10+j*4,42,3,2,glint)
   for(let j=0;j<2;j++){
    const [x,,d]=m.hands[j],dx=Math.round(23+(x-44)*.48)
    s+=group(dx,39+Math.round(d*2),poly('#ac9e8e','M-4 3V0L-2-2H2L4 0V3L2 5H-2')+b(-3,0,6,4,chalk)+b(-2,2,1,2,fur[i][3])+b(1,2,1,2,fur[i][3]))
   }
  }
 }
 s+=gear(i,Math.floor(t))
 if(compact&&i===4&&m.up>0){
  const u=m.up,px=10-3*Math.sin(Math.PI*u),py=69-45*u
  const raised=foreleg(4,-1,[16,55],[8,60-11*u],[px,py],-1.6-1.72*u,u*.45)
  s+='<g transform="translate(0 13) scale(.6)">'+raised+'</g>'
 }
 return '<svg width="48" height="48" viewBox="0 0 48 48" overflow="hidden" shape-rendering="crispEdges">'+s+'</svg>'
}
// The tablet supplies a contact point. The barrel, paw and grip share one
// rigid local frame so the toes cannot slide along the pen during a turn.
const barrelAngle=.94
function kaplanGrip(m){
 const pitch=.98-.21*m.reach+.05*m.lift
 const dx=Math.cos(pitch),dy=Math.sin(pitch),length=9.4
 const x=m.x-length*dx,y=m.y-length*dy
 const roll=(pitch-barrelAngle)*180/Math.PI
 return {x,y,dx,dy,pitch,length,roll}
}
function drawStylus(p){
 const c=fur[0],b=box
 // Local x runs along the shaft. Its writing end is at x = length.
 const shaft=
  poly(ink,'M-12 -1L-11 -2H6L'+p.length+' 0L6 2H-11L-12 1')+
  b(-11,-1.15,16,2.3,'#d58b39')+
  b(-11,-1.15,16,1,'#ffcb71')+
  b(-11.4,-1.1,1.5,2.2,'#ffd891')+b(-10,-1.25,1.15,2.5,ink)+b(-8.9,-1.25,1,2.5,'#fff0c1')+
  poly('#d6e8df','M5 -1.2L'+p.length+' 0L5 1.2')+b(5,-1.35,1,2.7,'#935838')+b(p.length-1.4,-.52,1.4,1.04,'#fffbea')
 // The palm cradles the barrel. Two bent toes cross it on the near side.
 const palm=poly(c[1],'M-3 -3L1 -5H4L6 -3V1L4 3H1V5L-3 6L-6 4L-6 -1')+
  poly(c[4],'M-4 -3L1 -4H4L5 -2V1L2 2L0 4H-4L-5 2')+
  poly(c[6],'M-2 -3L2 -4L4 -3L1 -1H-2')
 const toes=poly(c[1],'M-6 0L-4 -3L1 -3L3 -1V1L2 2L2 4L-1 6H-4L-6 4')+
  poly(c[3],'M-6 0L-4 -3H0L2 -1V1L1 3L-2 5H-5L-6 3')+
  poly(c[5],'M-6 -1L-4 -3H0L2 -1L1 1L-3 1L-5 2L-6 1')+
  b(-3,-3,3,1,c[6])+b(-1,-2,2,1,c[6])+b(-4,1,5,1,c[2])+
  poly(c[4],'M-5 3L-3 2H1L1 4L-1 5H-4')+b(-3,2,3,1,c[6])+b(-2,3,2,1,c[5])
 return group(p.x,p.y,'<g transform="rotate('+p.roll+')">'+palm+
  '<g transform="rotate('+(barrelAngle*180/Math.PI)+')">'+shaft+'</g>'+toes+'</g>')
}
function workArt(i,t,resting=false){
 const fc=fur[i],color=fc[8],b=box,round=Math.round,m=gesture(i,t)
 const circle=(x,y,r,c)=>'<circle cx="'+x+'" cy="'+y+'" r="'+r+'" fill="'+c+'"/>'
 function screen(x,y,w,h){
  return group(x,y,b(0,0,w,h,ink,'none',1)+b(1,1,w-2,h-2,steel)+b(2,2,w-4,h-4,'#102730')+b(2,2,w-4,4,'#254652')+b(4,3,3,1,color)+b(8,3,2,1,glint)+b(w-7,3,3,1,glint)+b(3,h-2,w-6,1,'#476970'))
 }
 const [lean,dip]=resting?[0,0]:posture(i,t,m),cx=48+lean,cy=dip
 const head=group(cx-24,cy-5,sprite(i,resting?-1:Math.floor(t),true))
 const kit=resting?'':group(cx-24,cy-5,gear(i,Math.floor(t)))
 const kitBehind=i===4?kit:''
 const kitTop=resting||i!==4?'':group(cx-24,cy-5,gear(i,Math.floor(t),true))
 let g=coatChest(i,cx,cy),front=''
 function leg(side,ex,ey,x,y,angle,press=0,grip=false){
  const root=[cx+side*(i===2?13:15),cy+40]
  return foreleg(i,side,root,[ex,ey],[x,y],angle,press,grip)
 }
 function shade(x,y,weight=1){
  if(weight<=.05)return ''
  const w=Math.round(4+3*weight)
  return '<g opacity="'+(.25+.55*weight)+'">'+b(snap(x-w),snap(y),2*w,2,'#06161c','none',1)+b(snap(x-w+2),snap(y+2),2*w-4,1,'#0d2026')+'</g>'
 }
 g+=b(-140,57,376,19,'#11282d')+b(-140,56,376,2,ink)+b(-140,58,376,1,steel)+b(-140,73,376,2,'#0a1a1d')
 for(let x of [-14,3,78,94])g+=b(x,64,14,1,'#1c3639')+b(x+6,68,8,1,'#1c3639')
 if(resting){
  for(const side of [-1,1]){
   const x=cx+side*18
   g+=shade(x,67)+leg(side,cx+side*21,51,x,62,-side*.17)
  }
 }else if(i===0){
  g+=screen(16,50,64,23)
  for(let x=21;x<78;x+=5)for(let y=57;y<71;y+=4)g+=b(x,y,1,1,steel)
  g+=path('M32 65L41 59 51 65 63 59',steel,1.5)
  let routePath='M32 65'
  route.forEach(([x,y],j)=>{
   if(j===0)return
   if(m.p>=j)routePath+='L'+x+' '+y
   else if(m.p>j-1)routePath+='L'+snap(m.x)+' '+snap(m.y)
  })
  if(t>6&&t<58)g+=path(routePath,lime,1.8)
  route.forEach(([x,y],j)=>{
   const dt=t-presses[j],done=dt>=0&&t<58
   if(dt>=0&&dt<4)g+='<circle cx="'+x+'" cy="'+y+'" r="'+(3+.55*dt)+'" fill="none" stroke="'+lime+'" opacity="'+(1-dt/4)+'"/>'
   g+=b(x-3,y-3,6,6,ink)+b(x-2,y-2,4,4,done?lime:steel)+b(x-1,y-1,2,2,done?chalk:slate)
  })
  if(demoOutcome&&t>=42&&t<58)g+=path('M61 66l2 2 4-5',lime,2)
  const pen=kaplanGrip(m),u=m.reach
  g+=shade(75,66)+leg(1,cx+21,51+cy,75,61,-.12)
  g+=leg(-1,cx-21+u*5,51+.65*u-.5*m.lift,pen.x-2,pen.y,.15+1.23*u,.1,true)
  g+=drawStylus(pen)
 }else if(i===1){
  g+=screen(12,47,72,26)
  let records=''
  for(let j=0;j<3;j++){
   const y=55+j*6.5,c=j===1&&m.match?lime:glint
   records+=b(19,y-1,3,2,c)+b(26,y-1,10+j,2,c)+b(39,y-1,6,2,steel)+b(48,y-1,12-j,2,c)+b(64,y-1,8,2,steel)
  }
  const x=snap(m.x),y=snap(m.y)
  g+=b(16,y-3,64,6,'#1c424b')+records
  if(demoOutcome&&m.match)g+=path('M75 61l2 2 3-4',lime,1.6)
  const hx=x+17.5-.13*(x-34),hy=63+.33*(y-55)
  g+=shade(21,66)+leg(-1,cx-22,50+cy,21,61,.05)
  const bar='M'+x+' '+y+'L'+snap(hx+4)+' '+snap(hy+1)
  g+=path(bar,ink,5)+path(bar,steel,3)+path(bar,glint,1)
  g+=shade(hx,hy+4,.56)+leg(1,cx+21,51+cy,hx,hy,-.21-(51-x)*.04,.15,true)
  g+=circle(x,y,9.3,ink)+circle(x,y,8,m.match?lime:ice)+circle(x,y,6.8,'#204653')
  g+='<defs><clipPath id="loupe"><circle cx="'+x+'" cy="'+y+'" r="6.6"/></clipPath></defs><g clip-path="url(#loupe)"><g transform="translate('+x+' '+y+') scale(1.6) translate('+(-x)+' '+(-y)+')">'+records+'</g></g>'
  g+=b(x-5,y-4,2,2,chalk)+b(x-4,y-5,3,1,chalk)
 }else if(i===2){
  for(let j=0;j<2;j++){
   const x=j?66:1
   g+=b(x+11,61,6,8,ink)+b(x+6,68,16,2,steel)+screen(x,36,29,30)
   for(let a=0;a<3;a++){
    const y=45+a*7,missing=demoOutcome&&j&&a===1,done=t>=[8,11,14][a]+j*15&&t<57
    g+=b(x+4,y,3,3,missing&&done?amber:done?lime:steel)
    if(!missing)g+=b(x+9,y,9-a*2,2,done?glint:steel)
    else for(let h of [9,12,15])g+=b(x+h,y,2,2,done?amber:steel)
    if(done&&!demoOutcome)g+=b(x+20,y,5,2,ice)
    if(demoOutcome&&done&&!missing)g+=path('M'+(x+20)+' '+(y+1)+'l2 2 3-4',lime,1.7)
   }
  }
  if(demoOutcome&&m.flag)g+=b(85,49,7,9,amber)+b(88,50,1,4,ink)+b(88,55,1,2,ink)
  for(let side of [-1,1]){
   const u=side===-1?m.l:m.r,xx=48+side*(9+9*u),yy=64-(side===1?8:11)*u-2*Math.sin(Math.PI*u)
   g+=shade(xx,69,1-u)+leg(side,cx+side*(14+u),52+u*1.5,xx,yy,side*(-.19+1.18*u),u*.4)
  }
 }else if(i===3){
  g+=b(80,57,4,9,ink)+b(74,65,16,2,steel)+screen(68,29,27,34)
  g+=b(72,36,19,23,'#d7e5d9')+b(74,38,10,2,slate)
  for(let j=0;j<4;j++){
   const n=Math.max(0,Math.min(4,m.n-j*4)),w=[0,3,7,10,j===3?11:14][n]
   if(w>0)g+=b(74,43+j*4,w,1,steel)
   if(n<4&&Math.floor(m.n/4)===j&&t%7<5)g+=b(74+w,42+j*4,1,3,ink)
  }
  if(demoOutcome&&m.n===16)g+=path('M85 38l1 2 3-4','#17806c',1.5)
  g+=b(14,56,61,17,ink)+b(15,57,59,15,steel)+b(16,58,57,13,slate)
  for(let j=0;j<3;j++)for(let a=0;a<10;a++){
   const lit=strokes.some(([start,k,row])=>k===a&&row===j&&t>=start&&t<start+1.5)
   g+=b(17+a*5+j,59+j*3,4,3,lit?color:glint)+b(17+a*5+j,61+j*3,4,1,lit?chalk:steel)
  }
  g+=b(32,70,23,1,glint)
  m.hands.forEach(([x,y,press],j)=>{
   const side=j?1:-1
   const base=cx+side*18,delta=x-base
   g+=shade(x,y+1,.32+press*.68)+leg(side,base+delta*.14,49+cy+.22*(y-59),x,y-5.4,delta*.037,press)
   if(press>.8)g+=b(snap(x-2),snap(y+1),4,1,color)
  })
 }else{
  const {up,x,y,speak}=m
  g+=screen(28,52,40,20)
  const volume=t<24?ease(t,0,4)-ease(t,18,24):speak?1:t>53?0:.15
  for(let j=0;j<16;j++){
   const h=round(volume*5*Math.abs(Math.sin(.42*t+j*4.6)*Math.cos(.27*t+j*.98)))
   g+=b(32+j*2,64-h,1,1+2*h,t<25?ice:lime)
  }
  g+=shade(74,67)+leg(1,cx+22,51,74,62,-.09)
  const liftX=x+(lean+2.6)*up,liftY=y+(dip+2.2)*up
  const elbowX=cx-21-9*up-1.6*Math.sin(Math.PI*up),elbowY=52-8*up
  g+=shade(23,67,1-up)
  front=leg(-1,elbowX,elbowY,liftX,liftY,-.12-3.48*up,up*.55)
  if(t<24){
   g+=group(-1,round(-3-2*ease(t,0,3)),poly(ink,'M2 5H18V19H14V23L9 19H2')+b(3,6,14,12,'#b4e1dc')+poly(slate,'M7 9V8H13V12L11 14H9V12L11 11V10H7')+b(9,15,2,2,slate))
  }else if(t<56){
   g+=poly(ink,'M74 6H96V21H83L78 25V21H74')+b(75,7,20,13,'#23514e')
   for(let j=0;j<3;j++)if(t>25+j*5)g+=b(78+j*5,12-Number(speak&&(t+j*2)%7<3),3,3,lime)
  }
 }
 return '<g shape-rendering="crispEdges" transform="translate(0 8)">'+g+kitBehind+front+straps(i,cx,cy)+head+(i===4?kitTop:kit)+'</g>'
}

// Display only. The caller supplies authoritative activity and owns visible status text.
const roster = new Map([
 ['planner',[0,'Kaplan']],['analyst',[1,'Goroch']],['challenger',[2,'Pirat']],
 ['report_writer',[3,'Mira']],['case_questions',[4,'Barbos']]
])
const media = window.matchMedia('(prefers-reduced-motion: reduce)')
const instances = new Set(), hosts = new WeakMap()
let serial=0, clock=null
function schedule(){
 const run = !document.hidden && !media.matches && [...instances].some(item=>item.playing())
 if(!run && clock!==null){ clearInterval(clock);clock=null }
 if(run && clock===null)clock=setInterval(()=>{
   for(const item of instances)if(item.playing())item.tick()
 },50)
}
document.addEventListener('visibilitychange',schedule)
media.addEventListener('change',()=>{ for(const item of instances)item.refresh();schedule() })
function mount(host,role,options={}){
 hosts.get(host)?.destroy()
 const meta=roster.get(role)
 if(!meta)return null
 const [id,name]=meta, scene=options.scene===true, sz=options.size===32?32:40
 const ns='vkAgent'+(++serial)+'-', reduceFrame=[35,18,21,28,12][id]
 const width=scene?240:sz, height=scene?210:sz
 const background=scene?mountain(id,96,84).replaceAll('sky'+id,ns+'sky'):''
 const vb=scene?'0 0 96 84':'0 0 48 48'
 host.innerHTML='<svg xmlns="http://www.w3.org/2000/svg" aria-hidden="true" focusable="false" width="'+width+'" height="'+height+'" viewBox="'+vb+'">'+background+'<g></g></svg>'
 const graphic=host.firstElementChild.lastElementChild
 let frame=0, working=false, visible=true, gone=false, previous=''
 function draw(){
  const t=media.matches?reduceFrame:frame
  const svg=scene?(working?workArt(id,t).replaceAll('loupe',ns+'loupe'):workArt(id,0,true)):avatar(id,working?t:-1)
  if(previous!==svg){graphic.innerHTML=svg;previous=svg}
 }
 const item={playing:()=>working&&visible,tick(){frame=(frame+.5)%60; draw()},refresh:draw}
 const observer=typeof IntersectionObserver!=='undefined'?new IntersectionObserver(entries=>{
   if(gone)return
   visible=entries[entries.length-1].isIntersecting
   schedule()
 }):null
 const api=Object.freeze({
  name,
  setWorking(active){
   if(gone||working===(active===true))return
   working=active===true;frame=0;draw();schedule()
  },
  destroy(){
   if(gone)return
   gone=true;instances.delete(item);hosts.delete(host);observer?.disconnect()
   host.replaceChildren();schedule()
  }
 })
 hosts.set(host,api);instances.add(item);observer?.observe(host);draw()
 return api
}
window.VolkCharacters=Object.freeze({mount,nameFor:role=>roster.get(role)?.[1]??null})

})();