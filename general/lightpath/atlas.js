
let c=document.getElementById('sky').getContext('2d');const $=s=>document.getElementById(s),pi=Math.PI,tau=2*pi,{cos,sin,sqrt,log10}=Math,ly=9.46073e12,au=149597871;
const views=[
['Universe','Observable universe','Light takes time to reach us. The farther we look, the further back in time we see. Watch the gaps between distant galaxies grow as space expands. Bound groups stay together.','~2 trillion','galaxies in one estimate','Galaxy evolution'],
['Local Group','The Local Group','Gravity holds our galactic neighbourhood together. Light from Andromeda began its journey to us before modern humans existed.','2.5 million years','for light to reach us from Andromeda','Galaxy motion'],
['Milky Way','Milky Way','Follow the Sun around the centre. Stars nearer the centre generally complete a lap sooner. The spiral pattern moves at its own speed.','~100,000 light-years','across the bright stellar disc','Galaxy evolution'],
['Stars','Nearby stars','As you move sideways, closer stars appear to shift more. This is called parallax. Even at the speed of light, a trip from the Sun to its nearest stellar neighbour takes over four years.','4.25 light-years','from the Sun to Proxima Centauri','Star life cycle'],
['Planets','Solar system','Four rocky worlds orbit close to the Sun. Beyond the asteroid belt are two gas giants and two ice giants. Tap a planet to see how fast it moves.','8 min 19 sec','for sunlight to reach Earth','Orbit speeds'],
['Earth','Earth & Moon','Watch Earth spin about 27 times as the Moon completes one orbit. In reality, about 30 Earths fit across the gap between their centres.','384,400 km','average centre-to-centre distance','Moon motion']
];
const planets=['Mercury','Venus','Earth','Mars','Jupiter','Saturn','Uranus','Neptune'],radii=[.387,.723,1,1.524,5.203,9.537,19.19,30.07],vel=[47.4,35,29.8,24.1,13.1,9.7,6.8,5.4],period=[88,224.7,365.25,687,4333,10759,30687,60190],cols=['#bfada0','#ffd991','#519bf7','#ef754d','#eac291','#f1d697','#86dedf','#486bff'];
const stars=[['Sun',0,0,0],['Proxima Centauri',4.246,217.43,-62.68],['Barnard’s Star',5.96,269.45,4.69],['Sirius',8.6,101.29,-16.72],['Wolf 359',7.86,164.12,7],['Epsilon Eridani',10.5,53.23,-9.46],['Tau Ceti',11.91,26,-15.94]];
const galaxies=[['Milky Way',0,0,0],['Andromeda',2.5,10.68,41.27],['Triangulum',2.73,23.46,30.66],['Large Magellanic Cloud',.163,80.89,-69.76],['Small Magellanic Cloud',.2,13.19,-72.83]];
const groups={'Galaxies':galaxies,'Stars':stars,'Planets':[['Sun',0],...planets.map((n,i)=>[n,radii[i]])],'Earth & Moon':[['Earth',0],['Moon',384400]]};
let level=2,W,H,X,Y,R,mob,seed,items=[],pick=-1;
function random(){seed=(Math.imul(seed,1664525)+1013904223)>>>0;return seed/4294967296}
function normal(){return random()+random()+random()-1.5}
function circle(x,y,r,color){c.fillStyle=color;c.beginPath();c.arc(x,y,r,0,tau);c.fill()}
function glow(x,y,r,color){let g=c.createRadialGradient(x,y,0,x,y,r);g.addColorStop(0,color);g.addColorStop(1,'transparent');circle(x,y,r,g)}
function spiral(x,y,r,tilt,flat,dense=false){
c.save();c.translate(x,y);c.rotate(tilt);c.scale(1,flat);glow(0,0,r*1.35,'#4069bc69');glow(0,0,r*.65,'#ffbb7a73');
let n=dense?54000:r>45?4000:160;
for(let i=0;i<n;i++){let d=random(),a=(i%4)*pi/2+4.7*Math.pow(d,.77)+normal()*.43,b=(d+normal()*.09)*r,u=cos(a)*b,v=sin(a)*b;
if(i%6==0){u=normal()*r;v=normal()*r}
let hot=d<.24||random()<.1;
if(dense&&i%33==2)glow(u,v,random()*r*.135,hot?'#ffb77c35':'#628efe36');
circle(u,v,(.2+random()**5*1.45)*Math.min(1,r/65),hot?'#ffe7be99':i%7?'#b5d8ff88':'#f5f8ffdf')}
glow(0,0,r*.27,'#ffe0a4');glow(0,0,r*.12,'#fff6e5');glow(0,0,r*.045,'white');c.restore()}
function ball(x,y,r,col,i){
c.save();c.translate(x,y);if(i===5){c.strokeStyle='#f9dcacb5';c.lineWidth=r*.28;c.beginPath();c.ellipse(0,0,1.65*r,.46*r,-.28,0,tau);c.stroke()}
circle(0,0,r,col);c.clip();if(i==2){for(let [a,b] of [[-.45,-.45],[.48,-.52],[.13,.05],[-.38,.39]])for(let j=0;j<290;j++)circle((a+normal()*.32)*r,(b+normal()*.44)*r,r*.065,'#73ba87');for(let j=0;j<100;j++)circle(normal()*r,normal()*r,r*.1,'#ffffff32')}
if(i==4||i==5)for(let j=-9;j<10;j++){c.fillStyle=j%2?'#a053383d':'#fff8dd77';c.fillRect(-r,j*r/10,2*r,r*.085)}
let g=c.createRadialGradient(-r*.45,-r*.5,0,0,0,r*1.1);g.addColorStop(0,'#ffffff60');g.addColorStop(.45,'transparent');g.addColorStop(1,'#010520ee');circle(0,0,r,g);c.restore()}
function add(n,x,y,dx,dy,f){items.push([n,x,y,dx,dy,f])}
function light(k){let s=k/299792.458;return s<60?s.toFixed(2)+' seconds':s<3600?(s/60).toFixed(2)+' minutes':s<86400?(s/3600).toFixed(2)+' hours':(k/ly).toLocaleString('en',{maximumSignificantDigits:4})+' years'}
function fmt(k){return k.toLocaleString('en',{maximumSignificantDigits:4})}

const reduced=matchMedia('(prefers-reduced-motion: reduce)').matches;
let running=!reduced,sec=0,frames=[],discCache=new Map(),bg,film=false,hold=false;
$('speed').onchange=()=>draw();function toggle(){ $('play').disabled=running;$('pause').disabled=!running }
toggle();$('play').onclick=()=>{running=true;toggle()};$('pause').onclick=()=>{running=false;toggle()};$('rewind').onclick=()=>{sec=0;draw()};
$('pins').onpointerdown=()=>hold=true;window.addEventListener('pointerup',()=>hold=false);window.addEventListener('pointercancel',()=>hold=false);
function surface(w,h){let a=document.createElement('canvas');a.width=w;a.height=h;return a}
function disk(x,y,r,tilt,flat,angle,key){
 let layer=discCache.get(key);
 if(!layer){let n=key===0?1100:360;layer=surface(n,n);let old=c;c=layer.getContext('2d');seed=231+key;spiral(n/2,n/2,n*.38,0,1,key===0);c=old;discCache.set(key,layer)}
 c.save();c.translate(x,y);c.rotate(tilt);c.scale(1,flat);c.rotate(angle);let b=r/.76;c.drawImage(layer,-b,-b,2*b,2*b);c.restore()
}
function earth(x,y,r){
 glow(x,y,r*1.24,'#1887ff');circle(x,y,r*1.02,'#7dd6ff');circle(x,y,r,'#095396');c.save();c.translate(x,y);c.beginPath();c.arc(0,0,r,0,tau);c.clip();c.rotate(-.41);
 let phase=sec*tau, project=(a,b)=>[r*sin(a)*cos(b),r*sin(b)];
 seed=42;
 for(let i=0;i<3700;i++){
 let j=i%8,a=j*.83+normal()*.45-phase,b=sin(j*3.9)*.65+normal()*.52;
 if(cos(a)<0)continue;let [u,v]=project(a,b);circle(u,v,r*.044*sqrt(cos(a)),i%6?'#4ba886':'#b3bc71')}
 for(let i=0;i<1300;i++){let a=random()*tau-phase*.98,b=sin(a*3+phase*2.94)*.25+normal()*.22+(i%4-1.5)*.53;if(cos(a)>0)circle(...project(a,b),r*.036,'#fff5')}
 c.rotate(.41);let g=c.createLinearGradient(-r,0,r,0);for(let [n,k] of [[0,'#9accffaa'],[.37,'#ffffff00'],[.52,'#021431aa'],[.7,'#020b20f7'],[1,'#011128']])g.addColorStop(n,k);circle(0,0,r,g);c.restore()
}
function draw(){
seed=734;items=[];let box={width:$('space').clientWidth,height:$('space').clientHeight};W=box.width;H=box.height;mob=W<=800;let d=Math.min(devicePixelRatio,1.75);if(!bg){$('sky').width=W*d;$('sky').height=H*d;c.setTransform(d,0,0,d,0,0);bg=surface($('sky').width,$('sky').height);let old=c;c=bg.getContext('2d');c.scale(d,d);X=W*(mob?.5:.663);Y=mob?(H+190)/2:H*.49;R=Math.min(W*(mob?.435:.284),(H-(mob?226:52))*.51);
glow(X,Y,R*1.65,'#142652');for(let i=0;i<W*H/360;i++){let x=random()*W,y=random()*H;c.globalAlpha=random()*.72;circle(x,y,.28+random()**6*1.15,'#ddeaff');if(i%45==0)glow(x,y,5,'#a6d6ff80')}c.globalAlpha=1;c=old}
c.clearRect(0,0,W,H);c.drawImage(bg,0,0,W,H);
let time=sec*[1,1,10,1,10,1][level];
$('elapsed').textContent=['Expanding space','Galaxies in motion',time.toFixed(1)+' million years','Moving viewpoint','Day '+time.toFixed(1),'Day '+time.toFixed(1)][level];
$('rate').textContent=['Illustrative expansion','Illustrative rotation','10 million yr / s','Parallax demo','10 days / s','1 day / s'][level]+($('speed').value!='1'?' ×'+$('speed').value:'');

let pos=(x,y)=>[X+x*R,Y+y*R];
if(level===0){
seed=552;for(let i=0;i<440;i++){let a=random()*tau,f=(random()+sec*.019)%1,r=R*.13*Math.pow(10,f),size=R*(.014+random()**4*.089),tilt=random()*pi,flat=.19+random()*.75;c.globalAlpha=Math.min(1,f*6,(1-f)*8);let prev=seed;disk(X+cos(a)*r,Y+sin(a)*r,size,tilt,flat,0,1+i%4);seed=prev}c.globalAlpha=1;
for(let [n,x,y,f] of [['Local Group',0,.05,'Our galaxy belongs to this small family. Zoom in to meet its neighbours.'],['Virgo Cluster',.39,-.57,'A collection of galaxies roughly 54 million light-years away.'],['Coma Cluster',-.46,.53,'Around 320 million light-years away.']]){let [u,v]=pos(x,y);seed=75;for(let i=0;i<24;i++)disk(u+normal()*R*.18,v+normal()*R*.18,random()*12,random()*3,.65,0,1);add(n,u,v,0,-36,f)}}
if(level==1){galaxies.forEach(([n,d],i)=>{let [x,y]=pos(...[[.26,.12],[-.43,-.58],[.62,-.54],[-.49,.42],[.31,.76]][i]);disk(x,y,R*[.32,.38,.19,.13,.09][i],[-.4,.5,-.3,.4,.7][i],i===1?.32:.7,sec*[-.21,.15,-.32,.26,.34][i],i+1);add(n,x,y,0,i<3?-Math.max(33,R*.23):32,d?fmt(d*1e6)+' light-years from us. '+(i>2?'A small companion of the Milky Way.':'A spiral galaxy in our Local Group.'):'Our home galaxy. Zoom in to find the Sun. Solar systems are tiny compared with the gaps between galaxies.')})}
if(level==2){let phi=-time*tau/230,pattern=phi*.73;
disk(X,Y,R*1.09,-.39,.69,pattern,0);
function plane(a,r){let u=cos(a)*r,v=sin(a)*r*.69;return pos(u*cos(.39)+v*sin(.39),-u*sin(.39)+v*cos(.39))}
seed=333;c.save();c.globalCompositeOperation='lighter';
for(let i=0;i<1900;i++){let r=.093+random()*.94,a=random()*tau+phi*.52/r,[u,v]=plane(a,r);c.fillStyle=i%9?'#aacedf93':'#ffda99';c.fillRect(u,v,i%7?1:2,1)}
c.restore();c.save();c.translate(X,Y);c.rotate(-.39);c.scale(1,.69);c.setLineDash([3,6]);c.strokeStyle='#82f3e992';c.beginPath();c.arc(0,0,R*.52,0,tau);c.stroke();c.restore();
add('Galactic centre',X,Y,-R*.42,-R*.39,'Sagittarius A*, a supermassive black hole, lies at the heart of our galaxy.');
let [x,y]=plane(phi+.24,.52);glow(x,y,19,'#ffbc47');circle(x,y,4,'white');add('Sun',x,y,(x>X?1:-1)*R*.18,(y>Y?1:-1)*R*.26,'About 26,000 light-years from the centre. Our solar system travels around it at about 230 km/s, taking roughly 230 million years per orbit.');
add('Orion Spur',...plane(pattern+.77,.55),R*.06,R*.32,'A small branch between the Sagittarius and Perseus arms. The Sun is here today. Stars can move through spiral arms.');
add('Spiral arm',...plane(pattern+3.28,.79),R*.02,R*.29,'Gas gathers here and new stars form. Young, hot stars give spiral arms a blue glow.')}
if(level==3){stars.forEach(([n,d],i)=>{let [x,y]=pos(...[[0,0],[-.46,-.53],[.51,-.6],[-.67,.18],[.61,.1],[-.4,.68],[.49,.67]][i]);x+=sin(sec*.37)*R*.19/(1+d*.19);y+=cos(sec*.37)*R*.13/(1+d*.19);let col=['#ffd977','#ff7651','#ff967a','#a4ccff','#ff6c49','#ffaf61','#ffe492'][i];glow(x,y,i===0?55:26,col);circle(x,y,i===0?9:3,'white');add(n,x,y,0,i===1||i===2?-30:31,d?d+' light-years from the Sun. '+['','Our closest stellar neighbour is a red dwarf.','A red dwarf that moves quickly across our sky.','The brightest star in our night sky.','A faint, cool red dwarf.','An orange star with a dusty disc.','A star slightly cooler than the Sun.'][i]:'Our star is about 4.6 billion years old. Its gravity keeps the planets in orbit.')})}
if(level==4){
for(let i=0;i<8;i++){let r=R*(.235+i*.105);c.strokeStyle='#adccff40';c.beginPath();c.arc(X,Y,r,0,tau);c.stroke()}
glow(X,Y,R*.27,'#ff923a');circle(X,Y,R*.08,'#ffda78');add('Sun',X,Y,0,32,'The Sun holds about 99.8% of the mass of our solar system.');
planets.forEach((n,i)=>{let a=[-2.7,-.85,.17,2.45,-1.78,.96,3.04,-.49][i]-time*tau/period[i],r=.235+i*.105,[x,y]=pos(r*cos(a),r*sin(a));c.save();c.translate(X,Y);c.strokeStyle=cols[i]+'99';c.lineWidth=2;c.beginPath();c.arc(0,0,R*r,a,a+Math.min(1.45,140/period[i]));c.stroke();c.restore();ball(x,y,R*[.022,.032,.035,.027,.072,.058,.045,.044][i],cols[i],i);add(n,x,y,0,[ -31,-32,34,34,-38,39,34,-34][i],fmt(radii[i]*au)+' km from the Sun on average. Light takes '+light(radii[i]*au)+'. Orbital speed ≈ '+vel[i]+' km/s. One year lasts '+period[i].toLocaleString('en')+' Earth days.')})}
if(level==5){let x=X,y=Y,a=-time*tau/27.32-.34,[u,v]=pos(cos(a)*.88,sin(a)*.65);c.strokeStyle='#99cef975';c.beginPath();c.ellipse(X,Y,R*.88,R*.65,0,0,tau);c.stroke();earth(x,y,R*.355);ball(u,v,R*.097,'#ccc8be',-1);add('Earth',x,y,0,R*.48,'Earth spins once per day in this model. Sunlight reaching you now left the Sun about eight minutes ago.');add('Moon',u,v,0,(v>Y?1:-1)*R*.2,'About 3,475 km across. A radio message from Earth takes about 1.28 seconds to get here.')}
let occupied=[];
items.forEach(([name,x,y,dx,dy],i)=>{let b=$('pins').children[i];if(!b){b=document.createElement('button');b.className='pin';b.textContent=name;b.onclick=()=>detail(i);$('pins').append(b);b.w=b.offsetWidth/2;b.h=b.offsetHeight/2}
let w=b.w,h=b.h,l,t,best=Infinity;
for(let j=0;j<60;j++){let f=j?Math.ceil(j/12)*Math.max(29,h*2+3):0,A=j*pi/6,
u=Math.min(W-w-4,Math.max((mob?4:W*.34)+w,x+dx+f*cos(A))),
v=Math.min(H-h-25,Math.max((mob?203:5)+h,y+dy+f*sin(A))),
score=f+occupied.filter(([a,b,z])=>Math.abs(a-u)<w+z+3&&Math.abs(b-v)<2*h+3).length*1000+items.filter(o=>Math.abs(o[1]-u)<w+6&&Math.abs(o[2]-v)<h+7).length*180;
if(score<best){best=score;l=u;t=v}if(score===0)break}
occupied.push([l,t,w]);b.style.left=l+'px';b.style.top=t+'px';c.strokeStyle='#c4e6ff90';c.beginPath();c.moveTo(x,y);c.lineTo(l,t);c.stroke();if(level!==4&&level!==5)circle(x,y,2,'#fff')})
}
function detail(i){pick=i;$('info').hidden=i<0;[...$('pins').children].forEach((b,j)=>b.classList.toggle('on',j===i));if(i>=0)$('info').innerHTML='<button aria-label="Close" id="hideFact">×</button><b>'+items[i][0]+'</b><br>'+items[i][5]}
function go(i,animate=true){level=Math.max(0,Math.min(i,5));sec=0;bg=null;$('pins').replaceChildren();let v=views[level];detail(-1);$('num').textContent='Scale 0'+(level+1)+' / 06';['title','story','stat','sub','learn'].forEach((k,i)=>$(k).textContent=v[i+1]+(i===4?'  ↗':''));$('steps').innerHTML=views.map((v,i)=>'<button class="'+(i===level?'on':'')+'" data-level="'+i+'">'+v[0]+'</button>').join('');$('back').disabled=!level;$('next').textContent=level===5?'↺  Back to universe':'Zoom in  +';$('hint').textContent='Tap a label  ·  '+['Illustrative deep field','Positions schematic','Artist’s view · selected features','Selected stars · positions schematic','Orbits compressed · worlds enlarged','Illustration · gap shortened'][level];draw();if(animate&&!matchMedia('(prefers-reduced-motion: reduce)').matches)$('space').animate([{opacity:.1,transform:'scale(.79)'},{opacity:1,transform:'scale(1)'}],450)}
$('space').style.animation='none';$('next').onclick=()=>go((level+1)%6);$('back').onclick=()=>go(level-1);
let last=0,total=0;onwheel=e=>{if($('pop').open||e.ctrlKey)return;if(Date.now()-last<700)return;total+=e.deltaY;if(Math.abs(total)>45){go(level+Math.sign(total));last=Date.now();total=0}};
onkeydown=e=>{if($('pop').open)return;if(['ArrowRight','+','='].includes(e.key))go(level+1);if(['ArrowLeft','-'].includes(e.key))go(level-1);if(e.key==='Escape')detail(-1)};
let start; $('space').ontouchstart=e=>start=e.touches[0].clientX;$('space').ontouchend=e=>{let d=start-e.changedTouches[0].clientX;if(Math.abs(d)>65)go(level+Math.sign(d))};
function modal(title,content){$('body').innerHTML='<h2>'+title+'</h2>'+content;$('pop').showModal()}
function options(a){return a.map(n=>'<option>'+n+'</option>').join('')}
$('measure').onclick=()=>{modal('How far apart?','<label>Explore<select id=group>'+options(Object.keys(groups))+'</select></label><div class=row><label>From<select id=from></select></label><label>To<select id=to></select></label></div><div id=angle><label>Angle at the Sun · <span id=deg></span><input type=range min=0 max=180 value=90 id=phase></label></div><div id=answer aria-live=polite></div><div id=bar></div><div id=note></div><p id=method></p>');$('group').selectedIndex=[0,0,0,1,2,3][level];$('group').onchange=reset;['from','to','phase'].forEach(k=>$(k).oninput=calc);reset()}
function reset(){let list=groups[$('group').value];$('from').innerHTML=$('to').innerHTML=options(list.map(a=>a[0]));$('to').selectedIndex=$('group').selectedIndex==2?3:1;calc()}
function calc(){let g=$('group').selectedIndex,list=Object.values(groups)[g],a=list[$('from').selectedIndex],b=list[$('to').selectedIndex],rad=pi/180,theta=$('phase').value*rad,cosA=g<2?sin(a[3]*rad)*sin(b[3]*rad)+cos(a[3]*rad)*cos(b[3]*rad)*cos((a[2]-b[2])*rad):g==2?cos(theta):1;
let k=a===b?0:sqrt((a[1]-b[1])**2+2*a[1]*b[1]*(1-cosA))*[ly*1e6,ly,au,1][g];
$('angle').hidden=g!==2||!a[1]||!b[1]||a===b;$('deg').textContent=$('phase').value+'°';$('answer').textContent=k? (g<2?'≈ '+fmt(k/ly)+' light-years':'≈ '+fmt(k)+' km'):'Same object';$('bar').style.width=Math.min(100,100*k/[3e6*ly,24*ly,61*au,384400][g])+'%';$('note').textContent=k?'Light travel time ≈ '+light(k)+'.':'Choose two different objects.';$('method').textContent=['Approximate 3D distances from sky directions and distances. Our position stands in for the Milky Way. Full bar = 3 million light-years.','Approximate 3D distances from sky directions and distances. Full bar = 24 light-years.','Model with circular orbits. Change the angle between two planets to try different positions. Full bar = 61 Earth–Sun distances.','Average separation. Full bar = 384,400 km.'][g]}
$('learn').onclick=()=>{
if(level==1||level==5){modal(views[level][5],level==1?'<p>Andromeda is approaching us along our line of sight at about 110 km/s. Gravity pulls galaxies together locally, even as space expands on much larger scales.</p><p>A future collision is possible, but the galaxies also move sideways. Small uncertainties make their distant future hard to predict.</p>':'<p>The Moon travels around Earth at about 1 km/s, taking 27.3 days to orbit relative to the stars. Tides also transfer energy to its orbit.</p><p>It drifts away by about 3.8 cm a year. At today’s rate that would add up to the length of a pencil in five years.</p>');return}
let star=level==3,orbit=level==4;
modal(views[level][5],'<canvas id=art width=840 height=300></canvas><label id=stage></label><input aria-label="Time" type=range id=time min=0 step=0.001 max='+(orbit?365:3)+' value=0><button id=movie>▶ Play</button> <button id=freeze>Ⅱ Pause</button><br><b id=epoch></b><p id=text></p><small>'+(orbit?'Circular model · spacing compressed':'Illustrative stages · time steps vary')+'</small>');
$('time').oninput=()=>{
let progress=+$('time').value,t=orbit?Math.floor(progress):Math.min(3,Math.floor(progress+.4)),z=$('art').getContext('2d');seed=83;z.clearRect(0,0,840,300);z.fillStyle='#fff';for(let j=0;j<300;j++)z.fillRect(random()*840,random()*300,1.5,1.5);
if(orbit){$('stage').textContent='Earth day '+t+' · drag to advance';z.translate(420,150);z.fillStyle='orange';z.beginPath();z.arc(0,0,12,0,tau);z.fill();planets.forEach((n,i)=>{let r=26+i*15,a=-progress*tau/period[i];z.strokeStyle='#587391';z.beginPath();z.arc(0,0,r,0,tau);z.stroke();z.fillStyle=cols[i];z.beginPath();z.arc(r*cos(a),r*sin(a),6,0,tau);z.fill()});z.resetTransform();$('epoch').textContent='Mercury '+(t/88).toFixed(2)+' laps · Earth '+(t/365.25).toFixed(2)+' · Neptune '+(t/60190).toFixed(3);$('text').textContent='Inner planets move faster and have shorter paths. Drag through one Earth year. The outermost dot barely moves.';return}
$('stage').textContent='Stage '+(t+1)+' / 4 · drag through time';
let [label,desc]=(star?[['Stellar nursery','Gravity pulls gas and dust together. A young star like the Sun takes tens of millions of years to settle down.'],['Main sequence','Hydrogen fuses into helium. The Sun spends roughly 10 billion years in this stage. Massive stars may burn through their fuel in only millions of years.'],['Red giant','In about five billion years the Sun will expand as it runs low on hydrogen in its core.'],['White dwarf','Outer layers float away. The hot core left behind cools for billions of years.']]:[['First few hundred million years','Gravity gathers gas in clumps. The first stars light up early galaxies.'],['First few billion years','Galaxies grow as they collect gas and merge. Collisions can trigger bursts of star formation.'],['Over billions of years','In some galaxies rotating gas settles into a disc. New stars light up spiral arms. Others grow into rounded galaxies.'],['Today · universe age ≈ 13.8 billion years','Galaxies still change. The Sun takes about 230 million years to circle our galaxy. A merger can take billions of years. This is one possible history.']])[t];$('epoch').textContent=label;$('text').textContent=desc;
z.save();z.translate(420,150);z.scale(1,star?1:.58);z.globalCompositeOperation='lighter';
let q=progress,smooth=u=>{u=Math.min(1,Math.max(0,u));return u*u*(3-2*u)},mix=(a,b,v)=>a+(b-a)*v;
for(let j=0;j<8400;j++){
 let a=random()*tau,d=random(),x,y;
 if(star){
 let gather=smooth(q),expand=smooth(q-1),shed=smooth(q-2),shell=j%5!==0;
 let radius=mix(mix(192,49,gather),107,expand);
 let r=mix(radius*sqrt(d),shell?130+normal()*26:11*sqrt(d),shed);
 a+=q*(.7+1.4*(1-d));x=r*cos(a);y=r*sin(a);
 z.fillStyle='hsla('+mix(mix(mix(267,44,gather),12,expand),195,shed)+',95%,'+(55+26*(1-d))+'%,'+(shell?.24-.14*shed:.38)+')'
 }else{
 let cl=j%5*tau/5+q*1.3,join=smooth(q),settle=smooth(q-1),arms=smooth(q-1.65);
 let theta=(j%3)*tau/3+4.7*d+normal()*(1.4-arms)+q*1.9;
 let span=210*d*(.28+.72*settle);
 let offset=mix(cos(cl)*205,(j%2?1:-1)*143*cos(q*2.9),join);
 x=span*cos(theta)+offset*(1-settle);
 y=span*sin(theta)+mix(sin(cl)*145,(j%2?1:-1)*104*sin(q*2.9),join)*(1-settle);
 z.fillStyle=d<.24?'#ffd49759':'#7db6ff55'
 }
 z.fillRect(x,y,2.4,2.4)
}z.restore()};
film=!reduced;let btn=$('movie'),slider=$('time');
function movieLabel(){btn.disabled=film;$('freeze').disabled=!film;btn.textContent=+slider.value>=+slider.max?'↺ Replay':'▶ Play'}
btn.onclick=()=>{if(+slider.value>=+slider.max)slider.value=0;film=true;movieLabel()};
$('freeze').onclick=slider.onpointerdown=slider.onkeydown=()=>{film=false;movieLabel()};movieLabel();slider.oninput()}
let prev=performance.now();
function loop(now){
 requestAnimationFrame(loop);
 if(now-prev<32)return;
 let dt=Math.min(.5,(now-prev)/1000);prev=now;
 if(document.hidden)return;
 if($('pop').open){
 if(lesson&&$('illustration')){
  if(lesson.playing){lesson.t=Math.min(10,lesson.t+dt);paintWord();
  if(lesson.t===10){lesson.playing=false;$('lessonPlay').disabled=false;$('lessonPause').disabled=true}}
  return
 }
 let slider=$('time');if(film&&slider){slider.value=Math.min(+slider.max,+slider.value+dt*(+slider.max>3?22:.165));slider.oninput();if(+slider.value>=+slider.max){film=false;$('movie').textContent='↺ Replay';$('movie').disabled=false;$('freeze').disabled=true}}return}
 if(running&&!hold){sec+=dt*+$('speed').value;draw()}
}
document.addEventListener('visibilitychange',()=>prev=performance.now());requestAnimationFrame(loop);
onresize=()=>{bg=null;$('pins').replaceChildren();draw();detail(pick)};go(2,false)

$('dismiss').onclick=()=>$('pop').close();
$('steps').onclick=e=>{if(e.target.dataset.level!==undefined)go(Number(e.target.dataset.level))};
$('info').onclick=e=>{if(e.target.id==='hideFact')detail(-1)};

// Short vocabulary lessons. The sky and lesson clocks run independently.
const lessons=[
 ['Universe','The universe is all of space and time, including everything in it. Earth, the Sun and every galaxy are part of it.','Watch the gaps grow between distant groups of galaxies as space expands.','Which contains the other two?',['A star','The universe','A galaxy'],1,'Every star and galaxy is part of the universe.'],
 ['Galaxy','A galaxy is a huge family of stars, gas and dust held together by gravity. Our galaxy is the Milky Way.','Follow the gold star around the centre of a spiral galaxy.','What keeps a galaxy together?',['Gravity','Sunlight','Wind'],0,'Gravity pulls matter together, even across enormous distances.'],
 ['Star','A star is a hot ball of gas that makes its own light. Deep inside the Sun, hydrogen joins together to make helium and release energy.','The light spreads out in every direction. The rings help you follow its journey.','Which one makes its own sunlight?',['Earth','The Moon','The Sun'],2,'The Sun is a star. Earth and the Moon reflect its light.'],
 ['Orbit','An orbit is the path one object follows around another. Gravity bends its path while it keeps moving forwards.','The inner planet has a shorter path and moves faster. Count its laps.','Which finishes a lap first?',['Inner planet','Outer planet'],0,'The closer planet travels faster around the same star and covers less distance.'],
 ['Planet','A planet is a world like Earth that travels around a star. We see planets in the night sky because they reflect sunlight.','Watch the planet spin while its star lights up one side.','What makes day turn into night?',['Earth spinning','The Sun switching off'],0,'As Earth turns, your part of the planet faces away from the Sun.'],
 ['Moon','A moon is a natural object that orbits a planet or another small world. Earth has one Moon.','The Sun always lights half the Moon. From Earth we see different amounts of that bright half.','Why does the Moon usually change shape in our sky?',['It shrinks','Our viewing angle changes'],1,'The Moon stays round. The part of its sunlit half we can see changes.'],
 ['Light-year','A light-year is the distance light travels in one year. That is about 9.46 trillion kilometres.','One year compressed into 10 seconds. Each tick marks three months of travel.','What does a light-year measure?',['Time','Speed','Distance'],2,'It tells us how far light goes. Light from four light-years away takes four years to reach us.']
];
let lesson=null;
function showWord(index){
 const [word,meaning,caption,question,choices,correct,why]=lessons[index];
 if(!$('pop').open)modal('Space words','<div id="wordPanel"></div>');
 const panel=$('wordPanel');
 panel.innerHTML='<select aria-label="Choose a space word" id="wordChoice">'+options(lessons.map(l=>l[0]))+'</select>'+
 '<div id="letters" aria-hidden="true"><canvas id="sparkles" width="840" height="180"></canvas></div>'+
 '<p>'+meaning+'</p><canvas id="illustration" width="840" height="244" role="img" aria-label="'+caption+'"></canvas>'+
 '<p class="caption">'+caption+'</p><div class="row"><button id="lessonPlay">▶ Play</button><button id="lessonPause">Ⅱ Pause</button><button id="again" aria-label="Replay letters and diagram">↺</button><button id="newWord">Next →</button></div>'+
 '<div id="answerBox"><h3>'+question+'</h3><div class="row" id="answers"></div><p role="status" class="feedback" id="response"></p></div>';
 $('wordChoice').selectedIndex=index;
 $('wordChoice').onchange=e=>showWord(e.target.selectedIndex);
 $('newWord').onclick=()=>{showWord((index+1)%lessons.length);$('wordChoice').focus()};
 const letters=Array.from(word.toUpperCase(),ch=>{let span=document.createElement('i');span.textContent=ch;$('letters').append(span);return span});
 choices.forEach((ch,i)=>{
  const b=document.createElement('button');b.textContent=ch;
  b.onclick=()=>{for(let a of $('answers').children)a.setAttribute('aria-pressed',String(a===b));
  $('response').textContent=i===correct?'Correct! '+why:'Try again. '+why;
  $('response').scrollIntoView({block:'nearest'})};
  $('answers').append(b)
 });
 let sky=$('sparkles').getContext('2d');
 for(let j=1;j<120;j++){sky.fillStyle=j%3?'#5e85ac':'#cefcff';sky.fillRect(j*277%840,j*j*17%179,j%3+1,j%3+1)}
 lesson={index,letters,t:reduced?10:0,playing:!reduced&&running,ctx:$('illustration').getContext('2d')};
 if(!lesson.playing)lesson.t=10;
 function play(on){lesson.playing=on;$('lessonPlay').disabled=on;$('lessonPause').disabled=!on}
 $('lessonPlay').onclick=()=>{if(lesson.t>=10)lesson.t=0;play(true)};
 $('lessonPause').onclick=()=>play(false);
 $('again').onclick=()=>{lesson.t=0;play(true)};
 play(lesson.playing);paintWord();$('pop').scrollTop=0;
}
$('words').onclick=()=>showWord(0);
$('pop').addEventListener('close',()=>{lesson=null});
function paintWord(){
 const {ctx:z,index:i,t,letters}=lesson;
 letters.forEach((l,j)=>{
  const u=Math.min(1,Math.max(0,(t-j*.175)/.78)),v=(1-u)**3;
  l.style.opacity=String(Math.min(1,.12+u*1.7));
  l.style.transform='translate('+v*70*sin(j*5)+'px,'+v*(j%2?50:-50)+'px) rotate('+v*65*cos(j)+'deg) scale('+(1-v*.76)+')';
  l.style.color=u<1?'#86f8e3':'#effdff'
 });
 z.clearRect(0,0,840,244);
 function dot(x,y,r,col){z.fillStyle=col;z.beginPath();z.arc(x,y,r,0,tau);z.fill()}
 function track(x,y,r,h){z.strokeStyle='#496782';z.lineWidth=2;z.beginPath();z.ellipse(x,y,r,h,0,0,tau);z.stroke()}
 function label(x,y,s){z.fillStyle='#dffaff';z.font='500 25px system-ui';z.textAlign='center';z.fillText(s,x,y)}
 function sun(x,y,r){let g=z.createRadialGradient(x,y,0,x,y,r*2);g.addColorStop(0,'#fffadc');g.addColorStop(.48,'#ffb43a');g.addColorStop(.51,'#fc9a3966');g.addColorStop(1,'#f5912200');dot(x,y,r*2,g)}
 for(let j=1;j<84;j++)dot(j*311%840,j*j*73%241,1.2,'#547189');
 const a=t*tau/10;
 if(i===0||i===1){
 for(let k=0;k<(i?1:5);k++){
 let x=420+(k===0?0:cos(k*pi/2+.47)*(140+22*t)),y=122+(k===0?0:sin(k*pi/2+.47)*(36+4*t)),size=i?220:54;
 for(let j=1;j<1500;j++){
 let r=(j*317%1501)/1501,b=(j%3)*tau/3+r*5+t*.33+.23*sin(j*19);
 dot(x+size*r*cos(b),y+size*.48*r*sin(b),i?1.85:1,r<.21?'#ffe6a4':'#89bdffaa')}
 sun(x,y,i?12:4);
 if(i){track(x,y,132,63);sun(x+132*cos(a),y+63*sin(a),9)}
 }}
 if(i===2){for(let j=0;j<6;j++)track(420,122,(t*68+j*65)%390,(t*68+j*65)%390);sun(420,122,58)}
 if(i===3){sun(420,122,25);[108,270].forEach((r,j)=>{track(420,122,r,r*.39);let b=a*(j?1:2.5**1.5);dot(420+r*cos(b),122-r*.39*sin(b),14,j?'#fcaa72':'#7fd5ff')})}
 if(i===4){sun(108,122,40);dot(490,122,96,'#347bf1');z.save();z.beginPath();z.arc(490,122,96,0,tau);z.clip();
 for(let j=0;j<540;j++){let lon=j%5*1.26+.42*sin(7*j)+a*2,lat=.65*sin(j%5*2)+.27*cos(j*4);if(cos(lon)>0)dot(490+96*sin(lon)*cos(lat),122+96*sin(lat),6,'#72c891')}
 let shade=z.createLinearGradient(465,0,516,0);shade.addColorStop(0,'#050d2400');shade.addColorStop(1,'#050d24ed');dot(490,122,96,shade);z.restore();label(318,131,'Day');label(672,131,'Night')}
 if(i===5){sun(66,122,32);track(342,122,100,100);dot(342,122,28,'#4599ff');let x=342-100*cos(a),y=122+100*sin(a);
 dot(x,y,18,'#444f65');z.fillStyle='#fff6db';z.beginPath();z.arc(x,y,18,pi/2,pi*1.5);z.fill();
 dot(667,100,76,'#253148');z.fillStyle='#fff6db';for(let v=-75;v<=75;v++){let r=sqrt(76*76-v*v);z.fillRect(667+(a<pi?r*cos(a):-r),100+v,r*(1-cos(a)),1.1)}label(667,218,'From Earth')}
 if(i===6){let f=t/10;z.fillStyle='#374965';z.fillRect(68,110,704,4);z.fillStyle='#7ef3df';z.fillRect(68,110,704*f,4);
 for(let k=0;k<=4;k++){z.fillRect(67+176*k,98,2,28);label(68+176*k,165,k*3+' mo')}
 sun(68+704*f,112,10);label(420,56,(9.46*f).toFixed(2)+' trillion km');label(420,220,'12 months = 1 light-year travelled')}
}
