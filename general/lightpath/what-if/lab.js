'use strict';
const $=id=>document.getElementById(id),z=$('view').getContext('2d'),tau=2*Math.PI,year=365.25;
const data=[
 {q:'What if Earth stopped spinning?',label:'Spin speed',ends:['Stopped','Twice as fast'],range:[0,2,.1],presets:[['Stop spin',0],['Half speed',.5],['Today',1],['Double',2]],camera:'Above the North Pole',metrics:['Noon to noon','Daylight at equator'],
 key:'The gold marker is a town on the equator. Watch it cross from sunlight into darkness.',
 model:'We measure spin against distant stars. Earth currently makes about 366.25 turns per 365.25-day orbit. Subtract one turn for the changing direction of sunlight to get the number of solar days. With zero spin the Sun moves across the sky the other way. The model assumes Earth has already settled into the new rotation.',
 quiz:['With zero spin, would the same side always face the Sun?',['Yes','No'],1,'Earth still moves around the Sun. Keeping one face towards it would take one turn per orbit.']},
 {q:'What if the Moon disappeared?',label:'Moon distance',ends:['Half as far','Twice as far'],range:[.5,2,.05],presets:[['No Moon',0],['Closer',.5],['Today',1],['Farther',2]],camera:'Tidal forces',metrics:['Moon’s tide force','Sun’s tide force'],
 key:'Blue shows the Moon’s tidal effect. Gold shows the Sun’s. The enlarged outlines show each effect separately.',
 model:'Both values use today’s lunar tidal force as 1×. The lunar effect scales as one divided by distance cubed. The Sun contributes about 0.46×. The diagram compresses the range of the bulges so both remain visible. Real tide heights depend on coastlines, water depth and timing. Changing distance assumes a new circular lunar orbit.',
 quiz:['At twice the distance, how strong is the Moon’s tidal effect?',['Half','A quarter','An eighth'],2,'Double the distance and divide the effect by 2 × 2 × 2. The Sun still causes tides.']},
 {q:'What if Earth moved farther from the Sun?',label:'Distance from Sun',ends:['Half as far','Twice as far'],range:[.5,2,.05],presets:[['Closer',.5],['Today',1],['Farther',1.5],['Double',2]],camera:'Solar system',metrics:['Sunlight received','Length of year'],
 key:'The dotted line marks today’s orbit. The blue path is your orbit. Watch the two worlds race.',
 model:'At distance d times today’s orbit, sunlight per unit area is 1 ÷ d². Kepler’s third law gives an orbital period of d raised to the power 1.5 in Earth years. We place Earth in a new circular orbit with the required speed. Sunlight alone cannot predict a planet’s temperature.',
 quiz:['At twice the distance, how much sunlight reaches Earth?',['Twice as much','Half','A quarter'],2,'Light spreads over a larger area. Twice as far means four times the area and one quarter of the light.']}
];
let mode=0,v=1,days=0,playing=!matchMedia('(prefers-reduced-motion: reduce)').matches,previous=0;
const nav=[...document.querySelectorAll('nav button')];
function button(parent,name,action){let b=document.createElement('button');b.textContent=name;b.onclick=action;$(parent).append(b);return b}
function setPlay(on){playing=on;$('play').disabled=on;$('pause').disabled=!on}
function choose(m){
 mode=m;let d=data[m];nav.forEach((b,i)=>b.setAttribute('aria-pressed',i===m));
 for(let [k,s] of Object.entries({question:d.q,label:d.label,camera:d.camera,key:d.key,model:d.model,metric:d.metrics[0],metric2:d.metrics[1],prompt:d.quiz[0],min:d.ends[0],max:d.ends[1],feedback:'',count:'EXPERIMENT 0'+(m+1)+' / 03'}))$(k).textContent=s;
 $('view').setAttribute('aria-label',d.q);$('presets').replaceChildren();$('choices').replaceChildren();
 d.presets.forEach(([name,n])=>button('presets',name,()=>change(n)));
 d.quiz[1].forEach((name,i)=>{let b=button('choices',name,()=>{
  for(let a of $('choices').children)a.setAttribute('aria-pressed',a===b);
  $('feedback').textContent=(i===d.quiz[2]?'Correct! ':'Have another go. ')+d.quiz[3]
 })});
 let range=$('slider');[range.min,range.max,range.step]=d.range;change(1)
}
function speed(){return mode===0?(v===0?year/12:.125):mode===1?2:year/14}
function change(n){
 v=n;days=0;const d=data[mode],absent=mode===1&&!v;
 $('slider').value=absent?1:v;$('slider').disabled=absent;
 [...$('presets').children].forEach((b,i)=>b.setAttribute('aria-pressed',d.presets[i][1]===n));
 $('value').textContent=absent?'Moon removed':(mode===0?v+'×':mode===1?Math.round(384400*v).toLocaleString('en-GB')+' km':(149.6*v).toFixed(1)+' million km');
 $('slider').setAttribute('aria-valuetext',$('value').textContent);
 let first,second,why;
 if(mode===0){
 let period=year/Math.abs((year+1)*v-1),duration=d=>d>3?+d.toFixed(1)+' days':+(24*d).toFixed(1)+' hours';
 first=duration(period);second=duration(period/2);
 why=v===0?'The town stays pointed towards the same stars. As Earth circles the Sun, it gets about six months of daylight followed by six months of darkness.':v===1?'One day is about 24 hours. Try Stop spin and watch the direction of sunlight change during one orbit.':v<1?'The town takes longer to turn back towards the Sun. Both day and night last longer.':'The town comes back into sunlight sooner. A faster spin makes shorter days and nights.'
 }else if(mode===1){
 first=(v?+(1/v**3).toFixed(3):0)+'×';second='≈ 0.46×';
 why=absent?'The tides continue! The Sun still pulls more strongly on the near side of Earth than the far side. Choose Today to bring the Moon back.':v===1?'The Moon has more than twice the Sun’s tidal effect. Watch the outlines line up, then turn at right angles as the Moon travels around Earth.':v<1?'The closer Moon pulls much more unevenly across Earth. At half the distance, its tidal effect is eight times as strong.':'Moving the Moon away weakens its tidal effect quickly. The Sun’s contribution stays the same.'
 }else{
 first=+(100/v**2).toFixed(1)+'%';second=Math.round(year*v**1.5).toLocaleString('en-GB')+' days';
 why=v===1?'The two paths match. Try Double to see why a more distant Earth would get less sunlight and take longer to finish one year.':v>1?'Sunlight spreads out on its way to Earth. A more distant world also travels more slowly around a larger path, so its year is longer.':'The closer world receives more sunlight per square metre. It also moves faster along a smaller orbit, making the year shorter.'
 }
 $('result').textContent=first;$('result2').textContent=second;$('why').textContent=why;
 $('rate').textContent=mode===0?(v?'3 h/s':'1 year / 12 s'):mode===1?'2 days/s':'1 year / 14 s';
 draw()
}
function circle(x,y,r,col){z.fillStyle=col;z.beginPath();z.arc(x,y,r,0,tau);z.fill()}
function ring(r,h,col,angle=0,dashed=false){z.save();z.lineWidth=3;z.strokeStyle=col;if(dashed)z.setLineDash([8,10]);z.beginPath();z.ellipse(0,0,r,h,angle,0,tau);z.stroke();z.restore()}
function glow(x,y,r,col){let g=z.createRadialGradient(x,y,0,x,y,r);g.addColorStop(0,col);g.addColorStop(1,'transparent');circle(x,y,r,g)}
function sun(x,y,r){glow(x,y,r*3.5,'#ff9948');circle(x,y,r,'#ffba59');glow(x-r*.2,y-r*.2,r*1.2,'#fff9cc')}
function text(x,y,s,col='#d5e4ff'){z.textAlign='center';z.fillStyle=col;z.font='500 27px system-ui';z.fillText(s,x,y)}
function world(x,y,r,a,light,marker=false){
 z.save();z.translate(x,y);glow(0,0,r*1.22,'#429dff');circle(0,0,r*1.02,'#94defd');circle(0,0,r,'#1778bc');z.clip();z.rotate(a);
 for(let i=0;i<5;i++){z.rotate(1.2566);z.fillStyle=['#6dd4a3','#7cbf87','#6ac4aa','#c7be79','#8fc69c'][i];z.beginPath();
 for(let j=0;j<64;j++){let p=tau*j/64,f=1+.2*Math.sin(p*5+i)+.13*Math.cos(p*9);z.lineTo(r*(.62+.24*f*Math.cos(p)),r*.31*f*Math.sin(p))}z.closePath();z.fill()}
 circle(0,0,r*.15,'#d1f2ff');z.rotate(light-a-6.283);
 let g=z.createLinearGradient(-r,0,r,0);g.addColorStop(0,'#020928eb');g.addColorStop(.48,'#03091cda');g.addColorStop(.55,'#081f4500');g.addColorStop(1,'#b7ffff50');circle(0,0,r,g);z.restore();
 if(marker){let u=x+r*.93*Math.cos(a),w=y+r*.93*Math.sin(a);circle(u,w,18,'#121728');circle(u,w,12,'#ffd768')}
}
let seed=133;function rand(){seed=seed*16807%2147483647;return seed/2147483647}
const stars=Array.from({length:480},()=>[rand()*1200,rand()*800,rand()*2+.4]);
function draw(){
 z.clearRect(0,0,1200,800);for(let [x,y,r] of stars)circle(x,y,r,'#98c1f877');
 $('clock').textContent=days<2?'Hour '+(days*24).toFixed(1):'Day '+days.toFixed(1);
 let orbit=-tau*days/year;
 if(mode===0){
 let light=Math.PI+orbit,spin=Math.PI+orbit*(year+1)*v;
 z.save();z.translate(600,400);z.rotate(orbit);sun(-321,0,53);
 for(let y=-120;y<=120;y+=60){z.fillStyle='#ffe19f66';z.fillRect(-255,y,115,3)}
 z.restore();world(600,400,193,spin,light,true);
 text(152,74,Math.cos(spin-light)>=0?'☀ Daylight':'☾ Night','#ffe5a5');
 text(600,775,v?'Gold dot  ·  Town on the equator':'Sun direction changes over one year')
 }else if(mode===1){
 let a=v?-tau*days/(27.32*v**1.5):0,r=206+140*v;
 z.save();z.translate(600,400);z.scale(1,.73);if(v)ring(r,r,'#263652',0,true);z.restore();
 let b=Math.atan2(.73*Math.sin(a),Math.cos(a)),s=orbit+Math.PI;
 if(v){let x=600+r*Math.cos(a),y=400+r*.73*Math.sin(a);circle(x,y,31,'#a6b2ca');circle(x-9,y+5,8,'#828ca4');circle(x+9,y-13,6,'#828ca4')}
 z.save();z.translate(600,400);
 if(v){let bulge=46*Math.log2(1+1/v**3);ring(155+bulge,145,'#67c7ff',b)}
 ring(141,117,'#ffc977',s,true);z.save();z.rotate(s);z.fillStyle='#ffc977';z.fillRect(168,-2,95,4);z.beginPath();z.moveTo(277,0);z.lineTo(251,-11);z.lineTo(251,11);z.fill();z.restore();z.restore();
 world(600,400,103,-tau*days*(1+1/year),s);
 text(600,52,v?'Moon  ·  '+v+'× usual distance':'Only solar tides remain','#80d8ff');
 text(600,778,'Gold  ·  Arrow points to Sun','#ffcf89')
 }else{
 let a=orbit/v**1.5,r=177*v;
 z.save();z.translate(600,400);z.scale(1.38,1);ring(177,177,'#acbcd8',0,true);ring(r,r,'#66dadb');z.restore();
 sun(600,400,42);
 if(v!==1)circle(600+244.26*Math.cos(orbit),400+177*Math.sin(orbit),11,'#dbe7ff');
 let x=600+1.38*r*Math.cos(a),y=400+r*Math.sin(a);
 world(x,y,26,0,Math.atan2(400-y,600-x));text(190,65,'Orbit  ·  '+v+'× today','#85f2e1')
 }}
nav.forEach((b,i)=>b.onclick=()=>choose(i));$('slider').oninput=e=>change(+e.target.value);
$('play').onclick=()=>setPlay(true);$('pause').onclick=()=>setPlay(false);$('reset').onclick=()=>choose(mode);
setPlay(playing);choose(0);
function frame(t){let dt=Math.min(.1,(t-previous)/1000);previous=t;if(playing&&!document.hidden){days+=dt*speed();draw()}requestAnimationFrame(frame)}
requestAnimationFrame(frame)
