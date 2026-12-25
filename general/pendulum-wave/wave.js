'use strict';
const $=id=>document.getElementById(id),tau=Math.PI*2,N=19;
const modes=[...document.querySelectorAll('#modes button')];
const jumps=[...document.querySelectorAll('[data-t]')];
let mode=0,selected=9,t=3.5,running=!matchMedia('(prefers-reduced-motion: reduce)').matches,last=0;
const count=i=>mode===1?30:mode===2&&i===9?39.5:30+i;
const lengthOf=i=>9.81*(60/(tau*count(i)))**2;
const pos=(i,s)=>Math.cos(tau*count(i)*s/60);
const colour=i=>mode===2&&i===9?'#ff718a':'hsl('+(174-i*8.1)+' 82% 70%)';
function line(c,x,y,a,b,col,w=1){c.strokeStyle=col;c.lineWidth=w;c.beginPath();c.moveTo(x,y);c.lineTo(a,b);c.stroke()}
function dot(c,x,y,r,col){c.fillStyle=col;c.beginPath();c.arc(x,y,r,0,tau);c.fill()}
function bead(c,x,y,r,i){
 const col=colour(i),g=c.createRadialGradient(x-r*.32,y-r*.43,r*.06,x,y,r*1.04);
 g.addColorStop(0,'white');g.addColorStop(.34,col);g.addColorStop(.81,col);g.addColorStop(1,'#163039');
 c.save();c.shadowBlur=r*1.3;c.shadowColor=col;dot(c,x,y,r,g);c.restore()
}
function context(id){
 const el=$(id),w=el.clientWidth,h=el.clientHeight,d=Math.min(devicePixelRatio,2);
 if(el.width!==Math.round(w*d)||el.height!==Math.round(h*d)){el.width=Math.round(w*d);el.height=Math.round(h*d)}
 const c=el.getContext('2d');c.setTransform(d,0,0,d,0,0);c.clearRect(0,0,w,h);return [c,w,h]
}
function draw(){
 const [c,w,h]=context('stage'),step=w/N,r=Math.min(16,step*.364),amp=h*.35;
 c.font='12px monospace';c.textAlign='center';
 for(let i=0;i<N;i++){
  let x=(i+.5)*step,y=s=>h*.48-amp*pos(i,s),on=i===selected;
  if(on){c.fillStyle='#b6ffe60c';c.fillRect(x-step*.46,0,step*.92,h-4)}
  line(c,x,y(0),x,h*.48+amp,on?'#85afac':'#23454a');
  line(c,x-3,h*.48,x+3,h*.48,'#648686');
  if($('trails').checked){
   for(let k=24;k>0;k--){
    let a=t-k*.012;if(a<0)continue;
    c.globalAlpha=(25-k)/45;line(c,x,y(a),x,y(a+.012),colour(i),r*.85)
   }c.globalAlpha=1
  }
  bead(c,x,y(t),r,i);
  if(on){c.beginPath();c.arc(x,y(t),r+3,0,tau);c.strokeStyle='white';c.lineWidth=1.3;c.stroke()}
  if(on||step>26||i===0||i===18){c.fillStyle=on?'white':'#92b1b3';c.fillText(i+1,x,h-6)}
 }
 const [b,W,H]=context('pair'),scale=H*.68;
 line(b,W*.1,12,W*.9,12,'#678587',3);
 for(let i of [0,18]){
  let x=W*(i===0?.27:.73),L=lengthOf(i),offset=.05*pos(i,t),u=x+scale*offset,v=12+scale*Math.sqrt(L*L-offset*offset);
  line(b,x,12,u,v,'#bdcfca',1.7);dot(b,x,12,3,'#eafbf7');bead(b,u,v,8,i);
  b.fillStyle=colour(i);b.textAlign='center';b.font='12px system-ui';b.fillText('#'+(i+1)+' · '+count(i)+'/min',x,H-5)
 }
 $('time').value=t;$('clock').textContent=t.toFixed(2)+' s';
}
function play(on){running=on;$('play').disabled=on;$('pause').disabled=!on}
function follow(i){
 selected=i;$('ball').value=i;
 $('length').textContent=(100*lengthOf(i)).toFixed(1)+' cm';
 $('cycles').textContent=count(i)+' swings/min';draw()
}
function describe(){
 let label=mode===1?'Every string has the same length, so all 19 balls stay together.':mode===2?'Watch ball 10. It makes half an extra swing each minute. Jump to 60 s.':'Each ball completes one more swing per minute than its left neighbour.';
 if(mode!==1){
  if(t===0)label='All the balls start together. Press Play and follow the highlighted lane.';
  if(t===15)label='Three rows appear. Some balls are crossing the centre in opposite directions.';
  if(t===30)label=mode===2?'Two rows and one outsider. Ball 10 is crossing the centre.':'Two rows! Every other ball is half a swing ahead of its neighbour.';
  if(t===60)label=mode===2?'Ball 10 is on the opposite side. The other 18 have returned together.':'Back together! Every ball has completed a whole number of swings.';
 }
 $('note').textContent=label
}
function seek(seconds){play(false);t=seconds;describe();draw()}
function setMode(m){
 mode=m;modes.forEach((b,i)=>b.setAttribute('aria-pressed',i===m));
 $('explain').textContent=m===1?'Both strings are the same length. The two balls finish each swing together. Switch to graded lengths to compare.':'The shorter string on the right swings faster. Watch how often it changes direction compared with the longer one. Both views use the same clock.';
 follow(m===2?9:selected);describe()
}
for(let i=0;i<N;i++)$('ball').add(new Option('#'+(i+1),i));
$('ball').onchange=e=>follow(+e.target.value);
$('stage').onclick=e=>follow(Math.min(18,Math.max(0,Math.floor(e.offsetX/$('stage').clientWidth*N))));
modes.forEach((b,i)=>b.onclick=()=>setMode(i));
jumps.forEach(b=>b.onclick=()=>seek(+b.dataset.t));
$('reset').onclick=()=>seek(0);$('pause').onclick=()=>seek(t);
$('play').onclick=()=>{if(t>=60)t=0;play(true);$('note').textContent=['Follow one ball to see how the sideways wave forms.','All 19 balls keep the same pace.','Ball 10 is slightly faster than before.'][mode]};
$('time').oninput=e=>seek(+e.target.value);$('trails').onchange=draw;
const quiz=[
 ['With graded lengths, how many rows will you see at 30 seconds?',['One','Two','Three'],1,0,30,'At half a minute, even swing counts put balls at the start. Odd counts put them at the opposite end.'],
 ['What happens if every string has the same length?',['One row','A faster wave','Random motion'],0,1,4,'Every ball takes the same time to complete a swing. Press Play to see them stay together.'],
 ['In One misfit, where will ball 10 be after a minute?',['With the others','In the middle','Opposite them'],2,2,60,'It completes 39½ swings. The extra half swing puts it on the opposite side.']
];
let q=0;
function ask(){
 let [question,choices,answer,m,s,reason]=quiz[q];$('question').textContent=question;$('feedback').textContent='';$('answers').replaceChildren();
 choices.forEach((name,i)=>{let b=document.createElement('button');b.textContent=name;
 b.onclick=()=>{
  for(let a of $('answers').children)a.setAttribute('aria-pressed',a===b);
  setMode(m);seek(s);$('feedback').textContent=(i===answer?'Exactly! ':'Look at the paused pattern. ')+reason;
  $('stage').scrollIntoView({block:'nearest'})
 };$('answers').append(b)})
}
$('next').onclick=()=>{q=(q+1)%quiz.length;ask()};
function animate(now){
 let dt=Math.min(.15,(now-last)/1000);last=now;
 if(running&&!document.hidden){
  t=Math.min(60,t+dt*Number($('speed').value));draw();if(t===60){play(false);describe()}
 }
 requestAnimationFrame(animate)
}
window.addEventListener('resize',draw);document.addEventListener('visibilitychange',()=>last=performance.now());
ask();setMode(0);play(running);requestAnimationFrame(animate)
