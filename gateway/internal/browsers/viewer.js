"use strict";
const socketURL=document.querySelector('meta[name="socket"]').content;
const canvas=document.getElementById("screen"), context=canvas.getContext("2d");
const status=document.getElementById("status"), ends=document.getElementById("ends"), text=document.getElementById("text");
let secret=location.hash.slice(1);
try { history.replaceState(null,"",location.pathname); } catch { location.replace("#"); }
let ready=false, control=false, anyCharacter=false;
let pendingMove, lastMove=0;
const notice=document.getElementById("input-notice");
const keys=new Set();
const socket=new WebSocket(socketURL);
socket.binaryType="arraybuffer";
socket.onopen=()=>{socket.send(JSON.stringify({secret}));secret="";};
socket.onclose=()=>{ ready=false; status.textContent="This viewer ended. Open it again from the profile page while the session is running."; };
socket.onerror=()=>{ status.textContent="The viewer could not connect. Open it again from the profile page."; };
function send(input) {
 if(!input.pointer || input.pointer.button!==0)flushMove(true);
 if(ready && control && socket.readyState===WebSocket.OPEN)socket.send(JSON.stringify({input}));
}
socket.onmessage=async(event)=>{
 try {
  if(typeof event.data==="string") {
   const state=JSON.parse(event.data);
   if(state.left_out!==undefined){mark(state.left_out,late);return;}
   control=state.control===true;
   anyCharacter=state.any_character===true;
   ends.textContent="This session ends at "+new Date(state.ends_at).toLocaleString()+". Closing this view keeps it running. End and save it from the profile page.";
   return;
  }
  const data=event.data;
  if(!(data instanceof ArrayBuffer) || data.byteLength<17 || data.byteLength>1048592) throw new Error("picture");
  const header=new DataView(data), width=header.getUint32(0), height=header.getUint32(4), counter=header.getBigUint64(8).toString();
  if(width<1 || height<1 || width>4096 || height>4096 || width*height>8847360) throw new Error("size");
  const image=await createImageBitmap(new Blob([data.slice(16)],{type:"image/jpeg"}));
  try {
   if(image.width!==width || image.height!==height) throw new Error("dimensions");
   canvas.width=width; canvas.height=height;
   context.drawImage(image,0,0);
   flushMove(false);
  } finally { image.close(); }
  ready=true;
  status.textContent=control ? "Live. You control this browser." : "Live. Watching only.";
  socket.send(JSON.stringify({ack:counter}));
 } catch {
  ready=false; socket.close(1008,"invalid picture");
 }
};
const special={Backspace:65288,Tab:65289,Enter:65293,Escape:65307,Home:65360,ArrowLeft:65361,ArrowUp:65362,ArrowRight:65363,ArrowDown:65364,PageUp:65365,PageDown:65366,End:65367,Insert:65379,Delete:65535,Shift:65505,Control:65507,Alt:65513,Meta:65515};
function symbol(key) { const points=Array.from(key); if(points.length!==1) return special[key];const n=key.codePointAt(0);return n<256?n:0x01000000+n; }
function press(keysym,down) { if(keysym!==undefined) send({key:{keysym,down}}); }
function tap(keysym) { press(keysym,true);press(keysym,false); }
function pasteShortcut(e) { return (e.ctrlKey || e.metaKey) && e.key.toLowerCase()==="v"; }
const held=new Map();
const mac=/^(Mac|iP)/.test(navigator.platform);
const modifiers=[["shiftKey",65505],["ctrlKey",65507],["altKey",65513],["metaKey",65515]];
function shifted(c) { return /[A-Z~!@#$%^&*()_+{}|:"<>?]/.test(c); }
function writes(e) { return e.getModifierState("AltGraph") || !e.ctrlKey && !e.metaKey && (!e.altKey || mac); }
function character(e) { return Array.from(e.key).length===1 && writes(e); }
const named=/^(Fn?\d*|TV|DVR|OS|(?=.{3})[A-Z]\w*[a-z]\w*)$/;
function holdModifiers(e,assume) {
 const graph=e.getModifierState("AltGraph");
 for(const [name,n] of modifiers) {
  if(!e[name] || keys.has(n) || n===65507 && graph && !mac)continue;
  if(![...held.values()].includes(n)) {
   if(!assume || graph)continue;
   held.set(name,n);
  }
  keys.add(n);press(n,true);
 }
}
function dropShift(e) { if(!e.shiftKey && keys.has(65505))releaseKeys(); }
canvas.addEventListener("keydown",e=>{
 if(pasteShortcut(e))return;
 if(!notice.textContent && ["Dead","Process","Unidentified"].includes(e.key))say("If a letter made with several keys is missing, type it in Keyboard.");
 const n=symbol(e.key);
 if(n===undefined) {
  if(e.key && !named.test(e.key) && writes(e)){e.preventDefault();type(e.key,true);}
  return;
 }
 e.preventDefault();
 if(character(e)) {
  if(!typeable(e.key)){mark(e.key,why());return;}
  releaseKeys();
  if(shifted(e.key)){keys.add(65505);press(65505,true);}
 } else {
  const modifier=modifiers.find(m=>m[1]===n);
  if(n!==65505)dropShift(e);
  if(modifier)held.delete(modifier[0]);
  else holdModifiers(e,true);
 }
 const id=e.code || e.key, before=held.get(id);
 if(before===n && !e.repeat && keys.has(n))press(n,false);
 if(before!==undefined && before!==n && keys.has(before)){keys.delete(before);press(before,false);}
 held.set(id,n);keys.add(n);press(n,true);
});
canvas.addEventListener("keyup",e=>{
 const id=e.code || e.key, modifier=modifiers.find(m=>m[1]===symbol(e.key));
 if(e.key==="Meta")for(const [k,m] of held)if(!modifiers.some(x=>x[1]===m)){held.delete(k);if(keys.delete(m))press(m,false);}
 const assumed=modifier && held.delete(modifier[0]), n=held.get(id) ?? (assumed?modifier[1]:undefined);
 if(n===undefined)return;
 e.preventDefault();held.delete(id);
 const still=[...held.values()];
 if(!keys.has(n) || still.includes(n))return;
 keys.delete(n);press(n,false);
 if(keys.has(65505) && !still.includes(65505)){keys.delete(65505);press(65505,false);}
});
function releaseKeys() { for(const n of keys) press(n,false);keys.clear(); }
function letGo() { releaseKeys();held.clear(); }
window.addEventListener("blur",letGo);
window.addEventListener("pagehide",letGo);
canvas.addEventListener("blur",letGo);
function point(e) { const r=canvas.getBoundingClientRect();return {x:Math.min(canvas.width-1,Math.max(0,Math.floor((e.clientX-r.left)*canvas.width/r.width))),y:Math.min(canvas.height-1,Math.max(0,Math.floor((e.clientY-r.top)*canvas.height/r.height)))}; }
const buttons={0:1,1:2,2:3};
function flushMove(force) {
 const now=performance.now();
 if(!pendingMove || !force && now-lastMove<50)return;
 send({pointer:{...pendingMove,button:0,down:false}});
 pendingMove=undefined;lastMove=now;
}
canvas.addEventListener("pointerdown",e=>{if(!ready)return;e.preventDefault();canvas.focus();canvas.setPointerCapture(e.pointerId);dropShift(e);holdModifiers(e,true);flushMove(true);send({pointer:{...point(e),button:buttons[e.button]||1,down:true}});});
canvas.addEventListener("pointermove",e=>{if(!ready)return;e.preventDefault();pendingMove=point(e);});
function release(e) {if(!ready)return;e.preventDefault();flushMove(true);send({pointer:{...point(e),button:buttons[e.button]||1,down:false}});}
canvas.addEventListener("pointerup",release);canvas.addEventListener("pointercancel",release);
canvas.addEventListener("contextmenu",e=>e.preventDefault());
canvas.addEventListener("wheel",e=>{e.preventDefault();holdModifiers(e,false);send({wheel:{dx:Math.max(-1000,Math.min(1000,Math.round(e.deltaX))),dy:Math.max(-1000,Math.min(1000,Math.round(e.deltaY)))}});},{passive:false});
document.getElementById("address").onclick=()=>{say("");press(65507,true);tap(108);press(65507,false);text.inputMode="url";text.hidden=false;text.focus();};
document.getElementById("keyboard").onclick=()=>{say("");text.inputMode="text";text.hidden=false;text.focus();};
document.getElementById("tab").onclick=()=>tap(65289);
document.getElementById("enter").onclick=()=>tap(65293);
document.getElementById("backspace").onclick=()=>tap(65288);
document.getElementById("up").onclick=()=>send({wheel:{dx:0,dy:-120}});
document.getElementById("down").onclick=()=>send({wheel:{dx:0,dy:120}});
const plain=/^[\x20-\x7e\n\t]$/;
function impossible(c) { const low=c.codePointAt(0)&0xffff;return /\p{Cc}|\p{Cs}|\p{Noncharacter_Code_Point}/u.test(c) || low===0x7ae || low>=0xfe50 && low<=0xfe8c || low===0xff20; }
const left=new Map(), late="The browser didn't answer, so these weren't typed. Try again when it does.";
function typeable(c) { return plain.test(c) || anyCharacter && !impossible(c); }
function why() { return anyCharacter ? "These characters can't be typed here." : "The worker of this browser is an older one and types only plain English letters, digits and common symbols. Run kelso browser setup on its machine to update it."; }
let more=false;
function say(message) { left.clear();more=false;notice.textContent=message; }
function mark(value,reason) {
 let changed=!left.size;
 for(const c of value) {
  if(reason!==late && typeable(c))continue;
  const name=visible(c);
  if(left.get(name)===reason || more && !left.has(name))continue;
  changed=true;
  if(left.size<100 || left.has(name))left.set(name,reason);
  else more=true;
 }
 if(!changed)return;
 notice.textContent="Left out: "+[...left.keys()].join(" ")+(more?" and more":"")+". Check the text in the picture. "+[...new Set(left.values())].join(" ");
}
function visible(value) { return value.replace(/[\p{C}\p{Z}\p{M}\p{Default_Ignorable_Code_Point}\u2800]/gu,c=>"U+"+c.codePointAt(0).toString(16).toUpperCase().padStart(4,"0")); }
function type(value,piece) {
 value=value.replace(/\r\n?/g,"\n");
 if(value.length>4000 || Array.from(value).length>2000) {
  say("Nothing was typed. Paste at most 2,000 characters at a time.");
  return;
 }
 const bad=Array.from(value).filter(c=>!typeable(c));
 if(bad.length && !piece) {
  say("Nothing was typed, because of: "+[...new Set(bad.map(visible))].join(" ")+". "+why());
  return;
 }
 if(bad.length)mark(value,why());
 else if(!piece)say("");
 write(Array.from(value).filter(typeable));
}
function write(value) {
 releaseKeys();
 for(const c of value) {
  const shift=shifted(c);
  try {
   if(shift) { keys.add(65505);press(65505,true); }
   tap(c==="\n"?65293:c==="\t"?65289:symbol(c));
  } finally {
   if(shift) { press(65505,false);keys.delete(65505); }
  }
 }
}
canvas.addEventListener("paste",e=>{
 e.preventDefault();
 releaseKeys();
 type(e.clipboardData?.getData("text/plain") || "");
});
function take(piece) { const value=text.value;text.value="";if(value)type(value,piece); }
text.addEventListener("input",e=>{if(e.isComposing)return;if(e.inputType==="deleteContentBackward" && text.value==="")tap(65288);else take(/^insert(Text|LineBreak|CompositionText|ReplacementText|FromComposition)$/.test(e.inputType));});
text.addEventListener("compositionend",()=>take(true));
