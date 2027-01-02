const { chromium } = require(process.argv[2] + '/web/apps/admin/node_modules/@playwright/test');
let phase="launch";
(async () => {
 const browser = await chromium.launch({headless:true});
 try {
  const context = await browser.newContext();
  let page = await context.newPage();
  const base = process.argv[3];
  await page.goto(base+'/viewer#test');
  await page.locator('#status').filter({hasText:'Live. You control'}).waitFor();
  const value = Array.from({length:95},(_,i)=>String.fromCharCode(i+32)).join('');
  for(const method of ['paste','keyboard']) for(const delay of [0,100]) {
   phase=method+'-'+delay;
   await context.request.get(base+'/reset');
   // The window manager may consume the first click to focus Chromium.
   await page.locator('#screen').click({position:{x:200,y:280}});
   await page.locator('#screen').click({position:{x:200,y:280}});
   if(method==='keyboard') await page.locator('#keyboard').click();
   for(const chunk of delay ? [...value] : [value]) {
    if(method==='paste') await page.locator('#screen').evaluate((c,v)=>{const d=new DataTransfer();d.setData('text/plain',v);c.dispatchEvent(new ClipboardEvent('paste',{clipboardData:d,bubbles:true,cancelable:true}));},chunk);
    else await page.locator('#text').fill(chunk);
    if(delay) await page.waitForTimeout(delay);
   }
   phase=method+'-'+delay+'-readback';
   let exact=false;
   for(let i=0;i<40;i++){exact=await (await context.request.get(base+'/check')).json();if(exact)break;await page.waitForTimeout(100);}
   if(!exact) throw new Error('rendered text mismatch in '+method+' at delay '+delay);
   // A following unshifted key must not inherit generated Shift.
   await page.locator('#screen').focus();
   phase=method+'-'+delay+'-suffix';
   await page.keyboard.press('a');
   await page.waitForTimeout(300);
   if(!await (await context.request.get(base+'/check?mode=suffix')).json()) throw new Error('Shift remained held');
  }
  // Key events as other keyboards than a US one give them: [key, code, modifiers that are held].
  const ctrlAlt={ctrlKey:true,altKey:true,modifierAltGraph:true};
  const own={
   'caps-lock':['ABCXYZ',[...'ABCXYZ'].map(c=>[c,'Key'+c,{modifierCapsLock:true}])],
   'caps-lock-shift':['abc',[...'abc'].map(c=>[c,'Key'+c.toUpperCase(),{shiftKey:true,modifierCapsLock:true}])],
   'german':['/;*=?+#',[['/','Digit7',{shiftKey:true}],[';','Comma',{shiftKey:true}],['*','BracketRight',{}],['=','Digit0',{shiftKey:true}],['?','Minus',{shiftKey:true}],['+','BracketRight',{}],['#','Backslash',{}]]],
   'altgr':['@{}',[['@','KeyQ',ctrlAlt],['{','Digit7',ctrlAlt],['}','Digit0',ctrlAlt]]],
  };
  const arrived=async want=>{for(let i=0;i<40;i++){if(await (await context.request.get(base+'/check?mode=keys&want='+encodeURIComponent(want))).json())return true;await page.waitForTimeout(100);}return false;};
  for(const [name,[want,strokes]] of Object.entries(own)) for(const delay of [0,40]) {
   phase='own-keys-'+name+'-'+delay;
   await context.request.get(base+'/reset');
   await page.locator('#screen').focus();
   await page.locator('#screen').evaluate(async (c,{strokes,delay})=>{
    const names={shiftKey:['Shift','ShiftLeft'],ctrlKey:['Control','ControlLeft'],altKey:['AltGraph','AltRight']};
    const fire=(type,key,code,init)=>c.dispatchEvent(new KeyboardEvent(type,{key,code,bubbles:true,cancelable:true,...init}));
    for(const [key,code,init] of strokes) {
     const held=Object.keys(names).filter(n=>init[n]);
     for(const n of held) fire('keydown',...names[n],init);
     fire('keydown',key,code,init);
     if(delay) await new Promise(r=>setTimeout(r,delay));
     fire('keyup',key,code,init);
     for(const n of held) fire('keyup',...names[n],{});
     if(delay) await new Promise(r=>setTimeout(r,delay));
    }
   },{strokes,delay});
   if(!await arrived(want)) throw new Error('own keys changed');
  }
  // Any text, between plain letters. The 200 different ones are more than the screen's keyboard has room for at once, so
  // that its keys have to be given back; the 60 of the next text come in another order than they were given.
  const range=(from,n)=>Array.from({length:n},(_,i)=>String.fromCodePoint(from+i));
  const many=[...range(0x410,64),...range(0x3b1,25),...range(0xe0,32),...range(0x4e00,79)];
  const texts={
   'mixed':'Gr\u00fc\u00dfe 5\u20ac ok','russian':'a\u0421\u044a\u0435\u0448\u044c \u0435\u0449\u0451, b','polish':'Za\u017c\u00f3\u0142\u0107 g\u0119\u015bl\u0105 ja\u017a\u0144',
   'greek':'x\u039a\u03b1\u03bb\u03b7\u03bc\u03ad\u03c1\u03b1y','japanese':'x\u65e5\u672c\u8a9e\u30c6\u30b9\u30c8\u3001y','arabic':'a\u0645\u0631\u062d\u0628\u0627b',
   'emoji':'a\u{1f44d}\u{1f3fd}b\u{1f469}\u{1f3fd}\u200d\u{1f4bb}c','lines':'\u00e4\n\n\u044f b\n',
   '200-different':'a'+many.join('')+'b','again-in-another-order':many.slice().reverse().filter((_,i)=>i%3===0).join('')+many.slice(0,10).join(''),
  };
  for(const field of ['textarea','password']) for(const [name,value] of Object.entries(texts)) for(const method of ['paste','keyboard','own-keys']) {
   if(field==='password' && name==='lines') continue;
   phase='any-text-'+field+'-'+name+'-'+method;
   await context.request.get(base+'/reset?field='+field);
   if(method==='keyboard') {await page.locator('#keyboard').click();await page.locator('#text').pressSequentially(value);}
   else await page.locator('#screen').evaluate((c,{v,keys})=>{
    c.focus();
    if(keys) {for(const key of v) for(const type of ['keydown','keyup']) c.dispatchEvent(new KeyboardEvent(type,{key:key==='\n'?'Enter':key,bubbles:true,cancelable:true}));return;}
    const d=new DataTransfer();d.setData('text/plain',v);c.dispatchEvent(new ClipboardEvent('paste',{clipboardData:d,bubbles:true,cancelable:true}));
   },{v:value,keys:method==='own-keys'});
   if(!await arrived(value)) throw new Error('text changed');
  }
  // Shortcuts, and a selection with Shift that is still held from a capital.
  phase='shortcuts';
  await context.request.get(base+'/reset');
  await page.locator('#screen').focus();
  await page.keyboard.type('gone');
  await page.keyboard.press('Control+a');
  await page.keyboard.type('xy');
  await page.keyboard.down('Shift');
  await page.keyboard.press('A');
  await page.keyboard.press('ArrowLeft');
  await page.keyboard.up('Shift');
  await page.keyboard.type('z');
  await page.keyboard.press('Enter');
  await page.keyboard.type('b');
  if(!await arrived('xyz\nb')) throw new Error('a shortcut changed');
  phase='close-with-shift';
  await context.request.get(base+'/reset');
  await page.locator('#screen').focus();
  const resets=await (await context.request.get(base+'/resets')).json();
  await page.keyboard.down('Shift');
  await page.close();
  for(let i=0;i<40;i++){if(await (await context.request.get(base+'/resets')).json()>resets)break;await new Promise(r=>setTimeout(r,100));}
  page = await context.newPage();
  await page.goto(base+'/viewer#test');
  await page.locator('#status').filter({hasText:'Live. You control'}).waitFor();
  await page.locator('#keyboard').click();
  await page.locator('#text').fill('a');
  await page.waitForTimeout(300);
  if(!await (await context.request.get(base+'/check?mode=single')).json()) throw new Error('Shift survived viewer close');
 } finally {await browser.close();}
})().catch(()=>{console.error('Live viewer text regression failed at '+phase+' (typed values withheld).');process.exitCode=1;});
