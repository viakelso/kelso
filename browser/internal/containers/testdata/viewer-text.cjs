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
