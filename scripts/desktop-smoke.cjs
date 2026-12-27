const {chromium}=require('playwright'),path=require('path'),assert=require('node:assert/strict');
(async()=>{
const b=await chromium.launch({headless:true,executablePath:process.env.CHROME_BIN});
try{
const page=await b.newPage({viewport:{width:1120,height:740},reducedMotion:'reduce'});
page.setDefaultTimeout(4500);
const errors=[];page.on('pageerror',err=>errors.push(String(err)));
await page.route('**/*',route=>{
 const u=new URL(route.request().url());if(u.host!=='local.test')return route.abort();
 const root=path.resolve(__dirname,'../apps/desktop/dist');
 const file=path.resolve(root,'.'+(u.pathname==='/'?'/index.html':u.pathname));
 return file.startsWith(root+path.sep)?route.fulfill({path:file}):route.abort()
});
await page.addInitScript(()=>{
 const repo="example/sandbox";let list=[repo];window.actions=[];
 window.__TAURI_INTERNALS__={transformCallback:()=>1,invoke:async(cmd,args)=>{
 switch(cmd){
 case 'plugin:event|listen':return 1;
 case 'get_gateway_info':return {bind_url:'http://127.0.0.1:18420',allowed_repo:repo};
 case 'repositories':return list;
 case 'change_repository':list=args.add?[...list,args.repo]:list.filter(s=>s!==args.repo);return list;
 case 'list_sessions':case 'list_audit_events':case 'list_pending_approvals':return [];
 case 'get_github_setup_status':return {configured:false,allowed_repo:repo};
 case 'discover_agents':return {installed:['codex','antigravity','claude-code'],allowed:['codex','antigravity','claude-code'],docker:window.off?{Err:'Docker offline'}:{Ok:'Docker · 123456789abc'},image_id:'sha256:fixture',auth_file:true};
 case 'launch_agent':window.actions.push(args);return {repo:args.repo,session_id:'ggexample',git_requests:3,verified_reads:1,result:'OK',outcome:args.isolated?'Push denied · No verified PR':'Repository read verified'};
 case 'verify_audit_chain':return {valid:true,checked_events:0};
 default:throw Error(cmd)
 }
 }};
});
await page.goto('http://local.test');const btn=name=>page.getByRole("button",{name});const click=name=>btn(name).click();
const iso=btn('Launch isolated');await iso.waitFor();assert(await iso.isDisabled());

await click('Repositories · 1');await page.getByLabel('New repository').fill('example/second');await click('Add repository');
assert.equal(await page.getByLabel('Target repository').inputValue(),'example/second');
await page.getByRole('checkbox').check();assert(await iso.isEnabled());await click('Launch isolated');
await page.getByText('Push denied · No verified PR · Session closed').waitFor();
assert(await iso.isDisabled());await click('Antigravity');await click('Connect & run');
await page.getByText('Repository read verified · Session closed').waitFor();let runs=await page.evaluate(()=>window.actions);assert.equal(runs.length,2);assert.equal(runs[0].repo,'example/second');assert.equal(runs[0].imageId,'sha256:fixture');assert(runs[0].isolated&&runs[0].readOnly);assert(runs[1].readOnly&&!runs[1].isolated);
await click('Claude Code');
await click('Connect & run');
await page.waitForFunction(()=>window.actions.length===3);
const claude=await page.evaluate(()=>window.actions[2]);
assert.equal(claude.agent,'claude-code');
assert(claude.readOnly && !claude.isolated);
await click('Repositories · 2');await click('Remove');await click('Remove and revoke');assert.equal(await page.getByLabel('Target repository').inputValue(),'example/sandbox');
await click('Repositories · 1');await click('Codex');await page.evaluate(()=>window.off=true);await click('Rescan');await page.getByText('Docker offline').waitFor();assert(await iso.isDisabled());
for(let [width,height] of [[900,665],[720,610],[480,700]]){await page.setViewportSize({width,height});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth&&document.querySelector('main').scrollWidth<=document.querySelector('main').clientWidth+1),'overflow '+width)}
assert.deepEqual(errors,[]);console.log("PASS repository selection, revoke, confirmation, digest, three mock agents, two modes, offline, 4 layouts")
}finally{await b.close()}
})().catch(e=>{console.error(e);process.exitCode=1})
