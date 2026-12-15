// Drives the running app through its server, as the window does.
// Usage: run.ps1 starts this with the app's address and the watched folder. Needs the samples in harness/.
const fs=require('fs'),os=require('os'),{spawnSync}=require('child_process'),url=new URL(process.argv[2]),key=url.searchParams.get('key'),H=__dirname+'/../../harness/',W=process.argv[3]+'/';
const ask=async(p,b='')=>{const r=await fetch(url.origin+'/api/'+p,{method:'POST',headers:{'X-Key':key},body:b});return r.ok?r.json():{status:r.status}};
const wait=ms=>new Promise(r=>setTimeout(r,ms)),hits=async()=>(await ask('hits')).hits.map(h=>h.path.split('\\').pop()).sort().join(',');
// Waits half a minute, or longer where a busy PC needs it.
const until=async (f,tries=120)=>{for(let i=0;i<tries;i++){if(await f())return true;await wait(250)}return false};const idle=()=>until(async()=>{const s=await ask('state');return !s.running&&!s.queued});
const check=(name,ok)=>{console.log(ok?'ok  ':'FAIL',name);if(!ok)process.exitCode=1};
(async()=>{
 fs.copyFileSync(H+'evasive/delivery.zip.sample',W+'delivery.zip');fs.copyFileSync(H+'malware/grabber.exe.sample',W+'grabber.exe');
 check('new downloads are found',await until(async()=>await hits()==='delivery.zip,grabber.exe'));await idle();
 const all=(await ask('hits')).hits.map(h=>h.path),g=all.find(p=>p.endsWith('grabber.exe')),d=all.find(p=>p.endsWith('delivery.zip'));
 const both=async()=>await hits()==='delivery.zip,grabber.exe';let back=0;
 for(let i=0;i<5;i++){const a=await ask('quarantine',g),b=await ask('quarantine',d);await ask('undo',a.text);await ask('undo',b.text);if(await until(both))back++}
 check('lock away and undo, five times ('+back+')',back===5);
 const c=await ask('quarantine',g);await ask('restore',c.text);await wait(8000);await idle();
 check('a trusted file stays quiet, right after five undos',await hits()==='delivery.zip');
 fs.appendFileSync(W+'grabber.exe','changed');await wait(1000);check('a trusted file that changes is reported again',await until(async()=>(await hits()).includes('grabber.exe')));await idle();
 await ask('set','auto-quarantine=on');fs.copyFileSync(H+'malware/locker.exe.sample',W+'new.exe');fs.writeFileSync(W+'half.exe.crdownload','x');await wait(1500);
 check('auto: locked away by itself',await until(async()=>!fs.existsSync(W+'new.exe')));await idle();check('auto: suspicious files stay',fs.existsSync(W+'delivery.zip'));await ask('set','auto-quarantine=off');
 check('it can be put back',(await ask('quarantined')).some(q=>q.path.endsWith('new.exe')));
 fs.mkdirSync(W+'big');const js=fs.readFileSync(H+'attacks/memory-bomb.js.sample');for(let i=0;i<40;i++)fs.writeFileSync(W+`big/${i}.js`,js);
 check('a new folder is scanned',await until(async()=>{const s=await ask('state');return s.running&&s.running.total>=30}));const t=Date.now();await ask('stop');check('stop works at once',await idle()&&Date.now()-t<3000);
 await ask('set','auto-quarantine=off');for(let i=0;i<6;i++)await ask('scan','watched');await until(async()=>(await ask('state')).running);await ask('stop');const u=Date.now();check('stop also clears the scans in line',await idle()&&Date.now()-u<3000);
 const scans=async()=>(await ask('state')).history.length;await wait(5000);await idle();const n=await scans();fs.mkdirSync(W+'slow');for(let i=0;i<30;i++){fs.writeFileSync(W+`slow/${i}.js`,js);await wait(300)}
 const got=async()=>(await ask('hits')).hits.filter(h=>h.path.includes('\\slow\\')).length;await until(async()=>await got()===30,960);await idle();const m=await scans()-n;
 check('files that trickle in are all checked ('+await got()+' of 30)',await got()===30);check('in a few scans, not one each ('+m+')',m<=5);
 const about=async()=>(await ask('hits')).hits.filter(h=>h.path.endsWith('locked.zip'));fs.copyFileSync(H+'suspicious/unguessed.zip.sample',W+'locked.zip');
 check('a ZIP with an unknown password is reported',await until(async()=>(await about()).length===1));await idle();const P=(await about())[0].path;
 // An error in the page's own script looks like 'fangscan isn't running', and the checks above never open the page.
 const edge=fs.mkdtempSync(os.tmpdir()+'/fangscan-edge-'),browser=[process.env.ProgramFiles+'/Google/Chrome/Application/chrome.exe',process.env['ProgramFiles(x86)']+'/Microsoft/Edge/Application/msedge.exe'].find(fs.existsSync),shown=!browser?'':spawnSync(browser,['--headless','--disable-gpu','--no-first-run','--user-data-dir='+edge,'--virtual-time-budget=6000','--dump-dom',url.href],{encoding:'utf8',timeout:60000,windowsHide:true}).stdout||'';
 check('the window shows what was found and what was not fully checked',shown.includes('locked.zip')&&shown.includes('Not fully checked in the last scan</h2>'));try{fs.rmSync(edge,{recursive:true,force:true,maxRetries:5,retryDelay:500})}catch{}
 await ask('unlock',P+'|wrong');await wait(300);await idle();check('a wrong password changes nothing',(await about())[0]?.score===3);
 await ask('unlock',P+'|Correct-Horse');await wait(300);await idle();check('the right one shows what is inside',(await about()).some(h=>h.inside==='setup.exe'&&h.score>=5));
 check('the password is not kept',!fs.readdirSync(process.env.LOCALAPPDATA+'/fangscan').some(f=>f.endsWith('.txt')&&fs.readFileSync(process.env.LOCALAPPDATA+'/fangscan/'+f,'utf8').includes('Correct-Horse')));
 check('unlocks only what it listed',(await ask('unlock','C:\\Windows\\win.ini|x')).status===404);
 const M=H+'malware/',split=async()=>(await ask('hits')).hits.filter(h=>h.path.includes('pieces.7z'));
 for(const n of ['+pieces.7z.003','+pieces.7z.002'])fs.copyFileSync(M+n+'.sample',W+n.slice(1));await wait(4000);await idle();check('parts of a split archive without the first are left alone',(await split()).length===0);
 fs.copyFileSync(M+'pieces.7z.001.sample',W+'pieces.7z.001');check('with the first one it is opened',await until(async()=>(await split()).some(h=>h.inside==='setup.exe')));await idle();
 fs.copyFileSync(M+'+pieces.7z.002.sample',W+'pieces.7z.002');await wait(4000);await idle();check('and reported once, whichever part is new ('+(await split()).length+')',(await split()).length===1&&(await split())[0].path.endsWith('.001'));
 const doc=async n=>(await ask('hits')).hits.filter(h=>h.path.endsWith(n));
 fs.copyFileSync(M+'Salary pass 4455.docm.sample',W+'Salary.docm');fs.copyFileSync(M+'Statement pass 4455.pdf.sample',W+'Statement.pdf');
 check('a locked document is reported',await until(async()=>(await doc('Salary.docm')).length===1));await wait(3000);await idle();
 const D=(await doc('Salary.docm'))[0].path;check('a locked PDF that arrives by itself is not',(await doc('Statement.pdf')).length===0);
 await ask('unlock',D+'|4455');await wait(300);await idle();check('with the password its macros are found',(await doc('Salary.docm')).some(h=>h.score>=5));
 const D2=process.env.LOCALAPPDATA+'/fangscan/',mark='ab'.repeat(32);fs.appendFileSync(D2+'stopped.txt','1797000000|'+mark+'|PowerShell web download; disguises what it does\r\nnonsense\r\n');
 const S=async()=>(await ask('state')).stopped;check('stopped PowerShell code is listed',await until(async()=>(await S()).length===1)&&(await S())[0][3]===false&&(await S())[0][2].startsWith('PowerShell web'));
 check('only what is listed can be let through',!(await ask('let-run','cd'.repeat(32))).ok);await ask('let-run',mark);check('then it may run',(await S())[0][3]===true&&fs.readFileSync(D2+'stop-allow.txt','utf8').includes(mark));
 for(const bad of ['nonsense','set'])check('refuses '+bad,(await ask(bad,'x=y')).status===404);
 await ask('pause');fs.copyFileSync(H+'malware/wiper.bat.sample',W+'paused.bat');await wait(4500);await idle();check('paused: nothing is checked',!(await hits()).includes('paused.bat'));
})();
