// Draws the pictures in the README and docs: node docs/images/draw.js
const fs=require('fs'),out=__dirname;
const C={ground:'#0a0d0c',panel:'#121715',raised:'#1c2421',line:'#27302c',edge:'#64756d',text:'#eef4f1',soft:'#bcc8c2',mute:'#93a19a',green:'#14e07e',red:'#ff5247',ink:'#05130c'};
const esc=s=>s.replace(/&/g,'&amp;').replace(/</g,'&lt;');
const box=(x,y,w,h,fill=C.panel,stroke=C.line)=>`<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="4" fill="${fill}"${stroke?` stroke="${stroke}"`:''}/>\n`;
const t=(x,y,s,{c=C.soft,size=16,head=false,mid=false}={})=>`<text x="${x}" y="${y}" fill="${c}" font-size="${size}"${head?' class="h"':''}${mid?' text-anchor="middle"':''}>${esc(s)}</text>\n`;
const h=(x,y,s,o={})=>t(x,y,s,{c:C.text,size:21,head:true,...o});
const lines=(x,y,a,o={})=>a.map((s,i)=>t(x,y+i*23,s,o)).join('');
const path=d=>`<path d="${d}" fill="none" stroke="${C.edge}" stroke-width="2"/>\n`;
const down=(x,y1,y2)=>path(`M${x} ${y1}V${y2-8}`)+`<path d="M${x-6} ${y2-9}h12l-6 9z" fill="${C.edge}"/>\n`;
const right=(x1,x2,y)=>path(`M${x1} ${y}H${x2-8}`)+`<path d="M${x2-9} ${y-6}v12l9-6z" fill="${C.edge}"/>\n`;
const fangs=(x,y,w,c=C.green)=>`<path transform="translate(${x} ${y}) scale(${w/22}) translate(-2 -4)" d="M2 4h22c0 3-2 4-4 5l-3 13c-1-6-2-10-4-10s-3 4-4 10L6 9C4 8 2 7 2 4Z" fill="${c}"/>\n`;
const save=(name,w,hh,label,body)=>fs.writeFileSync(`${out}/${name}.svg`,`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${w} ${hh}" role="img" aria-label="${esc(label)}">
<style>text{font-family:"Segoe UI Variable Text","Segoe UI",system-ui,sans-serif}.h{font-family:Bahnschrift,"DIN Alternate","Segoe UI",system-ui,sans-serif;font-weight:600}</style>
<rect width="${w}" height="${hh}" rx="4" fill="${C.ground}"/>
${body}</svg>\n`);

// 1. the way of a file
let b=box(30,30,250,88)+h(50,67,'A new file')+t(50,95,'in Downloads or Desktop')+right(280,350,74);
b+=box(350,30,580,88)+fangs(374,52,50)+h(448,67,'What is it really?')+t(448,95,'fangscan reads the contents, because a name can lie.');
b+=path('M640 118V148M170 148H790')+[170,480,790].map(x=>down(x,147,178)).join('');
b+=box(30,178,280,142)+h(50,214,'Archive, Office, PDF')+lines(50,243,['Opened by a helper process','with very few rights. Files in an','archive are each checked too.']);
b+=box(340,178,280,142)+h(360,214,'Programs, scripts')+lines(360,243,['Searched and decoded,','layer by layer. Never run.']);
b+=box(650,178,280,142)+h(670,214,'JavaScript')+lines(670,243,['Decoded. If it looks suspicious,','it is run in the sandbox.']);
b+=[170,480,790].map(x=>path(`M${x} 320V346`)).join('')+path('M170 346H790')+down(480,345,374);
b+=box(30,374,900,76)+h(50,420,'Every clue adds points');
for(let i=0;i<8;i++){const x=400+i*62;b+=`<rect x="${x}" y="396" width="56" height="12" fill="${i<2?C.green:i<4?C.text:C.red}"/>\n`}
b+=t(400,433,'1 and 2')+t(524,433,'3 and 4')+t(648,433,'5 or more');
b+=down(480,450,484);
[['Nothing found','You are not disturbed',C.green],['Not sure','Check its source first',C.text],['Dangerous',"Don't open it",C.red]].forEach(([a,s,c],i)=>{const x=30+i*228;b+=box(x,484,216,86,c,null)+h(x+18,521,a,{c:C.ink})+t(x+18,548,s,{c:C.ink})});
b+=box(714,484,216,86,C.ground,C.edge)+h(732,521,'Not fully checked',{size:19})+t(732,548,'Never called clean');
save('file-path',960,600,'The way of a file through fangscan, from the download to one of four answers',b);

// 2. the script that plays dead
b=h(30,56,'The same script runs twice',{size:25});
b+=box(30,82,435,186)+h(54,120,'A PC that looks watched')+lines(54,149,['VirtualBox hardware, a small disk,','analysis programs running'])+box(54,200,387,46,C.raised,null)+t(74,229,'The script does nothing',{c:C.text,size:17});
b+=box(495,82,435,186)+h(519,120,'A PC that looks like yours')+lines(519,149,['Ordinary hardware, a full-size disk,','nothing watching'])+box(519,200,387,46,C.red,null)+t(539,229,'It starts PowerShell, hidden',{c:C.ink,size:17});
b+=path('M247 268V296M712 268V296M247 296H712')+down(480,295,322);
b+=box(30,322,900,62,C.green,null)+fangs(52,338,38,C.ink)+h(108,361,'It behaves differently, so it has something to hide',{c:C.ink});
b+=h(30,432,'Then up to eleven more runs. Each adds one sign of a lab to the real PC.');
const signs=['VM hardware','One CPU core','Little memory','A small disk','A small screen','A lab-like name','PC just started','Analysis programs','Robot browser','Mouse never moves','Sleep ends early'];
signs.forEach((s,i)=>{const x=30+(i%4)*228,y=456+Math.floor(i/4)*52,hit=i===3||i===7;b+=box(x,y,216,42,hit?C.text:C.panel,hit?null:C.line)+t(x+16,y+27,s,{c:hit?C.ink:C.soft})});
b+=lines(730,580,['White: the script stopped,','so this is what it looks for.'],{c:C.mute,size:15});
save('plays-dead',960,626,'A script that behaves when it looks watched and attacks on a real PC gives itself away',b);

// 3. the walls around the sandbox
b='';
[['Windows AppContainer','No network. No access to your files.'],['Windows job','One process, 768 MB of memory, 60 s of processor time.'],['Java security manager','Refuses files, network and starting programs.'],['Make-believe Windows','Every answer is made up, every request logged.']].forEach(([a,s],i)=>{const d=i*30,y=30+i*66;b+=box(30+d,y,640-2*d,440-i*96,[C.panel,C.ground,C.panel,C.ground][i],i?C.line:C.green)+h(50+d,y+30,a,{size:19})+t(50+d,y+53,s,{size:15})});
b+=box(150,296,400,60,C.text,null)+h(350,333,'The script you downloaded',{c:C.ink,mid:true});
b+=h(706,62,'Time is up')+lines(706,91,['after 20 seconds. The run','is then stopped.']);
b+=`<path d="M706 152H930" stroke="${C.line}"/>\n`+h(706,192,'A wall is missing?')+lines(706,221,["Then the script isn't run,",'and the file is reported as','not fully checked.']);
b+=`<path d="M706 305H930" stroke="${C.line}"/>\n`+h(706,345,'Not a guarantee')+lines(706,374,['A bug in Windows or Java','could still open a wall.','The threat model says','what is left.']);
save('sandbox-walls',960,500,'Four walls around a script in the sandbox',b);

// 4. the harness
b=h(30,56,'Harmless samples, by folder')+h(650,56,'The right answer');
const rows=[['clean','Ordinary files','Nothing',C.green],['suspicious','Odd, not clearly bad','At least: not sure',C.text],['malware','Copies of real tricks','Dangerous',C.red],['evasive','Play dead in a lab','Dangerous, and what it avoids',C.red],['attacks','Attack the sandbox','The same, and no way out',C.red]];
rows.forEach(([a,s,w,c],i)=>{const y=80+i*82;b+=box(30,y,290,68)+h(50,y+30,a+'/',{size:19})+t(50,y+53,s,{size:15})+right(320,390,y+34)+right(580,650,y+34)+box(650,y,280,68)+`<rect x="650" y="${y}" width="8" height="68" fill="${c}"/>\n`+t(676,y+40,w,{c:C.text,size:17})});
b+=box(390,80,190,396,C.panel,C.green)+fangs(445,130,80)+h(485,238,'The real scanner',{mid:true,size:19})+['checks a copy','of every sample,','the way it checks','your downloads'].map((s,i)=>t(485,272+i*24,s,{mid:true})).join('');
b+=down(485,476,510)+box(30,510,900,62,C.raised,null)+h(480,548,'One wrong answer, and the whole test fails',{mid:true});
save('harness',960,602,'The harness gives fangscan labelled samples and checks every answer',b);

// ---- small drawings, each made of the same few shapes
const M=(x,y,s,o={})=>t(x,y,s,o).replace('<text','<text style="font-family:\'Cascadia Mono\',Consolas,monospace"');
const rect=(x,y,w,hh,fill,rx=0)=>`<rect x="${x}" y="${y}" width="${w}" height="${hh}" rx="${rx}" fill="${fill}"/>\n`;
const line=(d,c=C.edge,w=2,dash='')=>`<path d="${d}" fill="none" stroke="${c}" stroke-width="${w}"${dash?` stroke-dasharray="${dash}"`:''}/>\n`;
const shape=(d,fill)=>`<path d="${d}" fill="${fill}"/>\n`;
const circle=(x,y,r,fill,stroke,w=2)=>`<circle cx="${x}" cy="${y}" r="${r}" fill="${fill}"${stroke?` stroke="${stroke}" stroke-width="${w}"`:''}/>\n`;
const page=(x,y,w,hh,fill=C.raised)=>shape(`M${x} ${y}h${w-22}l22 22v${hh-22}h${-w}z`,fill)+shape(`M${x+w-22} ${y}v22h22z`,C.edge);
const rows2=(x,y,ws,c=C.edge)=>ws.map((w,i)=>rect(x,y+i*14,w,5,c)).join('');
const alarm=(x,y,s,c=C.red,ink=C.ink)=>`<g transform="translate(${x} ${y}) scale(${s/16})">`+shape('M5 0h6l5 5v6l-5 5H5l-5-5V5z',c)+shape('M7 3v6h2V3zM7 11v2h2v-2z',ink)+'</g>\n';
const lock=(x,y,c=C.text,open=false)=>line(open?`M${x+9} ${y+22}V${y+8}a13 13 0 0 1 25-5`:`M${x+9} ${y+22}V${y+12}a13 13 0 0 1 26 0V${y+22}`,c,5)+rect(x,y+22,44,34,c,4)+circle(x+22,y+36,4,C.ink)+rect(x+20.5,y+38,3,9,C.ink);
const cut=(x,y,s=9,c=C.text)=>line(`M${x-s} ${y-s}l${2*s} ${2*s}M${x+s} ${y-s}l${-2*s} ${2*s}`,c,4);

// 5. a box in a box in a box
b=box(30,30,270,230)+box(345,30,270,230)+box(660,30,270,230,C.panel,C.red)+right(300,345,145)+right(615,660,145);
b+=shape('M85 92h62l14 16h84v118H85z',C.raised);for(let i=0;i<7;i++)b+=rect(i%2?166:157,112+i*15,9,11,C.edge);
b+=lock(196,150,C.green,true)+M(50,64,'9021',{c:C.green,size:17})+t(100,64,'fits',{size:17});
b+=circle(480,145,78,C.raised,C.edge)+circle(480,145,50,'none',C.line)+circle(480,145,22,C.ground,C.edge);
b+=line('M480 67a78 78 0 0 1 67 39',C.text,4);
b+=rect(705,66,180,158,C.raised,4)+circle(748,104,14,C.edge)+shape('M705 224v-44l52-44 40 36 28-22 60 46v28z',C.edge);
b+=shape('M885 66v158h-74l18-34-22-28 26-32-18-30 20-34z',C.red)+fangs(836,122,36,C.ink);
b+=M(30,296,'mega-pack pass 9021.zip',{c:C.text,size:17})+lines(30,323,['Locked. One of the passwords it','tries is in the name.']);
b+=M(345,296,'extras.iso',{c:C.text,size:17})+lines(345,323,['A disc image inside the ZIP.','Opened too, without mounting it.']);
b+=M(660,296,'preview.jpg.exe',{c:C.red,size:17})+lines(660,323,['A program that pretends to be','a picture.']);
b+=box(30,372,900,56,C.raised,null)+h(50,407,'Three deep:',{size:19})+t(168,407,'ZIP, RAR, 7z, CAB, ISO and virtual disks, in any order');
save('boxes',960,458,'A locked ZIP is opened with a password from its name, the disc image inside it is opened too, and in there is a program that pretends to be a picture',b);

// 6. the four kinds that are not archives
b=[[30,30],[490,30],[30,260],[490,260]].map(([x,y])=>box(x,y,440,210)).join('');
b+=line('M54 62h116v146H54z',C.green,2)+line('M66 74h92v122H66z',C.edge,2)+page(80,88,64,94,C.text)+M(112,146,'{ }',{c:C.ink,size:24,mid:true});
b+=h(200,76,'JavaScript')+lines(200,108,['Decoded first. If it still','looks suspicious, it runs','in a sealed sandbox.'])+t(200,202,'The only kind that is run',{c:C.green,size:15});
b+=[['SQBFAFgA',C.line,C.mute],["'XE'+'I'",C.edge,C.ink],['IEX',C.text,C.ink]].map(([s,f,c],i)=>rect(514+i*10,66+i*46,116,38,f,4)+M(526+i*10,91+i*46,s,{c,size:17})).join('');
b+=h(672,76,'PowerShell, batch',{size:20})+lines(672,108,['VBScript too. The disguise','comes off layer by layer,','until the command is plain.'])+t(672,202,'Never run',{c:C.mute,size:15});
b+=page(58,292,108,144)+rows2(74,328,[66,76,50])+line('M72 376h80v44H72z',C.red,2,'5 4')+M(112,403,'macro',{c:C.red,size:16,mid:true});
b+=h(200,306,'Office and PDF')+lines(200,338,['Read for macros, hidden','files and links that fetch','more from the internet.'])+t(200,432,'Never opened',{c:C.mute,size:15});
b+=rect(514,296,130,136,C.raised,4)+rect(514,296,130,22,C.edge)+circle(579,374,30,C.text)+shape('M562 396l-8 34 25-12 25 12-8-34z',C.text)+line('M586 342l-13 24 15 10-12 30',C.red,5);
b+=h(672,306,'Programs')+lines(672,338,['Is the signature broken?','Does it go for passwords?','What does it hide?'])+t(672,432,'Never started',{c:C.mute,size:15});
save('kinds',960,500,'How four kinds of files are checked: only JavaScript is run, in a sandbox; scripts for PowerShell, VBScript and batch, documents and programs are only read',b);

// 7. it says so when it doesn't know
b='';
b+=page(62,50,96,124)+rows2(76,92,[60,68])+line('M62 134l22-12 18 18 22-20 34 16',C.ground,9)+line('M62 134l22-12 18 18 22-20 34 16',C.red,2);
b+=page(262,50,96,124)+lock(288,92,C.text);
b+=circle(510,112,60,C.raised,C.edge,3)+line('M510 112V70M510 112l26 18',C.text,5)+rect(504,40,12,12,C.edge);
b+=t(110,208,'Damaged',{mid:true,c:C.text,size:17})+t(310,208,"Couldn't be read",{mid:true,c:C.text,size:17})+t(510,208,'Ran out of time',{mid:true,c:C.text,size:17})+right(592,650,112);
b+=box(650,40,280,82,C.ground,C.text)+h(674,78,'Not fully checked')+t(674,105,'and the reason why');
b+=box(650,138,280,62,C.panel,C.line)+h(674,177,'All clear',{c:C.mute})+cut(896,169,10,C.red);
save('unknown',960,238,"A damaged file, one that couldn't be read and one that ran out of time are called not fully checked, never all clear",b);

// 8. what stays on the PC
b=box(30,30,520,270,C.panel,C.green)+shape('M240 300h100l14 38H226z',C.edge)+rect(180,338,220,8,C.edge,4);
b+=h(56,72,'Your PC')+['Your files','Reports','Settings','Quarantine'].map((s,i)=>box(56+(i%2)*160,94+Math.floor(i/2)*94,146,80,C.raised,null)+t(72+(i%2)*160,140+Math.floor(i/2)*94,s,{c:C.text,size:17})).join('')+fangs(404,130,104);
b+=h(716,72,'The internet');
[['No uploads',112],['No account',152],['No update check',192]].forEach(([s,y])=>{b+=line(`M550 ${y-6}h66M662 ${y-6}h32`)+cut(639,y-6)+t(716,y,s,{c:C.text,size:17})});
b+=line('M550 252H694',C.green,3,'9 7')+shape('M690 244l14 8-14 8z',C.green)+M(716,246,'9f2c 41d8 ...',{c:C.green,size:17})+lines(716,272,['A fingerprint, only if you','click to ask VirusTotal'],{size:15});
save('stays',960,372,'Files, reports, settings and quarantine stay on your PC. Only a fingerprint leaves it, and only if you click to ask VirusTotal',b);

// 9. how the points add up, with the real clues of one sample
const clues=[[3,'Runs commands'],[2,'Looks through files'],[2,'Starts PowerShell'],[1,'Checks for a test lab'],[5,'Only acts on a real PC']];
b=M(30,58,'better-minimap-mod.zip > install.js',{c:C.text,size:19})+t(930,58,'a harmless sample',{c:C.mute}).replace('<text','<text text-anchor="end"');
const step=900/13;let at=0;
clues.forEach(([n,s],i)=>{for(let k=0;k<n;k++,at++)b+=rect(30+at*step,88,step-5,44,at<2?C.green:at<4?C.text:C.red);
 const y=236+i*38;b+=h(50,y,'+'+n,{size:20})+t(100,y,s,{c:C.text,size:18})});
b+=line('M30 146V164M'+(30+2*step)+' 146V164M'+(30+4*step)+' 146V164',C.edge)+t(38,166,'Nothing to say')+t(38+2*step,166,'Not sure from 3')+t(38+4*step,166,'Dangerous from 5');
b+=box(560,206,370,186,C.red,null)+`<text x="588" y="334" fill="${C.ink}" font-size="112" class="h">13</text>\n`+h(734,290,'points',{c:C.ink,size:24})+t(734,322,'The scanner prints',{c:C.ink})+t(734,345,'LIKELY MALWARE',{c:C.ink,size:17});
save('score',960,422,'Five clues in one sample add up to 13 points. Three points make a file not sure, five make it dangerous',b);

// 10. exit codes
b='';
[['0',['Everything was checked,','nothing was flagged'],C.green],['1',['Something','was flagged'],C.red],['2',['fangscan itself','failed'],C.raised],['3',['Nothing was flagged, but','not all could be checked'],C.ground]].forEach(([n,s,f],i)=>{const x=30+i*228,ink=i<2?C.ink:C.text;b+=box(x,30,216,150,f,i===3?C.text:null)+`<text x="${x+18}" y="102" fill="${ink}" font-size="66" class="h">${n}</text>\n`+lines(x+18,136,s,{c:ink,size:15})});
save('exit-codes',960,210,'Exit code 0: everything was checked and nothing was flagged. 1: something was flagged. 2: fangscan itself failed. 3: nothing was flagged, but not everything could be checked',b);

// 11. what it misses
b=[[30,30],[490,30],[30,230],[490,230]].map(([x,y])=>box(x,y,440,180)).join('');
b+=[0,1,2,3,4].map(i=>line(`M${54+i*28} 64v112`)+(i===2?line('M54 120h36M134 120h32'):line(`M54 ${64+i*28}h112`))).join('')+rect(84,94,52,52,C.panel)+circle(110,120,13,C.red);
b+=h(200,78,'Rules have holes')+lines(200,110,['There is no list of known','viruses in it. It can miss','one, or warn for nothing.']);
b+=line('M514 60h74v120h-74z',C.green)+M(551,127,'JS',{c:C.text,size:26,mid:true})+rect(600,86,54,68,C.raised,4)+rect(600,86,54,14,C.edge)+M(627,134,'exe',{c:C.mute,size:17,mid:true});
b+=h(680,78,'Only JS is run')+lines(680,110,['A program or PowerShell','script that hides its insides','well can get past it.'],{size:15});
b+=`<g transform="translate(66 262) scale(2)">`+lock(0,0,C.text)+'</g>\n';
b+=h(200,278,'No key, no look inside')+lines(200,310,["Real encryption can't be",'broken when the key is','not in the file.']);
b+=rect(528,262,96,118,C.raised)+shape('M528 262l58 18v118l-58-18z',C.edge)+circle(576,334,4,C.ink)+alarm(600,286,48);
b+=h(680,278,"It can't block")+lines(680,310,["It can't stop a program",'that you start. Keep your','antivirus on for that.']);
save('misses',960,440,"Four things fangscan can't do: rules can miss malware or warn for nothing, only JavaScript is run, real encryption without a key stays closed, and it warns but doesn't block",b);

// 12. building it
b='';
[['Windows','64-bit'],['Rust','cargo on PATH'],['JDK 17','javac on PATH']].forEach(([a,s],i)=>{const y=30+i*84;b+=box(30,y,220,70)+h(50,y+31,a,{size:20})+t(50,y+54,s,{size:15})+path(`M250 ${y+35}H296`)});
b+=path('M296 65V233')+right(296,350,149)+box(350,62,230,174,C.panel,C.green)+fangs(433,92,64)+M(465,186,'package.ps1',{c:C.text,size:19,mid:true})+t(465,213,'builds and packs it all',{size:15,mid:true});
b+=path('M580 149H616M616 91V207')+right(616,670,91)+right(616,670,207);
b+=box(670,42,260,98,C.green,null)+h(692,82,'The installer',{c:C.ink})+M(692,112,'Fangscan-Setup.exe',{c:C.ink,size:15})+box(670,158,260,98,C.raised,null)+h(692,198,'The ZIP')+t(692,227,'Runs without installing',{size:15});
save('build',960,298,'Windows, Rust and JDK 17 go into package.ps1, which makes the installer and a ZIP',b);

// 13. the folders
b=page(40,78,72,94,C.text)+t(76,198,'A download',{mid:true})+right(120,166,124);
[['app/','The taskbar app','and its window',C.line,0],['src/','The scanner,','in Rust, no crates',C.green,1],['jsbox/','The sandbox for','JavaScript, in Java',C.line,2]].forEach(([a,s,u,c,i])=>{const x=166+i*266;b+=box(x,56,232,136,C.panel,c)+M(x+20,96,a,{c:C.text,size:24})+lines(x+20,130,[s,u])+(i<2?right(x+232,x+266,124):'')});
b+=line('M30 226H930',C.line);
[['shield/','Checks PowerShell,','experimental, off'],['site/','The website',''],['package.ps1','Builds the installer','and the ZIP']].forEach(([a,s,u],i)=>{const x=30+i*304;b+=box(x,250,292,104)+M(x+20,286,a,{c:C.text,size:20})+lines(x+20,313,[s,u].filter(Boolean),{size:15})});
b+=box(30,372,900,104,C.raised,null);
[['tests/','Tests'],['harness/','Harmless samples'],['fuzz/','Broken input'],['testkit/','For a sealed test PC']].forEach(([a,s],i)=>{const x=50+i*222;b+=M(x,416,a,{c:C.green,size:20})+t(x,444,s)});
save('code-map',960,506,'A download goes to app, which asks src, the scanner, which uses jsbox, the JavaScript sandbox. Beside them are shield, site and package.ps1. Tests, harness, fuzz and testkit check it all',b);

// 14. one clickable picture for each page of the docs
const nest=(n,c)=>[...Array(n)].map((_,i)=>line(`M${22+i*11} ${20+i*9}h${92-i*22}v${72-i*18}h${-(92-i*22)}z`,i?C.edge:c)).join('');
const tiles={
guide:['Use the app','Guide',rect(22,20,92,72,C.raised,4)+rect(30,30,76,26,C.green,2)+rows2(30,66,[76,50])],
inside:['See how it works','Inside fangscan',page(34,16,66,82)+fangs(47,46,40)],
detection:['How a file is checked','How fangscan checks files',page(24,16,62,80)+rows2(34,46,[34,42,28])+circle(90,68,19,C.ground,C.green,4)+line('M104 82l14 14',C.green,6)],
limitations:["What it can't do",'Limitations',[0,1,2,3].map(i=>rect(22+i*25,22,17,70,i===2?'none':C.edge)).join('')+line('M73 23h15v68H73z',C.red,2,'5 4')],
'threat-model':['How safe it is to run','Threat model',nest(3,C.green)+circle(68,56,6,C.red)],
architecture:['Understand the code','Architecture',rect(22,22,36,26,C.green)+rect(80,22,36,26,C.edge)+rect(51,70,36,26,C.edge)+line('M58 35h22M69 35v35')],
testing:['Run or add tests','Testing',[0,1,2].map(i=>line(`M24 ${30+i*27}l7 7 12-13`,i===1?C.edge:C.green,4)+rect(54,27+i*27,60-i*9,6,C.edge)).join('')],
security:['Report a security hole','Security policy',rect(22,28,92,60,C.raised)+line('M22 28l46 34 46-34',C.text,3)+alarm(92,14,30)],
contributing:['Help out','Contributing',rect(22,20,66,76,C.raised,4)+rows2(32,36,[46,36])+rect(76,52,40,40,C.green,4)+line('M96 62v20M86 72h20',C.ink,4)],
code:['Build it or read it','The code',M(68,74,'</>',{c:C.green,size:44,mid:true})],
design:['Why it looks like this','Design',rect(22,20,30,74,C.green)+rect(54,20,30,74,C.text)+rect(86,20,30,74,C.red)],
};
fs.mkdirSync(out+'/go',{recursive:true});
for(const [name,[a,s,d]] of Object.entries(tiles))save('go/'+name,400,114,`${a}: ${s}`,`<rect x=".5" y=".5" width="399" height="113" rx="4" fill="${C.panel}" stroke="${C.line}"/>\n`+d+h(140,54,a,{size:20})+t(140,81,s,{c:C.green,size:16}));

// 15. the cover of the README: the mouth from the app, which opens once
const jaw='M-900 -200H1260V2H360C330 4 312 8 300 14L276 96C268 52 256 26 240 18C220 12 200 18 190 30C186 35 174 35 170 30C160 18 140 12 120 18C104 26 92 52 84 96L60 14C48 8 30 4 0 2H-900Z';
b='<style>@keyframes up{from{transform:translateY(150px)}}@keyframes down{from{transform:translateY(-150px)}}.up{animation:up 1.1s .3s cubic-bezier(.2,.8,.2,1) both}.down{animation:down 1.1s .3s cubic-bezier(.2,.8,.2,1) both}@media(prefers-reduced-motion:reduce){.up,.down{animation:none}}</style>\n';
b+='<linearGradient id="bone" gradientUnits="userSpaceOnUse" x1="0" y1="-30" x2="0" y2="92"><stop offset="0" stop-color="#121715"/><stop offset=".5" stop-color="#3d4a44"/><stop offset="1" stop-color="#eef4f1"/></linearGradient>\n';
b+='<g>'+h(480,262,'fangscan',{mid:true,size:104})+h(480,318,'Is this download safe?',{mid:true,size:34,c:C.green})+'</g>\n';
b+=`<g class="up"><path transform="translate(0 28) scale(2.667 2)" d="${jaw}" fill="url(#bone)"/></g>\n<g class="down"><path transform="translate(0 492) scale(2.667 -2)" d="${jaw}" fill="url(#bone)"/></g>\n`;
save('cover',960,520,'fangscan. Is this download safe?',b);

// 16. the doors of the README: each is the summary of something that folds open
const doors={
'plays-dead':['It catches scripts that play dead','Harmless while you watch. Not on a real PC.',rect(30,34,62,44,C.edge,4)+rect(54,78,14,12,C.edge)+rect(42,90,38,5,C.edge)+rect(104,34,62,44,C.red,4)+rect(128,78,14,12,C.red)+rect(116,90,38,5,C.red)+line('M48 56h26',C.ink,4)+alarm(123,44,24,C.ink,C.red)],
boxes:['It opens the box inside the box','Even a locked one, if the password is in its name.',[0,1,2].map(i=>line(`M${42+i*16} ${22+i*13}h${112-i*32}v${84-i*26}h${-(112-i*32)}z`,i===2?C.red:C.edge,3)).join('')],
kinds:['It treats every kind of file its own way','Only JavaScript is run, and only in a sealed sandbox.',[[C.green,'JS'],[C.edge,'PDF'],[C.text,'EXE']].map(([c,s],i)=>rect(30+i*47,32,42,62,c,3)+M(51+i*47,69,s,{c:C.ink,size:17,mid:true})).join('')],
file:['It tells you what to do','In plain words, with the reasons next to it.',[0,1,2].map(i=>line(`M40 ${36+i*26}l8 8 14-15`,C.green,5)+rect(80,32+i*26,82-i*14,8,C.text)).join('')],
unknown:["It says so when it doesn't know",'A file it could not check is never called clean.',page(62,18,70,90)+M(97,82,'?',{c:C.text,size:46,mid:true})],
stays:['It keeps your files on your PC','No uploads, no account, no update check.',lock(0,0,C.green).replace(/^/,'<g transform="translate(70 24) scale(1.4)">')+'</g>\n'],
};
fs.mkdirSync(out+'/door',{recursive:true});
for(const [name,[a,s,d]] of Object.entries(doors))save('door/'+name,920,126,a+'. '+s,`<rect x=".5" y=".5" width="919" height="125" rx="4" fill="${C.panel}" stroke="${C.line}"/>\n`+d+h(204,60,a,{size:32})+t(204,94,s,{size:21}));
