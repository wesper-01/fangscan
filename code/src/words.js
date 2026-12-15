// How findings are put in plain words. Shared by the report (dashboard.html) and the app (app.html): both define `data`
// and `inApp` first. Strings from a scan can be written by malware, so they only ever become text, never markup.
const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
};
const icon = kind => document.getElementById("icon-" + kind).content.firstElementChild.cloneNode(true);
const num = n => n.toLocaleString("en-US");
const compact = n => n >= 1e6 ? (n / 1e6).toFixed(1) + "M" : n >= 1e4 ? (n / 1e3).toFixed(1) + "K" : num(n);
const size = b => b >= 1e9 ? (b / 1e9).toFixed(1) + " GB" : (b / 1e6).toFixed(1) + " MB";
const duration = s => s >= 3600 ? Math.floor(s / 3600) + " h " + Math.round(s % 3600 / 60) + " min"
  : s >= 60 ? Math.floor(s / 60) + " min " + Math.round(s % 60) + " s" : s.toFixed(1) + " s";

const isEvasive = f => f.reasons.some(r => r[1] === data.evasive);
const verdictOf = f => f.score >= data.malware ? "malware" : "suspicious";
const VERDICT = { malware: ["critical", "Dangerous"], suspicious: ["serious", "Not sure"] };
// "double extension .pdf.js" and "program disguised as .jpg" group by their kind, not the extension.
const kindOf = why => why.replace(/^\[(sandbox|decoded)\] /, "").replace(/ \.[\w.]+$/, "").replace(/, [\d.]+ bits\/byte/, "");
const placeOf = f => f.inside ? f.path + " > " + f.inside : f.path;
const folderOf = path => path.replace(/[\\/][^\\/]*$/, "");
const techniqueName = id => id + " " + data.techniques[id].split(": ").pop();
const sentence = s => s[0].toUpperCase() + s.slice(1);
const tail = (s, n) => s.length > n ? "…" + s.slice(s.length - n + 1) : s;


// ---------- plain words ----------
// What each kind of finding means for the person at the PC, worst first: [techniques, sign].
const SIGNS = [
  [["T1486", "T1490"], "Can lock your files or delete their backups, like ransomware"],
  [["T1041", "T1567"], "Sends private data to someone else"],
  [["T1555", "T1528", "T1003", "T1187"], "Goes after saved passwords and logins"],
  [["T1056"], "Can record what you type"],
  [["T1113", "T1115", "T1125"], "Can watch your screen, camera or clipboard"],
  [["T1005"], "Looks for private files, such as crypto wallets"],
  [["T1496"], "Uses your PC to make money for someone else (crypto mining)"],
  [["T1562"], "Tries to switch off your antivirus"],
  [["T1553.002"], "Its signature is broken or can't be trusted"],
  [["T1055", "T1620"], "Hides inside other programs while it runs"],
  [["T1547", "T1053"], "Makes itself start again with Windows"],
  [["T1105", "T1197", "T1221"], "Downloads more files from the internet"],
  [["T1027.013"], "Is locked with a password, and fangscan can't guess it"],
  [["T1059", "T1218", "T1564", "T1559.002", "T1204", "T1203"], "Runs commands on your PC"],
  [["T1027", "T1140", "T1497.003"], "Hides what it really does"],
];
// Findings without a technique that are clear enough to show as they are.
const CLEAR = /^(on your list|contacts an address|blocked by|more archives|tries to unpack|the only file in|locked to keep|mentions tools|can't be unpacked|hidden in a document|hides macros|has a macro|has macros|script |fetches )|\(your rule\)$/;
function signsOf(f) {
  const has = ids => f.techniques.some(t => ids.some(id => t === id || t.startsWith(id + ".")));
  const signs = isEvasive(f) ? ["Acts harmless when it thinks it's being checked"] : [];
  signs.push(...f.reasons.filter(r => CLEAR.test(r[1])).map(r => sentence(r[1])));
  for (const [, why] of f.reasons) {
    const fake = why.match(/^program disguised as (\.\w+)/), double = why.match(/^double extension (\.\w+)/);
    if (fake) signs.push("Is a program pretending to be a " + fake[1] + " file");
    if (double) signs.push("Has a name that makes it look like a " + double[1] + " file");
    if (why.startsWith("right-to-left")) signs.push("Uses a trick that shows its name backwards, to hide what kind of file it is");
  }
  // Already said in other words: it plays dead, or nobody can look inside.
  const told = isEvasive(f) || has(["T1027.013"]) || f.reasons.some(r => r[1].startsWith("more archives"));
  for (const [ids, sign] of SIGNS) if (has(ids) && !(told && ids[0] === "T1027")) signs.push(sign);
  if (!signs.length) signs.push(...f.reasons.filter(r => r[0] > 0).map(r => sentence(kindOf(r[1]))));
  return signs.slice(0, 4);
}
const KINDS = {
  "Program": "exe dll scr com pif cpl msi", "Script, a small program in a text file": "js mjs cjs jse vbs vbe wsf hta ps1 psm1 bat cmd",
  "Archive": "zip rar 7z 001 cab", "Disc image": "iso img", "Virtual disk": "vhd vhdx",
  "PDF": "pdf", "Word document": "doc docx docm dot dotx dotm rtf", "Excel workbook": "xls xlsx xlsm xlsb xlt xltx xltm xla xlam", "PowerPoint presentation": "ppt pptx pptm pps ppsx ppsm pot potx potm", "Web page": "html htm svg", "Shortcut": "lnk",
};
function kindOfFile(f) {
  const ext = nameOf(f).split(".").pop().toLowerCase();
  const kind = Object.keys(KINDS).find(k => KINDS[k].split(" ").includes(ext));
  return kind ? kind + " (." + ext + ")" : "." + ext + " file";
}
// What people call the archive a file is in.
const archiveOf = f => ({ rar: "RAR", "7z": "7z file", iso: "disc image", img: "disc image", vhd: "virtual disk", vhdx: "virtual disk", cab: "CAB", pdf: "PDF", zip: "ZIP" })[f.path.toLowerCase().replace(/\.001$/, "").split(".").pop()] || (/\.(do[ct]|xl[sta]|p[po][tsa]|rtf)[xmb]?$/i.test(f.path) ? "document" : "ZIP");
const inDocument = f => ["PDF", "document"].includes(archiveOf(f));
const last = path => path.split(/[\\/]/).pop();
const nameOf = f => last(f.inside ? f.inside.split(" > ").pop() : f.path);
// The scanner's reason for a file it could not fully check, without the state it starts with and without byte counts.
const plainReason = why => sentence(why.replace(/^((not scanned|partially scanned|only partly checked|unsupported|failed): )+/, "").replace(/^(content inspection )?read \d+ of \d+ (archive-entry )?bytes/, "only part of it could be read") || why);

// What fangscan looked at for this file, and whether each check flagged something. Honest: a check with no
// flag means nothing stood out there, not that the file is safe. Shared by the app and the report.
function checksFor(f) {
  const ext = nameOf(f).split(".").pop().toLowerCase();
  const kind = Object.keys(KINDS).find(k => KINDS[k].split(" ").includes(ext)) || "";
  const isProgram = kind === "Program", isScript = kind.startsWith("Script"), isJS = ["js", "mjs", "cjs"].includes(ext);
  const isBox = ["Archive", "Disc image", "Virtual disk"].includes(kind), isDoc = ["PDF", "Word document", "Excel workbook", "PowerPoint presentation"].includes(kind);
  const any = re => f.reasons.some(r => re.test(r[1]));
  const ran = f.chain.length || f.network.length || f.triggers.length || isEvasive(f) || any(/^\[sandbox\]/);
  const out = [], add = (on, bad, ok) => out.push({ state: on ? "flag" : "ok", label: on ? bad : ok });
  add(any(/^(program disguised as|double extension|right-to-left)/), "Its name hides what it really is", "Its name matches the real file");
  if (isBox || isDoc || f.inside) add(!!f.inside || any(/^(more archives|tries to unpack|can't be unpacked|the only file in|locked to keep|hidden in a document|hides macros|has macros|has a macro)/), "Found a problem inside it", "Looked inside, found nothing wrong");
  if (isProgram || isScript) {
    const broken = f.techniques.includes("T1553.002") || any(/signed.*(chang|broke|expir)|signature.*(chang|broke|bad|invalid)/i);
    if (broken) out.push({ state: "flag", label: "Its signature is broken, so it was changed after signing" });
    else add(any(/not signed/i), "No maker has signed it", "Checked who signed it");
  }
  if (any(/^\[decoded\]/)) out.push({ state: "flag", label: "Decoded hidden content and found more" });
  if (isJS && ran) out.push({ state: "flag", label: "Ran it in the sandbox and watched it misbehave" });
  add(any(/^on your list/), "Matches your known-malware list", "Not on your known-malware list");
  if (f.indicators.length) add(any(/^contacts an address/), "Contacts a known bad address", "Its web addresses aren't on your bad-address list");
  return out;
}
// VirusTotal page for this file's fingerprint, so fangscan can be the second check. Empty for files inside archives.
const vtUrl = f => f.hash ? "https://www.virustotal.com/gui/file/" + f.hash : "";
function checklist(f) {
  const ul = el("ul", "checklist");
  for (const c of checksFor(f).sort((a, b) => (b.state === "flag") - (a.state === "flag"))) { // problems first
    const li = el("li", c.state);
    li.append(el("span", "mark", c.state === "flag" ? "!" : "✓"), el("span", "", c.label));
    ul.append(li);
  }
  return ul;
}
// Shown until the first scan. Without check marks: those would look like results.
const CAPABILITIES = [
  "The real file type, even when the name lies",
  "Inside archives, disc images and documents",
  "Who signed programs and scripts",
  "How risky JavaScript behaves, in a sealed sandbox",
  "Hidden and lightly encrypted content, decoded",
  "Your own list of known malware and bad addresses",
];

// The path is chosen by whoever named the file. PowerShell also ends a '...' string at the curly quotes
// ‘ ’ ‚ ‛, so all four are doubled too; -LiteralPath keeps [ and ] in names from acting as wildcards.
function psQuote(s) { return "'" + s.replace(/['\u2018\u2019\u201A\u201B]/g, "$&$&") + "'"; }
function commandsFor(f) {
  const lines = [
    ...(f.inside ? ["# This is about the whole " + archiveOf(f) + ": don't open it to check the file inside"] : []),
    "$f = " + psQuote(f.path),
    "Get-FileHash -LiteralPath $f -Algorithm SHA256        # look the hash up on VirusTotal or MalwareBazaar",
    "Get-Content -LiteralPath $f -Stream Zone.Identifier   # download address, if it came from the internet",
    "Get-AuthenticodeSignature -LiteralPath $f | Format-List Status, SignerCertificate",
    "Start-MpScan -ScanType CustomScan -ScanPath $f   # Microsoft Defender, admin PowerShell",
  ];
  return lines.join("\n");
}

// Attack steps, what it hides from, techniques and addresses. The script wrote some of these strings: text only.
function behaviour(f) {
  const left = el("div"), right = el("div");
  if (f.chain.length) {
    const steps = el("ol", "steps");
    for (const [step, line] of f.chain) {
      const li = el("li");
      li.append(el("strong", "", sentence(step)), el("code", "", line));
      steps.append(li);
    }
    left.append(el("h4", "", "What it did, step by step (as a real PC)"), steps);
  }
  if (f.network.length) {
    left.append(el("h4", "", "Where it went, and what it sent"), el("pre", "", f.network.join("\n")),
      el("p", "note", "None of this left the sandbox. Private data shows as its name, such as document.cookie, because there is no real data in there to steal."));
  }
  const list = (title, items) => {
    if (!items.length) return;
    const ul = el("ul");
    for (const item of items) { const li = el("li"); li.append(item); ul.append(li); }
    right.append(el("h4", "", title), ul);
  };
  list("What it touched", f.touched.map(sentence));
  list("Plays dead when it sees", f.triggers.map(sentence));
  list("MITRE ATT&CK", f.techniques.map(id => {
    const a = el("a", "", techniqueName(id));
    a.href = "https://attack.mitre.org/techniques/" + id.replace(".", "/") + "/";
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    return a;
  }));
  list("Web addresses in it (made unclickable)", f.indicators.map(i => el("code", "", i)));
  const box = el("div", left.childNodes.length ? "behaviour" : "");
  box.append(left, right);
  return box;
}

const CHECK_STARTUP = `Get-ItemProperty HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run*, HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run*
Get-ScheduledTask | Where-Object TaskPath -notlike '\\Microsoft\\*' | Select-Object TaskName, TaskPath, State
Get-ChildItem "$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"`;
const CHECK_DOWNLOADS = `Get-ChildItem $env:TEMP, $env:APPDATA, $env:LOCALAPPDATA, C:\\Users\\Public -Recurse -Depth 2 -File -Include *.exe, *.dll, *.scr, *.js, *.vbs, *.ps1, *.bat, *.hta -ErrorAction SilentlyContinue |
  Where-Object CreationTime -gt (Get-Date).AddDays(-2) | Sort-Object CreationTime -Descending | Select-Object -First 40 CreationTime, FullName
Get-NetTCPConnection -State Established | Select-Object RemoteAddress, RemotePort, OwningProcess`;
const CHECK_DEFENDER = `Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, IsTamperProtected
Get-MpPreference | Select-Object ExclusionPath, ExclusionProcess, ExclusionExtension   # admin PowerShell`;

// Steps are [text, command]. They start from what fangscan found, but it can miss things, so the common
// dangers (stolen passwords, starting with Windows) are covered for every file that may have run.
function quarantineCommand(f) {
  return "$f = " + psQuote(f.path) + "\nNew-Item -ItemType Directory C:\\Quarantine -Force | Out-Null\n"
    + "Move-Item -LiteralPath $f (Join-Path C:\\Quarantine ([IO.Path]::GetFileName($f) + '.quarantined'))";
}

function ifNotOpened(f) {
  const bad = verdictOf(f) === "malware" || isEvasive(f), steps = [];
  steps.push([f.inside ? "Don't " + (inDocument(f) ? "open" : "unpack") + " the " + archiveOf(f) + "." : "Don't open it."]);
  steps.push(["Could it be a false alarm? Ask yourself if you expected this file, if you know who made it, and if what fangscan found fits its job. "
    + "The commands at the end of Technical details show where it came from and who signed it."]);
  if (bad) steps.push([inApp ? "Not sure it's safe? Press Quarantine. It can't run there, and you can put it back later." : "Not sure it's safe? Quarantine it in the fangscan app, where you can put it back later. Without the app, use these commands:",
    quarantineCommand(f)]);
  else steps.push(["If you didn't expect it, delete it. If you did, ask whoever made it, or get it again from the official site."]);
  steps.push(["That's all. A file that was never opened hasn't done anything."]);
  return steps;
}

function ifOpened(f) {
  const has = (...ids) => f.techniques.some(t => ids.some(id => t === id || t.startsWith(id + "."))), steps = [];
  steps.push(["Disconnect from the internet now: turn off Wi-Fi or unplug the cable. This stops it from sending more data or fetching more files."]);
  if (has("T1486", "T1490")) steps.push(["It shows signs of ransomware. Unplug backup drives and USB sticks right away. Don't pay and don't delete encrypted files: "
    + "nomoreransom.org, run with the police, has free unlocking tools for some kinds."]);
  const steals = has("T1555", "T1528", "T1003", "T1539", "T1056", "T1041", "T1113", "T1115", "T1125");
  steps.push([(steals ? "It goes after passwords or logins, so assume they are stolen. " : "fangscan didn't see it steal passwords, but it can miss that, so play it safe. ")
    + "From another, clean device: change your email password first, then your bank and other important accounts. Sign out of all sessions, and turn on two-step login. "
    + "Don't type new passwords on this PC until it's clean."]);
  if (has("T1005")) steps.push(["It looks for private files such as crypto wallets. If you have one on this PC, create a new wallet on a clean device and move your funds there."]);
  if (has("T1562")) steps.push(["It tries to switch off your antivirus. Check that protection is on, and remove exclusions you didn't add.", CHECK_DEFENDER]);
  if (has("T1055", "T1620")) steps.push(["It can hide inside other programs, so closing its window doesn't stop it. Don't skip the offline scan below."]);
  if (has("T1496")) steps.push(["It can use your PC to mine cryptocurrency. Look in Task Manager for a program that keeps the processor or graphics card busy."]);
  steps.push([(has("T1547", "T1053") ? "It makes itself start with Windows. " : "Check that nothing new starts with Windows. ")
    + "Look for names you don't recognise here. Search for a name before removing it, since many are normal.", CHECK_STARTUP]);
  if (has("T1105", "T1197")) steps.push(["It downloads more files. Look for programs that appeared around the time you opened it: this lists the newest 40 from the last two days, and can take a minute or two. "
    + (f.indicators.length ? "The web addresses it uses are listed in this report." : ""), CHECK_DOWNLOADS]);
  steps.push([inApp ? "Press Quarantine, so nobody opens it again." : "Quarantine the file in the fangscan app, so nobody opens it again, or use these commands:", quarantineCommand(f)]);
  steps.push(["Save your work, then run a Microsoft Defender Offline scan in an admin PowerShell. Your PC restarts and is checked for about 15 minutes before Windows loads.", "Start-MpWDOScan"]);
  if (isEvasive(f)) steps.push(["It hides from scanners, so a clean scan result is not proof that it's gone."]);
  steps.push(["Know when to stop. If it asked for administrator rights and you said yes, or if a step above turned something up, the safe choice is a fresh start: "
    + "copy your documents and photos, but no programs or scripts, then use Settings > System > Recovery > Reset this PC > Remove everything."]);
  return steps;
}

