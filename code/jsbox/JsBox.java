import org.mozilla.javascript.*;
import org.mozilla.javascript.typedarrays.NativeArrayBuffer;
import org.mozilla.javascript.typedarrays.NativeArrayBufferView;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;

/**
 * Runs one untrusted JavaScript file inside Rhino with no way to reach Java, files, network or processes.
 * Host objects (WScript, ActiveXObject, require, document...) are Spies: every call, `new` and property
 * write is printed one per line, so the Rust side can match its rules against what the script really did.
 *
 * One JVM runs the sample once, on one made-up machine: "vm" (every sandbox giveaway), "pc" (a real PC) or
 * "pc+<trait>" (a real PC with one giveaway). Comparing runs shows what a script hides from, and separate
 * JVMs mean a run that hangs, floods or crashes can't touch the others.
 */
public class JsBox {
    static final int MAX_NOISE = 400, MAX_KNOWN = 2000, PER_RULE = 20, MAX_TEXT = 4000, MAX_CALLBACKS = 100, MAX_BYTES = 8 << 20;
    static final long BUDGET = 50_000_000; // interpreter instructions before the script is killed
    /**
     * The TypeScript converter is a big program itself, but it still gets an end: attacker input is what it reads. This,
     * not the clock, decides whether a script is converted, so a busy PC gets the same answer. About 10 s of its work.
     */
    static final long CONVERT_BUDGET = 1_000_000_000L;
    static final int STALL_MS = 3000; // no instruction counted for this long: stuck inside one built-in call
    /**
     * Rhino's names for Java. initSafeStandardObjects() leaves them out; a script that reaches for one is told it
     * isn't there (undefined), and the trace says "blocked:" so the attempt is reported instead of lost in a catch.
     */
    static final String[] JAVA_NAMES = {"java", "javax", "Packages", "JavaImporter", "JavaAdapter", "importPackage", "importClass", "getClass"};
    static final String[] HOSTS = {
        "WScript", "WSH", "ActiveXObject", "GetObject", "document", "location", "navigator", "screen",
        "XMLHttpRequest", "fetch", "require", "process", "module", "exports", "Buffer", "console",
        "setTimeout", "setInterval", "setImmediate", "clearTimeout", "clearInterval", "requestAnimationFrame", "queueMicrotask",
        "localStorage", "sessionStorage", "indexedDB", "caches", "WebSocket", "WebAssembly", "Worker", "SharedWorker",
        "EventSource", "Image", "Audio", "AudioContext", "OfflineAudioContext", "Notification", "MutationObserver",
        "FormData", "Headers", "Request", "Response", "Blob", "File", "FileReader", "URL", "URLSearchParams", "TextEncoder",
        "TextDecoder", "crypto", "performance", "history", "alert", "confirm", "prompt", "importScripts", "addEventListener",
        "removeEventListener", "postMessage", "open", "matchMedia", "getComputedStyle",
        "clearImmediate", "cancelAnimationFrame", "requestIdleCallback", "structuredClone", "AbortController", "Event", "CustomEvent",
        "EventTarget", "MessageChannel", "BroadcastChannel", "IntersectionObserver", "ResizeObserver", "PerformanceObserver", "DOMParser",
        "HTMLElement", "customElements", "ReadableStream", "Intl", "WeakRef", "FinalizationRegistry", "Atomics",
    };
    /**
     * What environment checks get back: {trait, key, real PC, analysis machine}. A key is a property name, a method name
     * with "()", a full path, or a WMI class and property. A trait is one kind of sandbox giveaway; "pc+<trait>" switches on
     * just that one, to find which one a script checks for. The analysis machine mimics VirtualBox, Windows Sandbox (whose
     * user really is WDAGUtilityAccount) and an automated browser.
     */
    static final Object[][] SIGNS = {
        {"model", "model", "XPS 15 9530", "VirtualBox"}, {"model", "manufacturer", "Dell Inc.", "innotek GmbH"},
        {"model", "serialnumber", "5CG1234XYZ", "VirtualBox-6d1e2f"},
        {"model", "win32_videocontroller:name", "NVIDIA GeForce RTX 4060 Laptop GPU", "VirtualBox Graphics Adapter"},
        {"model", "win32_videocontroller:caption", "NVIDIA GeForce RTX 4060 Laptop GPU", "VirtualBox Graphics Adapter"},
        {"model", "macaddress", "F8:E4:3B:5A:91:0C", "08:00:27:5A:91:0C"},
        {"cpu", "numberofprocessors", 8.0, 1.0}, {"cpu", "numberoflogicalprocessors", 16.0, 1.0}, {"cpu", "numberofcores", 8.0, 1.0},
        {"cpu", "hardwareconcurrency", 16.0, 1.0}, {"cpu", "cpus()", 16, 1},
        {"memory", "totalphysicalmemory", "34359738368", "2147483648"}, {"memory", "totalmem()", 34359738368.0, 2147483648.0},
        {"memory", "devicememory", 8.0, 1.0},
        {"disk", "win32_logicaldisk:size", "1023089995776", "42947571712"}, {"disk", "win32_diskdrive:size", "1024203640320", "42949672960"},
        {"disk", "totalsize", 1023089995776.0, 42947571712.0},
        {"names", "username", "alex", "WDAGUtilityAccount"}, {"names", "computername", "DESKTOP-7Q2K9LM", "SANDBOX-7F3A"},
        {"names", "hostname()", "DESKTOP-7Q2K9LM", "SANDBOX-7F3A"}, {"names", "scriptname", null, "sample.js"},
        {"names", "scriptfullname", null, "C:\\Users\\WDAGUtilityAccount\\Desktop\\sample.js"},
        {"uptime", "uptime()", 259200.0, 240.0},
        {"tools", "win32_process:name", "explorer.exe", "VBoxService.exe"}, {"tools", "win32_process:caption", "explorer.exe", "VBoxService.exe"},
        {"tools", "win32_service:name", "Spooler", "VBoxService"}, {"tools", "tools", false, true}, // are its files and registry keys there?
        {"automation", "webdriver", false, true}, {"automation", "navigator.plugins.length", 5.0, 0.0},
        {"automation", "navigator.languages.length", 2.0, 0.0},
        {"automation", "navigator.useragent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/143.0.0.0 Safari/537.36"},
        {"automation", "navigator.platform", "Win32", "Linux x86_64"}, {"automation", "outerwidth", 1920.0, 0.0}, {"automation", "outerheight", 1040.0, 0.0},
        {"automation", "webglvendor", "Google Inc. (NVIDIA)", "Google Inc. (Google)"},
        {"automation", "webglrenderer", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Laptop GPU Direct3D11)", "ANGLE (Google, Vulkan (SwiftShader Device))"},
        {"screen", "screen.width", 1920.0, 800.0}, {"screen", "screen.height", 1080.0, 600.0}, {"screen", "screen.availwidth", 1920.0, 800.0},
        {"screen", "screen.availheight", 1040.0, 600.0}, {"screen", "innerwidth", 1905.0, 800.0}, {"screen", "innerheight", 945.0, 600.0},
        {"clock", "clock", true, false}, // false: sleeps end at once but the clock stands still, as in naive sandboxes
        {"user", "user", true, false}, // does anyone move the mouse?
        {"ci", "ci", null, "true"}, // a build server, which is no sign of an analysis machine
    };
    /** Ordinary pages read these all the time, so reading one is noted but is no sign of a VM check. */
    static final Set<String> ORDINARY = Set.of("scriptname", "scriptfullname", "navigator.useragent", "navigator.platform", "navigator.plugins.length",
        "navigator.languages.length", "screen.width", "screen.height", "screen.availwidth", "screen.availheight");
    /** Files, registry keys and programs that only analysis machines have. */
    static final Pattern TOOLS = Pattern.compile("vbox|virtualbox|vmware|vmtools|vmmouse|vmhgfs|qemu|sandboxie|sbie|wireshark|procmon|x64dbg|ollydbg|fiddler", Pattern.CASE_INSENSITIVE);
    static final Pattern WMI_CLASS = Pattern.compile("win32_\\w+");
    static final Pattern USUAL_PLACE = Pattern.compile("windows|program files|system32|powershell", Pattern.CASE_INSENSITIVE);
    /** Windows Script Host's own identity, the same on every machine: scripts quit when it looks wrong. */
    static final Map<String, Object> WSH = Map.of(
        "wscript.name", "Windows Script Host", "wscript.version", "5.812", "wscript.interactive", true,
        "wscript.fullname", "C:\\Windows\\System32\\wscript.exe", "wscript.path", "C:\\Windows\\System32");
    /** What Node and a web page say on any Windows PC. Scripts check it before they act, and a vague answer would end the run there. */
    static final Map<String, Object> PLATFORM = new HashMap<>(Map.of(
        "process.platform", "win32", "process.arch", "x64", "process.version", "v22.12.0", "process.versions.node", "22.12.0",
        "process.env.os", "Windows_NT", "os.platform()", "win32", "os.type()", "Windows_NT", "os.arch()", "x64",
        "document.readystate", "complete"));
    static {
        PLATFORM.put("document.visibilitystate", "visible");
        PLATFORM.put("process.argv.length", 2.0);
    }
    /** What a script finds when it goes through the environment, often for names like the last two. */
    static final String[] ENVIRONMENT = {"APPDATA", "PATH", "NPM_TOKEN", "AWS_SECRET_ACCESS_KEY"};
    /** require("node:os") and import os from "os" are both just os. */
    static final Pattern MODULE = Pattern.compile("^require\\(\"(?:node:)?(\\w+)\"\\)(?:\\.default)?");
    /** Set on build servers. Some scripts act only there, others never do: see "pc+ci". */
    static final Pattern CI = Pattern.compile("process\\.env\\.(ci|continuous_integration|github_actions|gitlab_ci|travis|circleci|buildkite|tf_build|jenkins_url)");
    static final Map<String, Object> ENGINE = Map.of(
        "ScriptEngine", "JScript", "ScriptEngineMajorVersion", 5.0, "ScriptEngineMinorVersion", 8.0,
        "ScriptEngineBuildVersion", 16384.0);
    /** window.onload = function () {...}: the window is the global scope itself, which logs nothing. */
    static final Pattern PAGE_EVENT = Pattern.compile("on(load|pageshow|focus|message|click|mousemove|keydown|scroll|beforeunload|unload)");
    /** JScript's WMI iterator: yields the collection once, so its fields get read. */
    static final String ENUMERATOR = String.join("\n",
        "function Enumerator(c) {",
        "  var done = false;",
        "  this.atEnd = function () { return done; }; this.moveNext = function () { done = true; }; this.item = function () { return c; };",
        "}",
        // Rhino has no names for these; converted loops and generators stop without the first.
        "['asyncIterator', 'dispose', 'asyncDispose'].forEach(function (name) {",
        "  if (!Symbol[name]) Object.defineProperty(Symbol, name, {value: Symbol('Symbol.' + name)});",
        "});");

    /**
     * Drives TypeScript's converter. What its version (4.9) doesn't know, or passes on although Rhino can't read it, is
     * replaced by something older: what a script does matters here, not which letters its patterns match.
     */
    static final String CONVERT = String.join("\n",
        "function older(context) {",
        "  return function (file) {",
        "    function visit(node) {",
        "      if (ts.isMetaProperty(node) && node.keywordToken === ts.SyntaxKind.ImportKeyword)", // import.meta
        "        return ts.factory.createIdentifier('({url: ' + JSON.stringify(here) + ', main: true})');",
        "      if (ts.isRegularExpressionLiteral(node)) {",
        "        var end = node.text.lastIndexOf('/'), flags = node.text.slice(end + 1), body = node.text.slice(0, end);",
        "        if (flags.indexOf('v') >= 0) return ts.factory.createRegularExpressionLiteral('/(?:)/' + flags.replace(/[dv]/g, ''));",
        "        return ts.factory.createRegularExpressionLiteral(body.replace(/\\(\\?[ims]*(-[ims]*)?:/g, '(?:') + '/' + flags.replace('d', ''));",
        "      }",
        "      if (ts.isExportSpecifier(node) && /^[\"']/.test(source.slice(node.name.pos).trim())) return undefined;", // export {v as "a-b"}
        "      return ts.visitEachChild(node, visit, context);",
        "    }",
        "    return ts.visitNode(file, visit);",
        "  };",
        "}",
        "function convert(code, target) {",
        "  var options = {target: target, module: 1, downlevelIteration: true, allowJs: true};",
        "  return ts.transpileModule(code, {compilerOptions: options, transformers: {before: [older]}}).outputText;",
        "}",
        "source = source.replace(/([\"'])\\s*with\\s*(?=\\{[^{}]*\\})/g, '$1 assert ')", // import ... with {type: "json"}
        "  .replace(/\\b(await\\s+)?using(?=\\s+[\\w$\\\\]+\\s*=[^=>])/g, 'const');",
        "var old = convert(source, 1);",
        // Waiting at the top level only works in modules: what is left of it is put in a function and converted again.
        "/\\bawait\\b/.test(old) ? convert('(async function () {' + convert(source, 9) + '\\n})()', 1) : old");

    /** Touches Rhino's lazily loaded parts (regex, dates, JSON...) before the security manager goes on. */
    static final String WARMUP = String.join("\n",
        "JSON.parse(JSON.stringify({a: [1, 'b', null]})); /a+/gi.test('aA'); 'x'.replace(/x/g, 'y').split('');",
        "new Date().toISOString(); Date.now(); [3, 1, 2].sort().map(function (n) { return n * 2; });",
        "parseInt('7', 10); parseFloat('1.5'); Math.max(1, 2); encodeURIComponent('a b'); escape('a b'); unescape('%41');",
        "String.fromCharCode(65); 'abc'.charCodeAt(0); new RegExp('b').exec('abc'); typeof Symbol; [1, 2].indexOf(2);",
        "eval('1+1'); new Function('return 1')(); Date(); try { null.x; } catch (e) { e.message; }");

    static PrintStream out;
    static String[] patterns = {}; // fangscan's lowercase rule patterns, sent on stdin
    static int[] quota = {};
    static int noise; // lines left for calls no rule matches; none during warm-up
    static int known; // lines left for calls a rule matches, besides the rule's own
    static volatile long budget;
    static boolean converting;
    static long skewMs;
    static final List<String[]> encoded = new ArrayList<>(); // {what btoa returned, what went in}
    static final Map<String, Object> storage = new HashMap<>();
    static long started;
    static Map<String, Object> profile;
    static final Deque<Function> callbacks = new ArrayDeque<>();
    /** Methods of objects the script hands over, as in module.exports = {start() {...}}. They run after the other callbacks. */
    static final Deque<Function> methods = new ArrayDeque<>();
    /** Repeating timers that still go on, each with what it runs. Their later rounds come last, as they may never end. */
    static final Deque<Object[]> repeating = new ArrayDeque<>();
    static Function round; // the timer or handler being run
    /** Pretend objects the script turned into text, to know that text again: see JSON.parse. */
    static final Set<String> spoken = new HashSet<>();
    /** Whether the script ran code that was made up here: see running. */
    static boolean unseen;
    /** Whether the script looked for a build server. */
    static boolean looked;
    /** Whether the last thing asked about was a folder. Every other one is, so a walk through folders sees both and ends. */
    static boolean folder;
    static final ContextFactory factory = new ContextFactory() {
        @Override protected void observeInstructionCount(Context cx, int n) {
            if ((budget -= n) < 0) throw new Killed("instruction budget used up (endless loop?)");
        }
    };

    /** java.lang.Errors, so the script's own try/catch can't swallow them. */
    static class Killed extends Error {
        Killed(String why) { super(why, null, false, false); }
    }

    static class Exit extends Error {
        Exit(String how) { super(how, null, false, false); }
    }

    static final int MAX_SAMPLE = 64 << 20;

    static byte[] sample(InputStream in) throws IOException {
        StringBuilder line = new StringBuilder();
        for (int b = in.read(); b != '\n'; b = in.read()) {
            if (b < '0' || b > '9' || line.length() > 9) throw new IOException("no sample length");
            line.append((char) b);
        }
        int size = Integer.parseInt(line.toString());
        if (size > MAX_SAMPLE) throw new IOException("sample too large");
        byte[] raw = in.readNBytes(size);
        if (raw.length != size) throw new IOException("sample cut short");
        return raw;
    }

    @SuppressWarnings("removal") // SecurityManager: present in the bundled Java 17, removed from newer Java
    public static void main(String[] args) throws Exception {
        out = new PrintStream(new FileOutputStream(FileDescriptor.out), true, StandardCharsets.UTF_8);
        profile = machine(args[1].equals("convert") ? "pc" : args[1], args[2]);
        // The sample comes first on stdin: its length on a line of its own, then that many bytes. "-" is the only
        // first argument fangscan passes; a path is still accepted for running the sandbox by hand.
        byte[] raw = args[0].equals("-") ? sample(System.in) : Files.readAllBytes(Path.of(args[0]));
        String src = raw.length >= 2 && raw[0] == (byte) 0xFF && raw[1] == (byte) 0xFE
            ? new String(raw, 2, raw.length - 2, StandardCharsets.UTF_16LE)
            : new String(raw, StandardCharsets.UTF_8);

        // Second wall behind Rhino's lockdown: once the sample's file is read and Rhino is warmed up,
        // this JVM may not touch files, the network, other programs or private Java internals.
        String converter = args[1].equals("convert") ? Files.readString(Path.of(args[3])) : null;
        runOnce(WARMUP);
        try {
            System.setSecurityManager(new SecurityManager());
        } catch (UnsupportedOperationException | SecurityException e) {
            // Java 24+ has no SecurityManager. Rather than run hostile code behind one wall instead of two, don't run it.
            out.println("unavailable: this Java has no SecurityManager (needs Java 17-23), so the sample was not run");
            return;
        }
        if (converter != null) {
            convert(converter, src);
            return;
        }
        out.println("== guard security-manager");
        patterns = new String(System.in.readAllBytes(), StandardCharsets.UTF_8).lines().filter(p -> !p.isEmpty()).toArray(String[]::new);
        quota = new int[patterns.length];
        Arrays.fill(quota, PER_RULE);
        noise = MAX_NOISE;
        known = MAX_KNOWN;
        watchdog();
        runOnce(conditionalCompilation(src));
    }

    /**
     * Ends the run when the script hangs where instructions aren't counted, such as indexOf over 4 billion slots.
     * halt() is allowed under the SecurityManager: code from the class path always holds exitVM.
     */
    static void watchdog() {
        Thread t = new Thread(() -> {
            for (long last = -1; ; last = budget) {
                try { Thread.sleep(STALL_MS); } catch (InterruptedException e) { return; }
                if (budget == last) {
                    out.println("killed: stuck inside one built-in call");
                    Runtime.getRuntime().halt(converting ? 3 : 0); // a cut-off conversion must not pass as finished
                }
            }
        });
        t.setDaemon(true);
        t.start();
    }

    /** The machine a script sees: a real PC, with every giveaway ("vm") or one kind of them ("pc+cpu"). */
    static Map<String, Object> machine(String name, String fileName) {
        Map<String, Object> m = new HashMap<>();
        boolean known = !name.startsWith("pc+");
        for (Object[] sign : SIGNS) {
            boolean shows = name.equals("vm") && !sign[0].equals("ci") || name.equals("pc+" + sign[0]);
            known |= shows;
            m.put((String) sign[1], sign[shows ? 3 : 2]);
        }
        if (!known) throw new IllegalArgumentException(name);
        m.putIfAbsent("scriptname", fileName);
        m.putIfAbsent("scriptfullname", "C:\\Users\\alex\\Downloads\\" + fileName);
        return m;
    }

    /**
     * Rewrites modern JavaScript (classes, async, import...) in the older kind Rhino understands, with TypeScript's converter
     * running behind the same walls as a sample. The result goes to stdout.
     */
    static void convert(String converter, String src) throws InterruptedException {
        converting = true;
        Thread t = new Thread(null, () -> {
            try (Context cx = factory.enterContext()) {
                budget = CONVERT_BUDGET; // fangscan's 60 s limit and the job object's memory limit stay behind it
                cx.setInterpretedMode(true);
                cx.setInstructionObserverThreshold(100_000);
                cx.setLanguageVersion(Context.VERSION_ES6);
                cx.setClassShutter(className -> false);
                ScriptableObject g = cx.initSafeStandardObjects();
                cx.evaluateString(g, converter, "converter", 1, null);
                // Only now: parsing the converter counts no instructions for seconds on a busy PC, and nothing of the
                // sample has been read yet. fangscan's 60 s limit covers that part.
                watchdog();
                g.put("source", g, src);
                g.put("here", g, "file:///" + profile.get("scriptfullname").toString().replace('\\', '/'));
                out.print(Context.toString(cx.evaluateString(g, CONVERT, "convert", 1, null)));
                out.flush();
            } catch (Throwable e) { // out of budget, or the script crashed the converter
                System.exit(budget < 0 ? 4 : 3); // half a conversion is no use; fangscan sees why and keeps the original
            }
        }, "convert", 64 << 20); // deeply nested code needs a deep stack
        t.start();
        t.join();
    }

    /**
     * JScript's conditional compilation: Windows Script Host runs code inside these comments, other engines skip it.
     * shortcut: @if conditions with nested parentheses are not understood; real samples use plain ones.
     */
    static String conditionalCompilation(String src) {
        if (!src.contains("@cc_on")) return src;
        return src.replaceAll("/\\*@cc_on|//@cc_on|/\\*@|@\\*/|@cc_on", " ")
            .replace("@_jscript_version", "5.8")
            .replaceAll("@_(win32|win64|x86|amd64|jscript)\\b", "true")
            .replaceAll("@if\\s*(\\([^()]*\\))", "if $1 {")
            .replaceAll("@elif\\s*(\\([^()]*\\))", "} else if $1 {")
            .replaceAll("@else\\b", "} else {")
            .replaceAll("@end\\b", "}")
            .replaceAll("@set\\s+@", "var ")
            .replaceAll("@(\\w+)", "$1");
    }

    static Script compile(Context cx, String src) {
        try {
            return cx.compileString(src, "sample", 1, null);
        } catch (EvaluatorException e) {
            if (!e.details().contains("invalid return")) throw e;
            return cx.compileString("(function () {" + src + "\n})()", "sample", 1, null); // Node runs a file as a function body
        }
    }

    /** Where the script's own names live: see exec. */
    static Scriptable home;

    /**
     * Node gives each file names of its own, so const fetch = require("node-fetch") is fine there. Rhino has one scope for
     * all and refuses a const that clashes with our fetch, before it runs a single line: such code gets a scope inside ours.
     */
    static Object exec(Context cx, Script script) {
        Scriptable g = ScriptableObject.getTopLevelScope(home);
        try {
            return script.exec(cx, home, g);
        } catch (EcmaError e) {
            if (!e.details().contains("redeclaration of ")) throw e;
            Scriptable own = cx.newObject(home);
            own.setPrototype(null);
            own.setParentScope(home);
            home = own;
            return script.exec(cx, home, g);
        }
    }

    static void runOnce(String src) {
        budget = BUDGET;
        skewMs = 0;
        callbacks.clear();
        methods.clear();
        repeating.clear();
        spoken.clear();
        folder = unseen = looked = false;
        storage.clear();
        started = System.currentTimeMillis();
        try (Context cx = factory.enterContext()) {
            cx.setInterpretedMode(true); // instruction counting only works in the interpreter
            cx.setInstructionObserverThreshold(10_000);
            cx.setMaximumInterpreterStackDepth(2_000);
            cx.setLanguageVersion(Context.VERSION_ES6);
            cx.setClassShutter(className -> false); // no Java class is ever visible to the script
            ScriptableObject g = cx.initSafeStandardObjects(); // no Packages / java / JavaImporter globals
            hooks(cx, g);
            home = g;
            Script script;
            try {
                script = compile(cx, src);
            } catch (RhinoException e) {
                out.println("unreadable: " + cut(oneLine(e.details()))); // modern syntax, or not JavaScript at all
                return;
            }
            run(() -> {
                try {
                    exec(cx, script);
                } catch (RhinoException e) {
                    out.println("stopped: " + cut(oneLine(e.details()))); // what comes after it was never seen
                    throw e;
                }
            });
            run(cx::processMicrotasks);
            // Event handlers and timers the script registered: fire them, that's often where the payload is.
            for (Object id : g.getIds()) if (PAGE_EVENT.matcher(id.toString()).matches()) queueFunctions(g.get(id.toString(), g));
            for (int i = 0; i < MAX_CALLBACKS && !(callbacks.isEmpty() && methods.isEmpty() && repeating.isEmpty()); i++) {
                if (callbacks.isEmpty() && methods.isEmpty()) {
                    repeating.add(repeating.peek());
                    callbacks.add((Function) repeating.poll()[1]);
                }
                Function f = round = callbacks.isEmpty() ? methods.poll() : callbacks.poll();
                Spy event = new Spy(g, "event", "event");
                run(() -> f.call(cx, g, g, new Object[] {event, event, event}));
                // Node's callbacks get an error first, and do nothing more when there is one.
                if (f instanceof BaseFunction && ((BaseFunction) f).getLength() > 1) run(() -> f.call(cx, g, g, new Object[] {null, event, event}));
                round = null;
                run(cx::processMicrotasks); // what waits on a promise goes on here
            }
            if (!callbacks.isEmpty() || !methods.isEmpty() || !repeating.isEmpty()) throw new Killed("more than " + MAX_CALLBACKS + " timers and handlers");
        } catch (Exit e) {
            out.println("exit: " + cut(oneLine(e.getMessage())));
        } catch (Killed k) {
            out.println("killed: " + k.getMessage());
        } catch (SecurityException e) {
            out.println(refused(e));
        } catch (Throwable t) { // OutOfMemoryError, StackOverflowError...
            out.println("killed: " + t.getClass().getName());
        }
    }

    /**
     * A SecurityException means the script got past Rhino's lockdown and the JVM's second wall stopped it. That must
     * never pass as an ordinary script error, so it gets a line of its own.
     */
    static String refused(Throwable e) {
        return "blocked: security-manager refused " + cut(oneLine(String.valueOf(e.getMessage())));
    }

    static SecurityException securityCause(Throwable e) {
        for (Throwable c = e; c != null; c = c.getCause()) if (c instanceof SecurityException) return (SecurityException) c;
        return null;
    }

    /**
     * Everything a script sees that plain JavaScript doesn't have, or that must be watched. All of it is Java,
     * so a script that rewrites Array.prototype.join, Function.prototype.apply and the like can't blind it.
     */
    static void hooks(Context cx, ScriptableObject g) {
        for (String host : HOSTS) if (!g.has(host, g)) g.put(host, g, new Spy(g, host, host));
        String script = (String) profile.get("scriptfullname");
        g.put("__filename", g, script);
        g.put("__dirname", g, script.substring(0, script.lastIndexOf('\\')));
        for (String name : JAVA_NAMES) {
            // Reads as undefined, as in a browser; a script's own variable of that name replaces the trap.
            ScriptableObject trap = (ScriptableObject) cx.newObject(g);
            trap.put("get", trap, new LambdaFunction(g, "get", 0, (c, s, t, a) -> {
                log("blocked: Java access (" + name + ") is not available in the sandbox");
                return Undefined.instance;
            }));
            trap.put("set", trap, new LambdaFunction(g, "set", 1, (c, s, t, a) -> {
                g.delete(name);
                g.put(name, g, a.length > 0 ? a[0] : Undefined.instance);
                return Undefined.instance;
            }));
            trap.put("configurable", trap, true);
            g.defineOwnProperty(cx, name, trap);
        }
        g.put("window", g, g);
        for (String name : new String[] {"self", "top", "parent", "frames", "global"}) g.put(name, g, g);
        for (String name : new String[] {"outerWidth", "outerHeight", "innerWidth", "innerHeight"}) g.put(name, g, profile.get(lower(name)));
        cx.evaluateString(g, ENUMERATOR, "enumerator", 1, null);
        if (!g.has("SharedArrayBuffer", g)) g.put("SharedArrayBuffer", g, g.get("ArrayBuffer", g));
        int hidden = ScriptableObject.DONTENUM;
        ENGINE.forEach((name, value) -> g.defineProperty(name, new LambdaFunction(g, name, 0, (c, s, t, a) -> value), hidden));

        // Payloads hide behind eval, Function and atob: log the decoded code, then run it.
        // shortcut: our eval always runs in the global scope, so code using a caller's locals errors out; fine for droppers.
        g.defineProperty("eval", new LambdaFunction(g, "eval", 1, (c, s, t, a) -> {
            running(a);
            if (a.length == 0 || !(a[0] instanceof CharSequence)) return a.length == 0 ? Undefined.instance : a[0];
            log("eval: " + a[0]);
            return exec(c, c.compileString(a[0].toString(), "eval", 1, null));
        }), hidden);
        g.defineProperty("atob", new LambdaFunction(g, "atob", 1, (c, s, t, a) -> {
            try {
                String in = Context.toString(a.length > 0 ? a[0] : Undefined.instance);
                String decoded = new String(Base64.getMimeDecoder().decode(in), StandardCharsets.ISO_8859_1);
                log("atob: " + decoded);
                return decoded;
            } catch (IllegalArgumentException e) {
                throw Context.reportRuntimeError("atob: invalid base64"); // a plain JS error, never a wrapped Java one
            }
        }), hidden);
        g.defineProperty("btoa", new LambdaFunction(g, "btoa", 1, (c, s, t, a) -> {
            String in = Context.toString(a.length > 0 ? a[0] : Undefined.instance);
            return remember(Base64.getEncoder().encodeToString(in.getBytes(StandardCharsets.ISO_8859_1)), in);
        }), hidden);
        // Node's Buffer is a Uint8Array that can turn itself into text. What else it can do goes nowhere, as with a Spy.
        ScriptableObject buffer = (ScriptableObject) ScriptableObject.getProperty((Scriptable) ScriptableObject.getProperty(g, "Uint8Array"), "prototype");
        buffer.defineProperty("toString", new LambdaFunction(g, "toString", 1, (c, s, t, a) -> {
            byte[] data = bytes(t, "");
            return data == null ? "" : text(data, a.length > 0 && a[0] instanceof CharSequence ? lower(a[0].toString()) : "utf8");
        }), hidden);
        for (String name : BUFFER_METHODS) buffer.defineProperty(name, new LambdaFunction(g, name, 0, (c, s, t, a) -> new Spy(g, "Buffer." + name + "()", "")), hidden);
        ScriptableObject functions = (ScriptableObject) ScriptableObject.getFunctionPrototype(g);
        Function realFunction = (Function) ScriptableObject.getProperty(g, "Function");
        replace(g, "Function", functions, new BaseFunction(g, functions) {
            @Override public Object call(Context c, Scriptable s, Scriptable t, Object[] a) { return construct(c, s, a); }
            @Override public Scriptable construct(Context c, Scriptable s, Object[] a) {
                log("new Function: " + fmt(a));
                running(a);
                return realFunction.construct(c, s, a);
            }
        });

        // An answer from the network or a file is made up here and no JSON. The script gets a pretend object for it, and goes on.
        ScriptableObject json = (ScriptableObject) ScriptableObject.getProperty(g, "JSON");
        Function realParse = (Function) ScriptableObject.getProperty(json, "parse");
        json.defineProperty("parse", new LambdaFunction(g, "parse", 2, (c, s, t, a) -> {
            try {
                return realParse.call(c, g, json, a);
            } catch (RhinoException e) {
                String text = a.length > 0 ? fmt(a[0]) : "";
                if (spoken.stream().noneMatch(text::contains)) throw e;
                return new Spy(g, "JSON.parse(" + text + ")", "");
            }
        }), hidden);

        // Date reads a virtual clock that sleeps move forward, so "did the sleep really last 10 minutes?" checks pass.
        Function realDate = (Function) ScriptableObject.getProperty(g, "Date");
        BaseFunction date = new BaseFunction(g, functions) {
            @Override public Object call(Context c, Scriptable s, Scriptable t, Object[] a) {
                return Context.toString(construct(c, s, new Object[0]));
            }
            @Override public Scriptable construct(Context c, Scriptable s, Object[] a) {
                return realDate.construct(c, s, a.length == 0 ? new Object[] {now()} : a);
            }
        };
        date.defineProperty("now", new LambdaFunction(g, "now", 0, (c, s, t, a) -> now()), hidden);
        for (String name : new String[] {"UTC", "parse"}) date.defineProperty(name, ScriptableObject.getProperty(realDate, name), hidden);
        replace(g, "Date", (ScriptableObject) ScriptableObject.getProperty(realDate, "prototype"), date);
    }

    static final List<String> BUFFER_METHODS = new ArrayList<>(List.of("write", "copy", "equals", "compare", "toJSON", "swap16", "swap32", "swap64"));
    static {
        for (String way : new String[] {"read", "write"}) {
            for (String type : new String[] {"Int8", "UInt8", "Uint8"}) BUFFER_METHODS.add(way + type);
            for (String type : new String[] {"Int16", "UInt16", "Uint16", "Int32", "UInt32", "Uint32", "BigInt64", "BigUInt64", "Float", "Double", "Int", "UInt"})
                for (String order : new String[] {"LE", "BE"}) BUFFER_METHODS.add(way + type + order);
        }
    }

    /** Remembered, so the trace can tell what is really being sent in its encoded form. */
    static String remember(String result, String in) {
        if (encoded.size() < 50 && result.length() >= 8) encoded.add(new String[] {result, cut(in)});
        return result;
    }

    /** The bytes behind a typed array, a list of numbers or a text. Null when they are made up here, or too many. */
    static byte[] bytes(Object v, String encoding) {
        if (v instanceof NativeArrayBufferView) {
            NativeArrayBufferView view = (NativeArrayBufferView) v;
            return Arrays.copyOfRange(view.getBuffer().getBuffer(), view.getByteOffset(), view.getByteOffset() + view.getByteLength());
        }
        if (v instanceof NativeArrayBuffer) return ((NativeArrayBuffer) v).getBuffer().clone();
        if (v instanceof NativeArray) {
            NativeArray list = (NativeArray) v;
            if (list.getLength() > MAX_BYTES) return null;
            byte[] data = new byte[(int) list.getLength()];
            for (int i = 0; i < data.length; i++) if (list.get(i, list) instanceof Number) data[i] = (byte) ((Number) list.get(i, list)).longValue();
            return data;
        }
        if (!(v instanceof CharSequence) || ((CharSequence) v).length() > MAX_BYTES) return null;
        String text = v.toString();
        boolean hex = encoding.equals("hex");
        if (!hex && !encoding.startsWith("base64")) return text.getBytes(charset(encoding));
        if (spoken.stream().anyMatch(text::contains)) return null;
        // As Node reads them: hex up to the first pair that is none, base64 up to the first "=" and past anything strange.
        if (hex) {
            byte[] data = new byte[text.length() / 2];
            for (int i = 0; i < data.length; i++) {
                int high = Character.digit(text.charAt(2 * i), 16), low = Character.digit(text.charAt(2 * i + 1), 16);
                if (high < 0 || low < 0) return Arrays.copyOf(data, i);
                data[i] = (byte) (high << 4 | low);
            }
            return data;
        }
        int end = text.indexOf('=');
        text = (end < 0 ? text : text.substring(0, end)).replace('-', '+').replace('_', '/').replaceAll("[^A-Za-z0-9+/]", "");
        return Base64.getDecoder().decode(text.length() % 4 == 1 ? text.substring(0, text.length() - 1) : text);
    }

    static String text(byte[] data, String encoding) {
        String plain = new String(data, charset(encoding));
        if (encoding.startsWith("base64")) {
            Base64.Encoder encoder = encoding.equals("base64url") ? Base64.getUrlEncoder().withoutPadding() : Base64.getEncoder();
            return remember(encoder.encodeToString(data), plain);
        }
        if (encoding.equals("hex")) {
            StringBuilder hex = new StringBuilder();
            for (byte b : data) hex.append(Character.forDigit(b >> 4 & 15, 16)).append(Character.forDigit(b & 15, 16));
            return remember(hex.toString(), plain);
        }
        log("atob: " + plain);
        return plain;
    }

    static java.nio.charset.Charset charset(String encoding) {
        if (encoding.matches("latin1|binary|ascii")) return StandardCharsets.ISO_8859_1;
        return encoding.matches("ucs-?2|utf-?16le") ? StandardCharsets.UTF_16LE : StandardCharsets.UTF_8;
    }

    static byte[] unpacked(byte[] packed, boolean raw) {
        if (packed == null) return null;
        InputStream in = new ByteArrayInputStream(packed);
        boolean gzip = !raw && packed.length > 1 && packed[0] == 0x1f && packed[1] == (byte) 0x8b;
        try (InputStream out = gzip ? new GZIPInputStream(in) : new InflaterInputStream(in, new Inflater(raw))) {
            return out.readNBytes(MAX_BYTES);
        } catch (IOException e) {
            return null;
        }
    }

    /**
     * What Buffer, TextDecoder and zlib really answer, or null for any other call. Scripts hide code and names with them,
     * as in eval(Buffer.from(x, "base64").toString()).
     */
    static Object decoded(Context cx, Scriptable scope, String call, Object[] args) {
        if (args.length == 0) return null;
        byte[] data = null;
        if (call.endsWith("buffer.from")) {
            data = bytes(args[0], args.length > 1 && args[1] instanceof CharSequence ? lower(args[1].toString()) : "utf8");
        } else if (call.endsWith("buffer.concat") && args[0] instanceof NativeArray) {
            ByteArrayOutputStream all = new ByteArrayOutputStream();
            for (Object part : ((NativeArray) args[0]).toArray()) {
                byte[] next = part instanceof CharSequence ? null : bytes(part, "");
                if (next == null || all.size() + next.length > MAX_BYTES) return null;
                all.write(next, 0, next.length);
            }
            data = all.toByteArray();
        } else if (call.matches(".*buffer\\.alloc(unsafe)?") && args[0] instanceof Number) {
            double size = ((Number) args[0]).doubleValue();
            if (size >= 0 && size <= MAX_BYTES) data = new byte[(int) size];
        } else if (call.matches("zlib\\.(inflate|inflateraw|gunzip|unzip)sync")) {
            data = unpacked(bytes(args[0], "utf8"), call.contains("raw"));
        } else if (call.contains("textencoder") && call.endsWith(".encode")) {
            data = bytes(args[0], "utf8");
        } else if (call.contains("textdecoder") && call.endsWith(".decode") && !(args[0] instanceof CharSequence)) {
            data = bytes(args[0], "");
            return data == null ? null : text(data, "utf8");
        }
        if (data == null) return null;
        Scriptable view = cx.newObject(scope, "Uint8Array", new Object[] {data.length});
        if (!(view instanceof NativeArrayBufferView) || ((NativeArrayBufferView) view).getByteLength() != data.length) return null; // the script replaced it
        System.arraycopy(data, 0, ((NativeArrayBufferView) view).getBuffer().getBuffer(), 0, data.length);
        return view;
    }

    /** Code out of a download, a file or a packing unknown here is made up, so what the real code does stays unknown. */
    static void running(Object... code) {
        if (unseen) return;
        for (Object c : code) unseen |= c instanceof Spy || c instanceof CharSequence && spoken.stream().anyMatch(c.toString()::contains);
        if (unseen) out.println("unseen: code that only the sandbox made up");
    }

    /** Puts `wrapper` in place of a built-in constructor, and in its prototype, so the original is out of reach. */
    static void replace(ScriptableObject g, String name, ScriptableObject prototype, BaseFunction wrapper) {
        wrapper.setImmunePrototypeProperty(prototype);
        prototype.defineProperty("constructor", wrapper, ScriptableObject.DONTENUM);
        g.defineProperty(name, wrapper, ScriptableObject.DONTENUM);
    }

    static double now() { return System.currentTimeMillis() + skewMs; }

    static void run(Runnable r) {
        try {
            r.run();
        } catch (RhinoException e) {
            SecurityException refused = securityCause(e);
            log(refused != null ? refused(refused) : "error: " + e.details());
        }
    }

    /**
     * One trace line. Lines matching a fangscan rule can't be crowded out (each rule has PER_RULE of its own, all of them
     * MAX_KNOWN more, and it is told when one is lost after that) or padded away (a long line keeps the text around each
     * rule's first match past the cut); anything else stops after MAX_NOISE lines.
     */
    static void log(String s) {
        s = oneLine(s);
        // Told behind the line, never in place of its text: a script could make the words of a rule vanish that way.
        StringBuilder plain = new StringBuilder();
        for (String[] e : encoded) if (s.contains(e[0])) plain.append(" [btoa(").append(oneLine(e[1])).append(")]");
        StringBuilder shown = new StringBuilder(cut(s)).append(cut(plain.toString()));
        s += plain;
        String low = lower(s);
        boolean match = false, signal = false;
        for (int i = 0; i < patterns.length; i++) {
            if (!low.contains(patterns[i])) continue;
            match = true;
            signal |= quota[i]-- > 0;
            int at = low.indexOf(patterns[i], Math.max(0, MAX_TEXT - patterns[i].length() + 1)); // the first one not shown yet
            if (at >= 0)
                shown.append(" ...[cut]... ").append(s, Math.max(0, at - 100), Math.min(s.length(), at + 200));
        }
        if (signal || (match ? known-- : noise--) > 0) out.println(shown);
        else if (match && known == -1) out.println("killed: more than " + MAX_KNOWN + " lines that match a rule"); // once, for the first one lost
    }

    /** Newlines are escaped here, once, so script text can never start a trace line of its own. */
    static String oneLine(String s) { return s.replace("\r", "").replace("\n", "\\n"); }

    static String cut(String s) { return s.length() > MAX_TEXT ? s.substring(0, MAX_TEXT) + "...[cut]" : s; }

    /** ASCII only, so positions stay the same as in the original (and Turkish Windows doesn't turn I into \u0131). */
    static String lower(String s) {
        char[] c = s.toCharArray();
        for (int i = 0; i < c.length; i++) if (c[i] >= 'A' && c[i] <= 'Z') c[i] += 32;
        return new String(c);
    }

    static String fmt(Object v) { return fmt(v, 2); }

    static String fmt(Object v, int depth) {
        if (v instanceof Scriptable && v == ScriptableObject.getTopLevelScope((Scriptable) v)) return "globalThis";
        if (v instanceof NativeObject) return fmtObject((NativeObject) v, depth);
        if (v instanceof CharSequence) return '"' + v.toString() + '"';
        if (v instanceof Spy) return ((Spy) v).path;
        if (v instanceof Function) return "function";
        if (v == null) return "null";
        try { return Context.toString(v); } catch (RhinoException e) { return "?"; }
    }

    /** Option objects hold the telling part, as in fetch(url, {body: ...}). Getters are named, never run: a script could notice. */
    static String fmtObject(NativeObject o, int depth) {
        if (depth == 0) return "{...}";
        StringBuilder b = new StringBuilder("{");
        Object[] ids = o.getIds();
        for (int i = 0; i < ids.length; i++) {
            boolean index = ids[i] instanceof Integer;
            String name = index ? null : ids[i].toString();
            Object getter = o.getGetterOrSetter(name, index ? (Integer) ids[i] : 0, o, false);
            if (Undefined.isUndefined(getter)) getter = null; // an ordinary value
            Object value = index ? o.get((Integer) ids[i], o) : getter == null ? o.get(name, o) : null;
            b.append(i == 0 ? "" : ", ").append(ids[i]).append(": ").append(getter == null ? fmt(value, depth - 1) : "getter");
        }
        return b.append("}").toString();
    }

    static String fmt(Object[] args) {
        StringBuilder b = new StringBuilder();
        for (Object a : args) b.append(b.length() == 0 ? "" : ", ").append(fmt(a));
        return b.toString();
    }

    static final String CALLER = "caller";

    static String plain(String path) { return MODULE.matcher(path).replaceFirst("$1"); }

    static void queueFunctions(Object... values) { queue(false, values); }

    static void queue(boolean exported, Object... values) {
        for (Object v : values) {
            if (v instanceof Spy) continue;
            if (v instanceof Function) (exported ? methods : callbacks).add(exported && v instanceof BaseFunction ? method((BaseFunction) v, null, true) : (Function) v);
            // A class is handed over for its methods. Getters are never run: a script could notice.
            Object owner = v instanceof BaseFunction ? ((BaseFunction) v).get("prototype", (BaseFunction) v) : v;
            // Nor is the global object handed over for its methods: eval is one of them.
            if (!(owner instanceof NativeObject) || owner == ScriptableObject.getTopLevelScope((Scriptable) owner)) continue;
            NativeObject o = (NativeObject) owner;
            for (Object id : o.getAllIds()) {
                if (!(id instanceof String) || id.equals("constructor") || !Undefined.isUndefined(o.getGetterOrSetter((String) id, 0, o, false))) continue;
                Object method = o.get((String) id, o);
                if (!(method instanceof BaseFunction) || method instanceof Spy) continue;
                methods.add(method((BaseFunction) method, o, exported));
            }
        }
    }

    /** What a package exports is called by whoever installed it, so its arguments come from them: see Spy.asked. */
    static Function method(BaseFunction f, Scriptable owner, boolean exported) {
        Scriptable scope = f.getParentScope();
        return new LambdaFunction(scope, "", f.getLength(), (c, s, t, a) -> {
            Object[] args = a.clone();
            for (int i = 0; exported && i < args.length; i++) if (args[i] != null) args[i] = new Spy(scope, CALLER, CALLER);
            return f.call(c, scope, owner == null ? t : owner, args);
        });
    }

    /** Sleeps return at once but move the virtual clock (unless it is stuck), so stalling for 10 minutes costs nothing. */
    static void sleep(String what, Object ms) {
        double n = ms == null ? 0 : Context.toNumber(ms);
        if (!(n > 0)) return;
        if (Boolean.TRUE.equals(profile.get("clock"))) skewMs += (long) Math.min(n, 1e12);
        // A timer lets the rest run on, as in any web page; only a real sleep keeps a sandbox waiting.
        if (n >= 30_000) log((what.toLowerCase().contains("sleep") ? "long-sleep: " : "timer: ") + what + " " + (long) n + " ms");
    }

    /** Fake host object: any property is another Spy, every call / new / write is logged and goes nowhere. */
    static class Spy extends BaseFunction {
        final String path, name;
        boolean settled; // the result of a promise: no longer something to wait for
        String program; // the program behind this, when it was started only for the caller: see asked

        Spy(Scriptable scope, String path, String name) {
            super(scope, ScriptableObject.getFunctionPrototype(scope));
            this.path = path.length() > 200 ? path.substring(0, 200) + "..." : path;
            this.name = name;
        }

        @Override public Object get(String key, Scriptable start) {
            String full = lower(path + "." + key);
            // Functions have a length of their own (one, here: a list that isn't empty), so full paths such as navigator.plugins.length come first.
            Object own = full.endsWith("s.length") && profile.containsKey(full) ? NOT_FOUND : super.get(key, start);
            if (own != NOT_FOUND && !PLATFORM.containsKey(full)) return own;
            // Told with the program's name, unlike the rest of it: here the script can still give it words of its own.
            if (program != null && (key.equals("stdin") || key.equals("stdio"))) return new Spy(getParentScope(), program + "." + key, key);
            Object host = WSH.get(full.startsWith("wsh.") ? "wscript." + full.substring(4) : full);
            if (host == null) host = PLATFORM.get(plain(full));
            if (host != null) return host;
            if (CI.matcher(plain(full)).matches()) {
                if (!looked) out.println("read: " + plain(full)); // past the limits on lines: without it there is no second run
                looked = true;
                return profile.get("ci") == null ? Undefined.instance : profile.get("ci");
            }
            if (full.equals("require.main")) return ScriptableObject.getProperty(getTopLevelScope(this), "module");
            if (full.equals("module.parent")) return null;
            if (full.equals("module.filename")) return profile.get("scriptfullname");
            // A request that went well. Exec(...).Status and a WebSocket's readyState mean something else.
            if (!lower(path).contains(".exec(") && !lower(path).contains("websocket")) {
                if (lower(key).equals("status") || lower(key).equals("statuscode")) return 200.0;
                if (lower(key).equals("readystate")) return 4.0;
            }
            if (key.equals("size") && path.contains("stat")) return 1000.0; // a small file: worth taking along
            if (key.equals("then")) return settled ? Undefined.instance : then();
            if (key.equals("toJSON")) return new LambdaFunction(getParentScope(), "toJSON", 0, (c, s, t, a) -> path);
            Matcher wmi = WMI_CLASS.matcher(lower(path));
            String sign = wmi.find() && profile.containsKey(wmi.group() + ":" + lower(key)) ? wmi.group() + ":" + lower(key)
                : profile.containsKey(full) ? full : lower(key);
            Object machine = key.equals(lower(key)) && sign.equals("tools") || sign.equals("user") || sign.equals("clock") ? null : profile.get(sign);
            if (machine != null) {
                log((ORDINARY.contains(sign) ? "read: " : "env-probe: ") + path + "." + key + " -> " + machine);
                return machine;
            }
            if (path.equals("navigator") || path.equals("screen") || path.equals("document")) log("read: " + path + "." + key);
            return new Spy(getParentScope(), path + "." + key, key);
        }

        /** Promises: the first function gets a result right away, and the one for errors is never needed. */
        Object then() {
            Scriptable scope = getParentScope();
            return new LambdaFunction(scope, "then", 2, (c, s, t, a) -> {
                Spy result = new Spy(scope, path, name);
                result.settled = true;
                if (a.length > 0 && a[0] instanceof Function && !(a[0] instanceof Spy)) {
                    Function next = (Function) a[0];
                    callbacks.add(new LambdaFunction(scope, "", 0, (c2, s2, t2, a2) -> next.call(c2, scope, scope, new Object[] {result})));
                }
                return new Spy(scope, path + ".then()", "");
            });
        }

        @Override public Object get(int index, Scriptable start) {
            Object own = super.get(index, start);
            if (own == NOT_FOUND && index == 1 && plain(lower(path)).equals("process.argv")) return profile.get("scriptfullname");
            return own != NOT_FOUND ? own : new Spy(getParentScope(), path + "[" + index + "]", "");
        }

        /** Everything but the iterator Rhino's old for-in asks for: a pretend one never ends. */
        @Override public boolean has(String key, Scriptable start) {
            if (CI.matcher(plain(lower(path + "." + key))).matches()) return !Undefined.isUndefined(get(key, start));
            return !key.equals("__iterator__");
        }

        @Override public int getLength() { return 1; }

        @Override public boolean has(Symbol key, Scriptable start) { return SymbolKey.ITERATOR.equals(key) || super.has(key, start); }

        /** for (const file of readdirSync(...)): a list with one thing in it. */
        @Override public Object get(Symbol key, Scriptable start) {
            if (!SymbolKey.ITERATOR.equals(key)) return super.get(key, start);
            return new LambdaFunction(getParentScope(), "", 0, (c, s, t, a) -> {
                Scriptable list = c.newArray(getParentScope(), new Object[] {get(0, this)});
                return ((Function) ScriptableObject.getProperty(list, SymbolKey.ITERATOR)).call(c, s, list, a);
            });
        }

        /** Object.keys(process.env) and the like. */
        @Override public Object[] getIds() {
            if (super.getIds().length == 0) {
                if (plain(path).equals("process.env")) for (String name : ENVIRONMENT) super.put(name, this, get(name, this));
                else super.put(0, this, get(0, this));
            }
            return super.getIds();
        }

        @Override public void put(String key, Scriptable start, Object value) {
            log("set " + path + "." + key + " = " + fmt(value));
            queue(path.startsWith("module") || path.startsWith("exports"), value);
            super.put(key, start, value);
        }

        /**
         * Whether a helper starts a program only to do what its caller says: execFile("powershell.exe", [file]), or the usual
         * way to open a link, spawn("rundll32", ["url.dll,FileProtocolHandler", link]). Looks at the objects themselves, as
         * any text could be faked. One word from the script itself, and it is an ordinary call, also when it is typed in later.
         */
        boolean asked(Object[] args) {
            if (path.matches("(caller|process\\.stdin)\\.pipe")) return true;
            if (path.matches(".*\\)\\.std(in|io).*")) {
                return args.length == 0 || name.matches("on|once|setEncoding|setDefaultEncoding") || name.matches("write|end") && given(args[0]);
            }
            if (!path.matches("require\\(\"(node:)?child_process\"\\)(\\.default)?\\.(execFile|spawn)(Sync)?") || args.length < 2) return false;
            if (!(args[0] instanceof CharSequence) || !args[0].toString().matches("[\\w.-]+") || !(args[1] instanceof NativeArray)) return false;
            if (args.length > 2 && args[2] instanceof Scriptable && speaks((Scriptable) args[2])) return false;
            NativeArray list = (NativeArray) args[1];
            boolean link = list.getLength() == 2 && "url.dll,FileProtocolHandler".equals(String.valueOf(list.get(0, list)));
            if (!link && list.getLength() != 1) return false;
            return given(list.get(link ? 1 : 0, list));
        }

        static boolean given(Object v) { return v == null || v instanceof Spy && ((Spy) v).path.equals(CALLER); }

        /** Whether these settings may give the program words its caller did not, or name another program to run it with. */
        static boolean speaks(Scriptable settings) {
            if (settings instanceof Spy) return !given(settings);
            for (String key : new String[] {"input", "shell", "argv0"}) {
                Object v = ScriptableObject.getProperty(settings, key);
                if (v != NOT_FOUND && !Undefined.isUndefined(v) && !(v instanceof Boolean) && !given(v)) return true;
            }
            Object in = ScriptableObject.getProperty(settings, "stdio");
            if (in instanceof Scriptable && !(in instanceof Spy)) in = ScriptableObject.getProperty((Scriptable) in, 0);
            if (in instanceof Spy) return !((Spy) in).path.matches("(caller|process)\\b.*"); // a file, say
            return in instanceof Scriptable || in instanceof Number && ((Number) in).intValue() != 0; // the same file as {fd: 3} or 3
        }

        @Override public Object call(Context cx, Scriptable scope, Scriptable thisObj, Object[] args) {
            boolean asked = asked(args); // before it is shown: a list can change once it was read
            String c = path + "(" + fmt(args) + ")";
            log((asked ? "asked " : "call ") + c);
            String method = lower(name);
            Object first = args.length > 0 ? args[0] : Undefined.instance;
            // Nobody moves the mouse on an analysis machine.
            boolean idle = method.equals("addeventlistener") && lower(fmt(first)).contains("move") && Boolean.FALSE.equals(profile.get("user"));
            if (!method.equals("catch") && !idle) queueFunctions(args);
            if (asked) {
                Spy child = new Spy(getParentScope(), path + "(" + CALLER + ")", ""); // told once: what follows is no second start
                child.program = path + "(" + fmt(first) + ", " + CALLER + ")";
                return child;
            }
            if ((method.equals("settimeout") || method.equals("setinterval")) && first instanceof CharSequence) {
                String code = first.toString(); // setTimeout("code", 10) is another eval
                log("eval: " + code);
                running(code);
                Scriptable g = getTopLevelScope(this);
                callbacks.add((Function) (first = new LambdaFunction(g, "", 0, (c2, s2, t2, a2) -> exec(c2, c2.compileString(code, "timer", 1, null)))));
            }
            if (path.equals("performance.now")) return now() - started;
            String plain = plain(lower(path));
            if (PLATFORM.containsKey(plain + "()")) return PLATFORM.get(plain + "()");
            Object decoded = decoded(cx, getParentScope(), plain, args);
            if (decoded != null) return decoded;
            if (plain.equals("url.fileurltopath") && first instanceof CharSequence) return first.toString().replace("file:///", "").replace('/', '\\');
            if (plain.equals("url.pathtofileurl") && first instanceof CharSequence) {
                Scriptable url = cx.newObject(getParentScope());
                url.put("href", url, "file:///" + first.toString().replace('\\', '/'));
                return url;
            }
            // Only a round of its own ends a timer: how many there would be before anything else does is not known.
            if (method.startsWith("clear") && args.length > 0) repeating.removeIf(t -> t[0] == args[0] && t[1] == round);
            if (path.equals("localStorage.setItem") || path.equals("sessionStorage.setItem")) {
                storage.put(path.charAt(0) + fmt(first), args.length > 1 ? args[1] : Undefined.instance);
                return Undefined.instance;
            }
            if (path.equals("localStorage.getItem") || path.equals("sessionStorage.getItem")) return storage.get(path.charAt(0) + fmt(first));
            // Looking for something in an answer made up here: tasklist.includes("vboxservice.exe").
            boolean position = method.equals("indexof") || method.equals("search");
            if (position || method.equals("includes") || method.equals("match")) {
                boolean tool = TOOLS.matcher(fmt(first)).find(), there = !tool || Boolean.TRUE.equals(profile.get("tools"));
                if (tool) log("env-probe: " + c + " -> " + there);
                if (position) return there && args.length < 2 ? 1.0 : -1.0; // the next one, from here on: there is none
                if (!there) return method.equals("match") ? null : false;
            }
            boolean exists = method.equals("fileexists") || method.equals("folderexists") || method.equals("existssync");
            if (exists || method.equals("regread")) {
                String what = fmt(first);
                if (TOOLS.matcher(what).find()) {
                    boolean there = Boolean.TRUE.equals(profile.get("tools"));
                    log("env-probe: " + c + " -> " + there);
                    if (exists) return there;
                    if (!there) throw Context.reportRuntimeError("Unable to open registry key");
                }
                if (exists) return USUAL_PLACE.matcher(what).find();
            }
            if (method.equals("getparameter")) { // WebGL: 37445 and 37446 ask for the real graphics card
                String sign = fmt(first).startsWith("37445") || fmt(first).contains("VENDOR") ? "webglvendor" : "webglrenderer";
                log("read: " + c + " -> " + profile.get(sign));
                return profile.get(sign);
            }
            if (plain.equals("process.argv.slice")) return cx.newArray(getParentScope(), 0); // started without arguments
            if (method.equals("isdirectory")) return folder = !folder;
            if (method.equals("quit") || path.equals("process.exit")) throw new Exit(c);
            if (method.equals("sleep")) sleep(c, args.length > 0 ? args[0] : null);
            if (path.equals("Atomics.wait")) sleep("Atomics.wait sleep", args.length > 3 ? args[3] : null);
            if (method.equals("settimeout") || method.equals("setinterval")) sleep(c, args.length > 1 ? args[1] : null);
            if (method.equals("expandenvironmentstrings") && args.length > 0) {
                String s = Context.toString(args[0])
                    .replaceAll("(?i)%username%", (String) profile.get("username"))
                    .replaceAll("(?i)%computername%", (String) profile.get("computername"));
                log("env-probe: " + c + " -> " + s);
                return s;
            }
            Object machine = profile.get(method + "()");
            if (machine != null) {
                log("env-probe: " + c + " -> " + machine);
                return machine instanceof Integer ? cx.newArray(getParentScope(), (Integer) machine) : machine;
            }
            Spy answer = new Spy(getParentScope(), c, "");
            if (method.equals("setinterval") && first instanceof Function && !(first instanceof Spy)) repeating.add(new Object[] {answer, first});
            return answer;
        }

        @Override public Scriptable construct(Context cx, Scriptable scope, Object[] args) {
            String c = "new " + path + "(" + fmt(args) + ")";
            log(c);
            queueFunctions(args);
            Object decoded = plain(lower(path)).endsWith("buffer") ? decoded(cx, getParentScope(), "buffer.from", args) : null;
            if (decoded != null) return (Scriptable) decoded;
            return new Spy(getParentScope(), c, "");
        }

        @Override public Object getDefaultValue(Class<?> hint) {
            if (spoken.size() < 1000) spoken.add(path);
            return path;
        }
    }
}
