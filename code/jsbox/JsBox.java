import org.mozilla.javascript.*;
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
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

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
    static final int MAX_NOISE = 400, PER_RULE = 20, MAX_TEXT = 4000, MAX_CALLBACKS = 100;
    static final long BUDGET = 50_000_000; // interpreter instructions before the script is killed
    /** The TypeScript converter is a big program itself, but it still gets an end: attacker input is what it reads. */
    static final long CONVERT_BUDGET = 4_000_000_000L;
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
    static final Map<String, Object> ENGINE = Map.of(
        "ScriptEngine", "JScript", "ScriptEngineMajorVersion", 5.0, "ScriptEngineMinorVersion", 8.0,
        "ScriptEngineBuildVersion", 16384.0);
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
    static volatile long budget;
    static boolean converting;
    static long skewMs;
    static final List<String[]> encoded = new ArrayList<>(); // {what btoa returned, what went in}
    static final Map<String, Object> storage = new HashMap<>();
    static long started;
    static Map<String, Object> profile;
    static final Deque<Function> callbacks = new ArrayDeque<>();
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
            boolean shows = name.equals("vm") || name.equals("pc+" + sign[0]);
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
                budget = CONVERT_BUDGET; // fangscan's 20 s limit and the job object's memory limit still apply too
                cx.setInterpretedMode(true);
                cx.setInstructionObserverThreshold(100_000);
                cx.setLanguageVersion(Context.VERSION_ES6);
                cx.setClassShutter(className -> false);
                ScriptableObject g = cx.initSafeStandardObjects();
                cx.evaluateString(g, converter, "converter", 1, null);
                // Only now: parsing the converter counts no instructions for seconds on a busy PC, and nothing of the
                // sample has been read yet. fangscan's 20 s limit covers that part.
                watchdog();
                g.put("source", g, src);
                g.put("here", g, "file:///" + profile.get("scriptfullname").toString().replace('\\', '/'));
                out.print(Context.toString(cx.evaluateString(g, CONVERT, "convert", 1, null)));
                out.flush();
            } catch (Throwable e) { // out of budget, or the script crashed the converter
                System.exit(3); // half a conversion is no use; fangscan sees the failure and keeps the original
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

    static void runOnce(String src) {
        budget = BUDGET;
        skewMs = 0;
        callbacks.clear();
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
            Script script;
            try {
                script = compile(cx, src);
            } catch (RhinoException e) {
                out.println("unreadable: " + cut(oneLine(e.details()))); // modern syntax, or not JavaScript at all
                return;
            }
            run(() -> script.exec(cx, g, g));
            run(cx::processMicrotasks);
            // Event handlers and timers the script registered: fire them, that's often where the payload is.
            for (int i = 0; i < MAX_CALLBACKS && !callbacks.isEmpty(); i++) {
                Function f = callbacks.poll();
                run(() -> f.call(cx, g, g, new Object[] {new Spy(g, "event", "event")}));
                run(cx::processMicrotasks); // what waits on a promise goes on here
            }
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
        for (String host : HOSTS) g.put(host, g, new Spy(g, host, host));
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
        int hidden = ScriptableObject.DONTENUM;
        ENGINE.forEach((name, value) -> g.defineProperty(name, new LambdaFunction(g, name, 0, (c, s, t, a) -> value), hidden));

        // Payloads hide behind eval, Function and atob: log the decoded code, then run it.
        // shortcut: our eval always runs in the global scope, so code using a caller's locals errors out; fine for droppers.
        g.defineProperty("eval", new LambdaFunction(g, "eval", 1, (c, s, t, a) -> {
            if (a.length == 0 || !(a[0] instanceof CharSequence)) return a.length == 0 ? Undefined.instance : a[0];
            log("eval: " + a[0]);
            return c.evaluateString(g, a[0].toString(), "eval", 1, null);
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
            String result = Base64.getEncoder().encodeToString(in.getBytes(StandardCharsets.ISO_8859_1));
            // Remembered, so the trace shows what is really being sent instead of its encoded form.
            if (encoded.size() < 50 && result.length() >= 8) encoded.add(new String[] {result, cut(in)});
            return result;
        }), hidden);
        ScriptableObject functions = (ScriptableObject) ScriptableObject.getFunctionPrototype(g);
        Function realFunction = (Function) ScriptableObject.getProperty(g, "Function");
        replace(g, "Function", functions, new BaseFunction(g, functions) {
            @Override public Object call(Context c, Scriptable s, Scriptable t, Object[] a) { return construct(c, s, a); }
            @Override public Scriptable construct(Context c, Scriptable s, Object[] a) {
                log("new Function: " + fmt(a));
                return realFunction.construct(c, s, a);
            }
        });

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
     * One trace line. Lines matching a fangscan rule can't be crowded out (each rule has its own quota) or padded
     * away (a long line keeps the text around every match); anything else stops after MAX_NOISE lines.
     */
    static void log(String s) {
        for (String[] e : encoded) if (s.contains(e[0])) s = s.replace(e[0], "btoa(" + e[1] + ")");
        s = oneLine(s);
        String low = lower(s);
        StringBuilder shown = new StringBuilder(cut(s));
        boolean signal = false;
        for (int i = 0; i < patterns.length; i++) {
            int at = low.indexOf(patterns[i]);
            if (at < 0) continue;
            signal |= quota[i]-- > 0;
            if (at + patterns[i].length() > MAX_TEXT)
                shown.append(" ...[cut]... ").append(s, Math.max(0, at - 100), Math.min(s.length(), at + 200));
        }
        if (signal || noise-- > 0) out.println(shown);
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
        for (int i = 0; i < Math.min(ids.length, 20); i++) {
            boolean index = ids[i] instanceof Integer;
            String name = index ? null : ids[i].toString();
            Object getter = o.getGetterOrSetter(name, index ? (Integer) ids[i] : 0, o, false);
            if (Undefined.isUndefined(getter)) getter = null; // an ordinary value
            Object value = index ? o.get((Integer) ids[i], o) : getter == null ? o.get(name, o) : null;
            b.append(i == 0 ? "" : ", ").append(ids[i]).append(": ").append(getter == null ? fmt(value, depth - 1) : "getter");
        }
        return b.append(ids.length > 20 ? ", ...}" : "}").toString();
    }

    static String fmt(Object[] args) {
        StringBuilder b = new StringBuilder();
        for (Object a : args) b.append(b.length() == 0 ? "" : ", ").append(fmt(a));
        return b.toString();
    }

    static void queueFunctions(Object... values) {
        for (Object v : values) if (v instanceof Function && !(v instanceof Spy)) callbacks.add((Function) v);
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

        Spy(Scriptable scope, String path, String name) {
            super(scope, ScriptableObject.getFunctionPrototype(scope));
            this.path = path.length() > 200 ? path.substring(0, 200) + "..." : path;
            this.name = name;
        }

        @Override public Object get(String key, Scriptable start) {
            String full = lower(path + "." + key);
            // Functions have a length of their own, so full paths such as navigator.plugins.length come first.
            Object own = full.endsWith("s.length") && profile.containsKey(full) ? NOT_FOUND : super.get(key, start);
            if (own != NOT_FOUND) return own;
            Object host = WSH.get(full.startsWith("wsh.") ? "wscript." + full.substring(4) : full);
            if (host != null) return host;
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
            return own != NOT_FOUND ? own : new Spy(getParentScope(), path + "[" + index + "]", "");
        }

        @Override public boolean has(String key, Scriptable start) { return true; }

        @Override public void put(String key, Scriptable start, Object value) {
            log("set " + path + "." + key + " = " + fmt(value));
            queueFunctions(value);
            super.put(key, start, value);
        }

        @Override public Object call(Context cx, Scriptable scope, Scriptable thisObj, Object[] args) {
            String c = path + "(" + fmt(args) + ")";
            log("call " + c);
            String method = lower(name);
            Object first = args.length > 0 ? args[0] : Undefined.instance;
            // Nobody moves the mouse on an analysis machine.
            boolean idle = method.equals("addeventlistener") && lower(fmt(first)).contains("move") && Boolean.FALSE.equals(profile.get("user"));
            if (!method.equals("catch") && !idle) queueFunctions(args);
            if ((method.equals("settimeout") || method.equals("setinterval")) && first instanceof CharSequence) {
                String code = first.toString(); // setTimeout("code", 10) is another eval
                log("eval: " + code);
                Scriptable g = getTopLevelScope(this);
                callbacks.add(new LambdaFunction(g, "", 0, (c2, s2, t2, a2) -> c2.evaluateString(g, code, "timer", 1, null)));
            }
            if (path.equals("performance.now")) return now() - started;
            if (path.equals("localStorage.setItem") || path.equals("sessionStorage.setItem")) {
                storage.put(path.charAt(0) + fmt(first), args.length > 1 ? args[1] : Undefined.instance);
                return Undefined.instance;
            }
            if (path.equals("localStorage.getItem") || path.equals("sessionStorage.getItem")) return storage.get(path.charAt(0) + fmt(first));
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
            if (method.equals("quit") || path.equals("process.exit")) throw new Exit(c);
            if (method.equals("sleep")) sleep(c, args.length > 0 ? args[0] : null);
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
            return new Spy(getParentScope(), c, "");
        }

        @Override public Scriptable construct(Context cx, Scriptable scope, Object[] args) {
            String c = "new " + path + "(" + fmt(args) + ")";
            log(c);
            queueFunctions(args);
            return new Spy(getParentScope(), c, "");
        }

        @Override public Object getDefaultValue(Class<?> hint) { return path; }
    }
}
