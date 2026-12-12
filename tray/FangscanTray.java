import com.sun.nio.file.ExtendedWatchEventModifier;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import javax.swing.JScrollPane;
import javax.swing.JList;
import javax.swing.JDialog;
import java.util.Arrays;
import java.io.UncheckedIOException;
import java.awt.Dimension;
import java.awt.CheckboxMenuItem;
import java.awt.Color;
import java.awt.Desktop;
import java.awt.Graphics2D;
import java.awt.MenuItem;
import java.awt.PopupMenu;
import java.awt.RenderingHints;
import java.awt.SystemTray;
import java.awt.TrayIcon;
import java.awt.geom.Path2D;
import java.awt.image.BufferedImage;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.WatchEvent;
import java.nio.file.WatchKey;
import java.nio.file.WatchService;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import javax.imageio.ImageIO;
import javax.swing.JOptionPane;

import static java.nio.file.StandardWatchEventKinds.ENTRY_CREATE;
import static java.nio.file.StandardWatchEventKinds.ENTRY_MODIFY;
import static java.nio.file.StandardWatchEventKinds.OVERFLOW;

/**
 * fangscan's tray app: watches Downloads and Desktop, hands every new file to the Rust scanner,
 * and raises a Windows notification when something looks malicious. Clicking it opens the dashboard.
 */
public class FangscanTray {
    /** Browsers write to these first and rename when done; the rename is what gets scanned. */
    static final Set<String> PARTIAL = Set.of("crdownload", "part", "partial", "download", "opdownload", "tmp");
    static final long QUIET_MS = 2000;  // a file must stop changing for this long before it is scanned
    static final int MAX_ARGS = 100;    // more new items than this at once: scan the watched folders instead
    static final int KEEP_REPORTS = 50;
    static final Color BLUE = new Color(0x257de0), RED = new Color(0xdc3c3d), GRAY = new Color(0x8a8a8a);
    static final String RUN_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    static final String SHELL_FOLDERS = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders";
    static final Pattern HIT = Pattern.compile("^(LIKELY MALWARE|SUSPICIOUS)  score (\\d+)  (.*)$");
    // Milliseconds: two scans in the same second must not share (and overwrite) one report.
    static final DateTimeFormatter STAMP = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss-SSS");

    static final String SETTINGS = String.join(System.lineSeparator(),
        "# fangscan settings. Save this file and the next scan uses it. fangscan never goes online, whatever is set here.",
        "",
        "# on: move files found to be likely malware to quarantine right away. You can always restore them.",
        "auto-quarantine = off",
        "",
        "# on: scan the watched folders once every time fangscan starts.",
        "scan-on-start = off",
        "",
        "# How many ZIPs inside each other to open, from 0 (don't open ZIPs) to 10.",
        "zip-depth = 3",
        "",
        "# More files you can put in this folder, one entry per line:",
        "#   allow.txt          SHA-256 of files, or folders such as C:\\MyTools, that are never reported",
        "#   known-bad.txt      SHA-256 of known malware, such as an export from MalwareBazaar",
        "#   bad-addresses.txt  web addresses or host names used by malware, such as a list from URLhaus",
        "#   rules.txt          your own rules: weight | words & more words | what it means",
        "#                      for example: 5 | zebra-loader & stage two | starts the zebra loader",
        "");

    static Path scanner, data, reports, logFile;
    static List<Path> watched = new ArrayList<>();
    static TrayIcon tray;
    static volatile boolean paused, alarm;
    static volatile Path alertReport;
    static volatile List<String> alertFiles = List.of();
    static final MenuItem deal = new MenuItem("Deal with last alert...");
    static volatile String status = "no scans yet";
    static final Map<Path, Long> pending = new ConcurrentHashMap<>();
    static final ExecutorService scans = Executors.newSingleThreadExecutor();

    public static void main(String[] args) throws Exception {
        if (args.length == 2 && args[0].equals("--write-ico")) { // used by package.ps1 for the exe icon
            writeIco(Path.of(args[1]));
            return;
        }
        UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        String launcher = System.getProperty("jpackage.app-path"); // set by the jpackage launcher exe
        Path home = launcher != null ? Path.of(launcher).getParent() : Path.of(System.getProperty("fangscan.home", "."));
        scanner = home.resolve("scanner").resolve("fangscan.exe");
        data = Path.of(System.getenv("LOCALAPPDATA"), "fangscan");
        reports = data.resolve("reports");
        logFile = data.resolve("fangscan.log");
        Files.createDirectories(reports);
        Path settings = data.resolve("settings.txt");
        if (!Files.exists(settings)) Files.writeString(settings, SETTINGS);

        // One tray icon per user: a second launch says so and leaves.
        FileChannel lock = FileChannel.open(data.resolve("tray.lock"), StandardOpenOption.CREATE, StandardOpenOption.WRITE);
        if (lock.tryLock() == null) {
            JOptionPane.showMessageDialog(null, "fangscan is already running: look for its icon in the taskbar tray.");
            return;
        }
        if (!SystemTray.isSupported() || !Files.isRegularFile(scanner)) {
            JOptionPane.showMessageDialog(null, "fangscan can't start: " + (SystemTray.isSupported() ? "scanner missing at " + scanner : "no system tray"));
            return;
        }

        String testDir = System.getProperty("fangscan.watch"); // lets tests watch a scratch folder instead
        if (testDir != null) watched.add(Path.of(testDir));
        else {
            watched.add(userFolder("{374DE290-123F-4565-9164-39C4925E467B}", "Downloads"));
            watched.add(userFolder("Desktop", "Desktop"));
        }
        watched.removeIf(p -> !Files.isDirectory(p));
        if (watched.isEmpty()) {
            JOptionPane.showMessageDialog(null, "fangscan can't start: no Downloads or Desktop folder found.");
            return;
        }

        tray = new TrayIcon(icon(BLUE, 64), "fangscan");
        tray.setImageAutoSize(true);
        tray.addActionListener(e -> openReport()); // double-click on the icon, or a click on a notification
        tray.setPopupMenu(menu());
        SystemTray.getSystemTray().add(tray);
        refresh();
        log("started, watching " + watched);
        tray.displayMessage("fangscan is on", "New files in " + names() + " get scanned automatically.", TrayIcon.MessageType.INFO);

        Thread watcher = new Thread(FangscanTray::watch, "watcher");
        watcher.setDaemon(true);
        watcher.start();
        if (isOn("scan-on-start")) scans.submit(() -> scan(watched, false));
        Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "debounce");
            t.setDaemon(true);
            return t;
        }).scheduleWithFixedDelay(FangscanTray::flush, 1, 1, TimeUnit.SECONDS);
    }

    static PopupMenu menu() {
        PopupMenu m = new PopupMenu();
        MenuItem scanNow = new MenuItem("Scan " + names() + " now");
        scanNow.addActionListener(e -> scans.submit(() -> scan(watched, true)));
        MenuItem open = new MenuItem("Open last report");
        open.addActionListener(e -> openReport());
        CheckboxMenuItem pause = new CheckboxMenuItem("Pause watching");
        pause.addItemListener(e -> {
            paused = pause.getState();
            log(paused ? "paused" : "resumed");
            refresh();
        });
        CheckboxMenuItem startup = new CheckboxMenuItem("Start with Windows", run("reg", "query", RUN_KEY, "/v", "fangscan") == 0);
        startup.setEnabled(System.getProperty("jpackage.app-path") != null);
        startup.addItemListener(e -> setStartWithWindows(startup));
        deal.setEnabled(false);
        deal.addActionListener(e -> SwingUtilities.invokeLater(FangscanTray::dealWithAlert));
        MenuItem stored = new MenuItem("Quarantine...");
        stored.addActionListener(e -> SwingUtilities.invokeLater(FangscanTray::showQuarantine));
        MenuItem settings = new MenuItem("Settings...");
        settings.addActionListener(e -> {
            try {
                new ProcessBuilder("notepad.exe", data.resolve("settings.txt").toString()).start();
            } catch (IOException ex) {
                log("can't open the settings: " + ex);
            }
        });
        MenuItem quit = new MenuItem("Quit fangscan");
        quit.addActionListener(e -> {
            SystemTray.getSystemTray().remove(tray);
            System.exit(0);
        });
        m.add(scanNow);
        m.add(open);
        m.add(deal);
        m.add(stored);
        m.addSeparator();
        m.add(pause);
        m.add(startup);
        m.add(settings);
        m.addSeparator();
        m.add(quit);
        return m;
    }

    /** Collects every created or changed path under the watched folders, subfolders included. */
    static void watch() {
        try (WatchService ws = FileSystems.getDefault().newWatchService()) {
            Map<WatchKey, Path> roots = new HashMap<>();
            for (Path dir : watched) {
                WatchEvent.Kind<?>[] kinds = {ENTRY_CREATE, ENTRY_MODIFY};
                roots.put(dir.register(ws, kinds, ExtendedWatchEventModifier.FILE_TREE), dir);
            }
            while (true) {
                WatchKey key = ws.take();
                Path root = roots.get(key);
                for (WatchEvent<?> event : key.pollEvents()) {
                    if (paused) continue;
                    // Overflow means Windows dropped events: rescan the whole folder rather than miss a file.
                    Path p = event.kind() == OVERFLOW ? root : root.resolve((Path) event.context());
                    // A folder "changes" whenever a file in it does; only a new folder needs a scan of its own.
                    if (event.kind() == ENTRY_MODIFY && Files.isDirectory(p)) continue;
                    String name = p.getFileName().toString().toLowerCase();
                    if (!PARTIAL.contains(name.substring(name.lastIndexOf('.') + 1))) pending.put(p, System.currentTimeMillis());
                }
                key.reset();
            }
        } catch (Exception e) {
            log("watcher stopped: " + e);
            tray.displayMessage("fangscan stopped watching", e.toString(), TrayIcon.MessageType.ERROR);
        }
    }

    /** Sends paths that have been quiet for QUIET_MS and can be opened (not still being written) to the scanner. */
    static void flush() {
        long cutoff = System.currentTimeMillis() - QUIET_MS;
        List<Path> ready = new ArrayList<>();
        for (Map.Entry<Path, Long> e : pending.entrySet()) {
            Path p = e.getKey();
            if (e.getValue() > cutoff) continue;
            if (!Files.exists(p)) pending.remove(p, e.getValue()); // a temp file that's already gone
            else if (canOpen(p) && pending.remove(p, e.getValue())) ready.add(p);
        }
        // A folder covers its files. Past MAX_ARGS, scan() takes whole watched folders, so skip this n² pass.
        if (ready.size() <= MAX_ARGS) ready.removeIf(p -> ready.stream().anyMatch(q -> q != p && p.startsWith(q)));
        if (!ready.isEmpty()) scans.submit(() -> scan(ready, false));
    }

    static boolean canOpen(Path p) {
        if (Files.isDirectory(p)) return true;
        try (FileChannel c = FileChannel.open(p, StandardOpenOption.READ)) {
            return true;
        } catch (IOException e) {
            return false; // the browser or Defender still holds it; try again next tick
        }
    }

    static void scan(List<Path> paths, boolean manual) {
        if (paths.size() > MAX_ARGS) {
            List<Path> all = paths;
            paths = watched.stream().filter(r -> all.stream().anyMatch(p -> p.startsWith(r))).toList();
        }
        Path report = reports.resolve(LocalDateTime.now().format(STAMP) + ".html");
        List<String> cmd = new ArrayList<>(List.of(scanner.toString(), "--html", report.toString()));
        paths.forEach(p -> cmd.add(p.toString()));
        tray.setToolTip("fangscan: scanning...");
        List<String[]> hits = new ArrayList<>();
        String summary = "";
        int code;
        try {
            Process proc = new ProcessBuilder(cmd).redirectErrorStream(true).start();
            try (BufferedReader r = new BufferedReader(new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                for (String line; (line = r.readLine()) != null; ) {
                    Matcher m = HIT.matcher(line);
                    if (m.matches()) hits.add(new String[] {m.group(1), m.group(3)});
                    else if (line.contains(" files, ") && line.contains(" in ")) summary = line.trim();
                }
            }
            code = proc.waitFor();
        } catch (Exception e) {
            code = -1;
            summary = e.toString();
        }
        log("scan of " + paths + " -> exit " + code + ", " + summary);
        hits.forEach(h -> log("  " + h[0] + ": " + h[1]));

        String time = LocalDateTime.now().format(DateTimeFormatter.ofPattern("HH:mm"));
        if (code == 1 && !hits.isEmpty()) {
            boolean malware = hits.stream().anyMatch(h -> h[0].equals("LIKELY MALWARE"));
            String first = Path.of(hits.get(0)[1].split(" > ")[0]).getFileName().toString(); // "a.zip > inside.js"
            String what = hits.size() == 1 ? first : first + " and " + (hits.size() - 1) + " more";
            alertReport = report;
            alarm = true;
            // "a.zip > bad.js" is about a.zip: the ZIP is the file that can be moved or allowed.
            alertFiles = hits.stream().map(h -> h[1].split(" > ")[0]).distinct().toList();
            deal.setEnabled(true);
            List<String> bad = hits.stream().filter(h -> h[0].equals("LIKELY MALWARE")).map(h -> h[1].split(" > ")[0]).distinct().toList();
            List<String> moved = isOn("auto-quarantine") && !bad.isEmpty() ? ask("--quarantine", bad) : List.of();
            moved.forEach(line -> log("  " + line));
            boolean safe = !moved.isEmpty() && moved.stream().allMatch(line -> line.startsWith("quarantined "));
            status = (malware ? "likely malware" : "suspicious file") + " found at " + time;
            tray.displayMessage(malware ? "Likely malware: " + what : "Suspicious: " + what,
                safe ? "Moved to quarantine. Click to see why; right-click the shield to restore it."
                    : "Don't open it. Click to see why and what to do.",
                malware ? TrayIcon.MessageType.ERROR : TrayIcon.MessageType.WARNING);
        } else if (code == 0) {
            status = "last scan clean at " + time;
            if (manual) tray.displayMessage("Nothing found", summary, TrayIcon.MessageType.INFO);
        } else {
            status = "last scan failed at " + time;
            tray.displayMessage("fangscan scan failed", "Details are in " + logFile, TrayIcon.MessageType.ERROR);
        }
        pruneReports();
        refresh();
    }

    /** Opens the report behind the latest alert, or else the newest report. */
    static void openReport() {
        Path target = alertReport;
        if (target == null || !Files.exists(target)) {
            try (Stream<Path> s = Files.list(reports)) {
                target = s.max(Comparator.naturalOrder()).orElse(null);
            } catch (IOException e) {
                target = null;
            }
        }
        if (target == null) {
            tray.displayMessage("No report yet", "Reports appear after the first scan.", TrayIcon.MessageType.INFO);
            return;
        }
        try {
            Desktop.getDesktop().open(target.toFile());
            alarm = false;
            refresh();
        } catch (IOException e) {
            log("can't open " + target + ": " + e);
        }
    }

    static boolean isOn(String setting) {
        try (Stream<String> lines = Files.lines(data.resolve("settings.txt"))) {
            return lines.anyMatch(l -> l.strip().matches(setting + "\\s*=\\s*on"));
        } catch (IOException | UncheckedIOException e) {
            return false;
        }
    }

    /** Runs one of the scanner's file commands and returns the line it prints for each file. */
    static List<String> ask(String command, List<String> items) {
        List<String> cmd = new ArrayList<>(List.of(scanner.toString(), command));
        cmd.addAll(items);
        try {
            Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
            String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            p.waitFor();
            return out.lines().filter(l -> !l.isBlank()).toList();
        } catch (Exception e) {
            return List.of("failed: " + e);
        }
    }

    /** Lets the user pick from a list and what to do with it. Returns the button, or -1. */
    static int choose(String title, String text, JList<String> list, String... buttons) {
        list.setSelectionInterval(0, list.getModel().getSize() - 1);
        list.setVisibleRowCount(Math.min(12, Math.max(3, list.getModel().getSize())));
        JScrollPane scroll = new JScrollPane(list);
        scroll.setPreferredSize(new Dimension(640, scroll.getPreferredSize().height));
        JOptionPane pane = new JOptionPane(new Object[] {text, scroll}, JOptionPane.PLAIN_MESSAGE, JOptionPane.DEFAULT_OPTION, null, buttons, buttons[buttons.length - 1]);
        JDialog dialog = pane.createDialog(null, title);
        dialog.setAlwaysOnTop(true); // the tray has no window of its own to sit in front of
        dialog.setVisible(true);
        dialog.dispose();
        return List.of(buttons).indexOf(String.valueOf(pane.getValue()));
    }

    static void tell(List<String> lines) {
        lines.forEach(FangscanTray::log);
        boolean failed = lines.stream().anyMatch(l -> l.startsWith("failed"));
        // The log has the full paths; file names are enough here, and fit.
        String text = lines.stream().map(l -> l.replaceFirst("(?:[\\d-]+  )?[A-Za-z]:\\\\.*\\\\", "")).collect(Collectors.joining("\n"));
        JOptionPane.showMessageDialog(null, text, "fangscan", failed ? JOptionPane.WARNING_MESSAGE : JOptionPane.INFORMATION_MESSAGE);
    }

    static void dealWithAlert() {
        List<String> there = alertFiles.stream().filter(f -> Files.exists(Path.of(f))).toList();
        if (there.isEmpty()) {
            tell(List.of("The files from the last alert are gone or already in quarantine."));
            return;
        }
        JList<String> list = new JList<>(there.toArray(String[]::new));
        int button = choose("fangscan: last alert", "Quarantine makes a file harmless, and you can restore it later. Only allow files you trust.", list,
            "Quarantine", "Always allow", "Open report", "Close");
        if (button == 2) openReport();
        else if ((button == 0 || button == 1) && !list.getSelectedValuesList().isEmpty())
            tell(ask(button == 0 ? "--quarantine" : "--allow", list.getSelectedValuesList()));
    }

    static void showQuarantine() {
        List<String> stored = ask("--list-quarantine", List.of());
        if (stored.isEmpty()) {
            tell(List.of("Quarantine is empty."));
            return;
        }
        // Each line is "id  path": show the path, restore by id.
        JList<String> list = new JList<>(stored.stream().map(l -> l.substring(l.indexOf("  ") + 2)).toArray(String[]::new));
        int button = choose("fangscan: quarantine", "These files can't run while they are here. Only restore what you are sure is safe.", list, "Restore", "Close");
        if (button != 0 || list.isSelectionEmpty()) return;
        List<String> ids = Arrays.stream(list.getSelectedIndices()).mapToObj(i -> stored.get(i).split("  ")[0]).toList();
        tell(ask("--restore", ids));
    }

    static void setStartWithWindows(CheckboxMenuItem item) {
        // Backslash-quotes keep the quotes in the stored value, so a path with spaces still starts.
        String exe = "\\\"" + System.getProperty("jpackage.app-path") + "\\\"";
        int code = item.getState()
            ? run("reg", "add", RUN_KEY, "/v", "fangscan", "/t", "REG_SZ", "/d", exe, "/f")
            : run("reg", "delete", RUN_KEY, "/v", "fangscan", "/f");
        log("start with Windows " + (item.getState() ? "on" : "off") + ": reg exit " + code);
        if (code != 0) item.setState(!item.getState());
    }

    /**
     * Where Windows really keeps a user folder: OneDrive backup moves Desktop, and people move Downloads.
     * Falls back to the usual place under the profile if the registry has nothing usable.
     */
    static Path userFolder(String registryValue, String usual) {
        Path fallback = Path.of(System.getProperty("user.home"), usual);
        try {
            Process p = new ProcessBuilder("reg", "query", SHELL_FOLDERS, "/v", registryValue).redirectErrorStream(true).start();
            String out = new String(p.getInputStream().readAllBytes());
            Matcher m = Pattern.compile("REG_(?:EXPAND_)?SZ\\s+(.+)").matcher(out);
            if (p.waitFor() != 0 || !m.find()) return fallback;
            // Values look like %USERPROFILE%\OneDrive\Desktop: expand the %VARIABLES%.
            String path = Pattern.compile("%([^%]+)%").matcher(m.group(1).trim()).replaceAll(v -> {
                String value = System.getenv(v.group(1));
                return Matcher.quoteReplacement(value != null ? value : v.group());
            });
            Path real = Path.of(path);
            return Files.isDirectory(real) ? real : fallback;
        } catch (Exception e) {
            return fallback;
        }
    }

    static int run(String... cmd) {
        try {
            return new ProcessBuilder(cmd).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start().waitFor();
        } catch (Exception e) {
            return -1;
        }
    }

    static void pruneReports() {
        try (Stream<Path> s = Files.list(reports)) {
            List<Path> all = s.sorted(Comparator.reverseOrder()).toList();
            for (Path old : all.subList(Math.min(KEEP_REPORTS, all.size()), all.size())) {
                if (!old.equals(alertReport)) Files.deleteIfExists(old);
            }
        } catch (IOException e) {
            log("can't prune reports: " + e);
        }
    }

    static void refresh() {
        tray.setImage(icon(paused ? GRAY : alarm ? RED : BLUE, 64));
        tray.setToolTip("fangscan: " + (paused ? "paused" : "watching " + names()) + "\n" + status);
    }

    static String names() {
        return watched.stream().map(p -> p.getFileName().toString()).collect(Collectors.joining(" and "));
    }

    static synchronized void log(String line) {
        try {
            Files.writeString(logFile, LocalDateTime.now().withNano(0) + "  " + line + System.lineSeparator(),
                StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException ignored) {
            // logging must never take the tray down
        }
    }

    /** A shield with two fangs; blue when watching, red after an alert, gray when paused. */
    static BufferedImage icon(Color fill, int size) {
        BufferedImage img = new BufferedImage(size, size, BufferedImage.TYPE_INT_ARGB);
        Graphics2D g = img.createGraphics();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.scale(size / 64.0, size / 64.0);
        Path2D shield = new Path2D.Double();
        shield.moveTo(32, 2);
        shield.lineTo(58, 11);
        shield.curveTo(58, 37, 48, 53, 32, 62);
        shield.curveTo(16, 53, 6, 37, 6, 11);
        shield.closePath();
        g.setColor(fill);
        g.fill(shield);
        Path2D fangs = new Path2D.Double();
        fangs.moveTo(17, 18);
        fangs.lineTo(30, 18);
        fangs.lineTo(23.5, 46);
        fangs.closePath();
        fangs.moveTo(34, 18);
        fangs.lineTo(47, 18);
        fangs.lineTo(40.5, 46);
        fangs.closePath();
        g.setColor(Color.WHITE);
        g.fill(fangs);
        g.dispose();
        return img;
    }

    /** Writes the icon as a Windows .ico holding PNGs at the sizes Explorer asks for. */
    static void writeIco(Path out) throws IOException {
        int[] sizes = {16, 24, 32, 48, 64, 256};
        List<byte[]> pngs = new ArrayList<>();
        for (int s : sizes) {
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            ImageIO.write(icon(BLUE, s), "png", b);
            pngs.add(b.toByteArray());
        }
        int offset = 6 + 16 * sizes.length;
        ByteBuffer buf = ByteBuffer.allocate(offset + pngs.stream().mapToInt(p -> p.length).sum()).order(ByteOrder.LITTLE_ENDIAN);
        buf.putShort((short) 0).putShort((short) 1).putShort((short) sizes.length);
        for (int i = 0; i < sizes.length; i++) {
            byte side = (byte) (sizes[i] % 256); // 0 means 256
            buf.put(side).put(side).put((byte) 0).put((byte) 0).putShort((short) 1).putShort((short) 32);
            buf.putInt(pngs.get(i).length).putInt(offset);
            offset += pngs.get(i).length;
        }
        pngs.forEach(buf::put);
        Files.write(out, buf.array());
    }
}
