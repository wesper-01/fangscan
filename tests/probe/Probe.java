import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.TreeSet;

/**
 * Tries one thing a hostile sample might want and prints what happened. Run by src/contain.rs's tests with Java's
 * single-file launcher, inside and outside the sandbox's AppContainer and job. It has no SecurityManager: it tests the
 * Windows walls alone.
 */
public class Probe {
    public static void main(String[] a) {
        System.out.println("probe started");
        try {
            switch (a[0]) {
                case "read":
                    System.out.println("read " + Files.readString(Path.of(a[1])));
                    break;
                case "list":
                    try (var files = Files.list(Path.of(a[1]))) {
                        System.out.println("listed " + files.count());
                    }
                    break;
                case "write":
                    Files.writeString(Path.of(a[1]), "x");
                    System.out.println("wrote");
                    break;
                case "exec":
                    Process p = new ProcessBuilder("cmd.exe", "/d", "/c", "echo child").start();
                    System.out.println("exec " + new String(p.getInputStream().readAllBytes()).trim());
                    break;
                case "env":
                    System.out.println("env " + new TreeSet<>(System.getenv().keySet()));
                    break;
                case "connect":
                    try (Socket s = new Socket()) {
                        s.connect(new InetSocketAddress(a[1], Integer.parseInt(a[2])), 3000);
                        System.out.println("connected");
                    }
                    break;
                case "memory":
                    List<byte[]> keep = new ArrayList<>();
                    for (int i = 1; i <= 64; i++) {
                        byte[] b = new byte[32 << 20];
                        Arrays.fill(b, (byte) 1);
                        keep.add(b);
                        System.out.println("allocated " + i * 32);
                    }
                    break;
                case "spin":
                    spin();
                    break;
                default:
                    System.out.println("unknown action");
            }
        } catch (Throwable e) {
            System.out.println("denied " + e);
        }
    }

    static void spin() {
        long x = 0;
        while (x >= 0) {
            x = (x + 1) & 0xFFFF;
        }
    }
}
