[README](../README.md) | [Guide](GUIDE.md) | [How it checks files](DETECTION.md) | [Inside](INSIDE.md) | [Limits](LIMITATIONS.md) | [Architecture](ARCHITECTURE.md) | [Threat model](THREAT-MODEL.md) | [Testing](TESTING.md) | [Licensing](LICENSING.md)

# Inside fangscan

What happens between "a file arrives" and "here's what I found", in pictures. No programming needed.

[The way of a file](#the-way-of-a-file) | [Scripts that play dead](#scripts-that-play-dead) | [The walls around the sandbox](#the-walls-around-the-sandbox) | [The harness](#the-harness) | [The installer](#the-installer)

## The way of a file

![A new file goes to fangscan, which reads what it really is. Archives, Office files and PDFs are opened by a helper process with few rights. Programs and other scripts are searched and decoded, never run. JavaScript is decoded and, if it looks suspicious, run in the sandbox. Every clue adds points: 3 or 4 means not sure, 5 or more means dangerous. A file can also end up as not fully checked.](images/file-path.svg)

1. **The app** sits in the taskbar and notices the new file. It hands the file to **the scanner**, a separate program.
2. The scanner looks at the contents. `photo.jpg` that starts like a program is treated as a program.
3. Archives and documents are the riskiest to open, because a broken one can be built to trip the program that reads it. So **a helper process** with very few rights opens them. If it crashes, only the helper is gone.
4. Each clue has a weight. A hidden window alone counts for nothing. Running hidden PowerShell code from a file called `invoice.pdf.js` counts for a lot.
5. If anything stopped fangscan from looking properly, the file is **not fully checked**. It's never called clean.

Here is how the clues in one harmless sample add up:

![Five clues in better-minimap-mod.zip > install.js: runs commands, 3 points. Looks through files, 2. Starts PowerShell, 2. Checks for a test lab, 1. Only acts on a real PC, 5. Together 13 points. From 3 points a file is not sure, from 5 it is dangerous, and the scanner prints LIKELY MALWARE.](images/score.svg)

Which clues count for which kind of file is in [How fangscan checks files](DETECTION.md).

## Scripts that play dead

![The same script runs on a PC that looks watched, where it does nothing, and on one that looks like yours, where it starts PowerShell. That difference gives it away. Up to eleven more runs each add one sign of a lab, and show that this script looks for a small disk and for analysis programs.](images/plays-dead.svg)

Neither PC is real. Both are made up inside the sandbox, so "starts PowerShell" means the script asked for it and fangscan wrote that down. Nothing was started.

The eleven runs answer the next question: what is the script afraid of? This is what the app then shows for the script in the picture, one of our harmless samples:

![The page of a dangerous file in the app, with two panels that compare how the script acts when it feels watched and how it acts on a real PC.](images/file.png)

## The walls around the sandbox

![Four walls around a script, from outside to inside: a Windows AppContainer without network or access to your files, a Windows job that allows one process, 768 MB of memory and 60 seconds of processor time, the Java security manager, and a make-believe Windows. A run stops after 20 seconds. If a wall is missing, the script isn't run.](images/sandbox-walls.svg)

To see what a script does, something has to run it. That something is a small Java program, started fresh for every run and thrown away afterwards. The script has to get through every wall to reach your PC, and the walls are of different makes, so that one mistake shouldn't open them all.

The exact settings are in [Architecture](ARCHITECTURE.md#the-javascript-sandbox), and what the walls don't cover is in the [threat model](THREAT-MODEL.md).

## The harness

A rule that catches more malware can also start to warn about harmless files. The harness finds that out before you do.

![Samples lie in five folders: clean, suspicious, malware, evasive and attacks. The real scanner checks a copy of every one. Each folder says what the answer must be, and one wrong answer fails the whole test.](images/harness.svg)

- **The folder is the right answer.** Everything in `clean/` must pass without a word. Everything in `malware/` must be called dangerous.
- **`evasive/`** holds scripts that play dead. It isn't enough to flag them: fangscan must also name what they look for.
- **`attacks/`** holds scripts that go for the sandbox itself. They try to break out, hang it, fill its memory or forge its log. They all hide the same harmless payload, so finding the payload proves that the attack failed.
- **No sample is real malware.** Each copies a trick, not the damage, and every address leads nowhere.

Passing means that fangscan still does what it did yesterday. It doesn't say how much real malware it catches, because the samples were written by the same person as the rules.

Only `clean/` is on GitHub, since antivirus programs may object to the others. How to run the harness and add a sample is in [Testing](TESTING.md#the-detection-harness).

## The installer

![The setup window, before and during the installation. The two fangs of the logo fill with green from the tips up as the work gets done.](images/setup.png)

One button installs fangscan and opens it. The fangs fill up as the real steps finish:

1. **Unpacking.** The installer first checks that the download is complete, then unpacks it next to the old version, so a problem here changes nothing.
2. **Putting the files in place.** A running fangscan is closed and the folders are swapped. If that fails, the old version is put back.
3. **Adding it to the Start menu**, to Windows Settings > Apps, and to the programs that start with Windows. An update leaves that last choice as you set it.
4. **Opening fangscan.**

It needs no administrator rights, and your settings, reports and quarantine stay through every update.
