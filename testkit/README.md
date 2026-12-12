# Testing fangscan on real malware

The detection harness only proves that known tricks still work. This kit measures how much real malware fangscan catches, and how often it flags normal files, inside a sealed Windows Sandbox that is wiped when you close it.

## Safety rules

- **Never unpack a sample on your own PC.** Keep the password-protected ZIPs zipped; the kit unpacks them inside the sandbox.
- Don't open the samples inside the sandbox either. fangscan reads them; it doesn't need them started.
- Don't turn the sandbox's network on, and don't turn Microsoft Defender off on your PC. If Defender removes a ZIP, use a different one.
- No sandbox is perfect. A spare PC without personal files is safer still.

## Set up once

1. Turn on Windows Sandbox in an **admin** PowerShell, then restart:

   ```powershell
   Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM
   ```
2. Build fangscan with `.\package.ps1`.

## Run a test

1. Put malware ZIPs with the password `infected` in `testkit\samples\malware`. That is the usual password on research sites such as MalwareBazaar (bazaar.abuse.ch). Pick recent `js`, `ps1`, `vbs` and other file types you want measured, at least 100 in total.
2. Put normal files in `testkit\samples\clean`: installers, scripts and web projects like the ones you really download. Plain files and ZIPs both work. Without them, false alarms aren't measured.
3. Run:

   ```powershell
   .\testkit\run.ps1
   ```
4. Read the score in the sandbox window, then close the sandbox.
5. To see whether the newest changes helped, score the older build on the same samples and compare:

   ```powershell
   .\testkit\run.ps1 -Baseline
   ```

   To make today's build the new baseline, copy `dist\Fangscan` over `testkit\baseline\Fangscan`.

Each run leaves two files in `testkit\results\<date>`:

- `score.txt`: malware caught, false alarms, both split by file type, how many were caught hiding from sandboxes, and lists of the malware that got through and the safe files that raised an alarm.
- `files.csv`: the verdict, reasons and SHA-256 of every file. Malware rows marked `not flagged` are what fangscan missed.

## Reading the score

- A file counts as caught if fangscan calls it Suspicious or Likely malware.
- Duplicates are counted once. Files an antivirus blocked and ZIPs that could not be unpacked are left out, not counted as missed.
- To check that an improvement is real, test it on samples you didn't use while making it.
- Don't copy real malware into `harness/`. Write a harmless sample that uses the same trick.
