# Testing fangscan on real malware

The detection harness only proves that known tricks still work. This kit measures how much real malware fangscan catches, and how often it flags normal files, inside a sealed Windows Sandbox that is wiped when you close it.

## Safety rules

- **Never unpack a sample on your own PC.** Keep the ZIPs locked; the kit unpacks them inside the sandbox. It refuses ZIPs that aren't locked.
- Don't open the samples inside the sandbox either. fangscan reads them; it doesn't need them started.
- Don't turn the sandbox's network on, and don't turn Microsoft Defender off on your PC. If Defender removes a ZIP, use a different one.
- No sandbox is perfect. A spare PC without personal files is safer still.

## Set up once

1. Turn on Windows Sandbox in an **admin** PowerShell, then restart:

   ```powershell
   Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM
   ```

   To undo this later, use `Disable-WindowsOptionalFeature` with the same options.
2. Build fangscan with `.\package.ps1`.
3. Try the kit with harmless samples, before any malware is involved:

   ```powershell
   .\testkit\run.ps1 -DryRun
   ```

   The sandbox should say **Malware caught: 68 of 71** and **False alarms: 0**. The three it misses (`listed.exe`, `address.ps1`, `ownrule.vbs`) need lists of your own, which the sandbox doesn't have. If you see anything else, stop here and fix that first.

## Get samples

MalwareBazaar, run by abuse.ch, shares malware with researchers for free. Read its terms of use first. It may ask you to sign in.

- **Easiest: one day's bundle** from `datalake.abuse.ch/malware-bazaar/daily/`. It holds everything that came in that day, in one ZIP with the password `infected`. There are hourly ones too, if a day is too big.
- **By type:** search on `bazaar.abuse.ch` and download single samples, if you want more scripts or documents than a day has.

Put the ZIPs in `testkit\samples\malware` **as they are, without opening them**. Take at least two days: one to learn from, and one that stays unused until the end.

Normal files are optional. fangscan's false alarms were already measured on about 220,000 installed files. To add your own, put them in `testkit\samples\clean`, but no personal ones.

## Run a test

```powershell
.\testkit\run.ps1
```

The score appears in the sandbox window. Then close the sandbox, which wipes the samples in it. To see what newer versions improved, score the older build on the same samples:

```powershell
.\testkit\run.ps1 -Baseline
```

To make today's build the new baseline, copy `dist\Fangscan` over `testkit\baseline\Fangscan`.

Each run leaves two text files in `testkit\results\<date>`, which are safe to read and share:

- `score.txt`: the summary.
- `files.csv`: the verdict, reasons and SHA-256 of every file. Look a SHA-256 up on MalwareBazaar to see which malware it is.

## Reading the score

- **Malware caught** counts files that fangscan calls Suspicious or Likely malware. **For sure** counts only the second kind.
- **Missed without the sandbox** and **Missed without decoding** show what those parts are worth: malware that nothing else would have caught.
- **Share** per file type shows where the gaps are. A low share for `.exe` is expected: programs are read, not run.
- **What gave malware away** shows which rules do the work. "Locked with a password" means that fangscan got suspicious without seeing what is inside.
- **Crashed or stalled** files count as missed, and are bugs to fix first.
- Duplicates are counted once. Malware for Linux, Macs and phones is left out, as are files that an antivirus blocked and ZIPs that could not be unpacked.
- Samples are named after their hash there, so tricks with names, such as `invoice.pdf.exe`, aren't measured.
- It says nothing about what Defender would have caught: Defender isn't part of this test.

## Afterwards

- To check that an improvement is real, test it on samples you didn't use while making it.
- Don't copy real malware into `harness/`. Write a harmless sample that uses the same trick.
- Delete the ZIPs in `testkit\samples\malware` when you no longer need them.
