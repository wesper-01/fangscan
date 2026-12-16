# fangscan design direction

**Direction, chosen by the owner:** one strong color that fits security, one dark background, premium, and it must feel secure.
**For:** people who are not security experts, deciding what to do about a file.
**Dial:** ENERGY 3 / RHYTHM 2 / MOTION 2

The main screen has one job: is there something I need to deal with? The block at the top answers before anyone reads a word. If files are waiting they come next, otherwise checking a file does.

| Decision | Reason |
|---|---|
| Ground `#0a0d0c`, panel `#121715` | Near-black with a trace of the green, so both belong together. Dark only: the block needs the contrast |
| Green `#14e07e` | The one color. It means "all clear", which is what the product is for, and most security companies use blue |
| The solid block | Its color is the answer: green is fine, white wants a look, red is danger. Always with words and an icon, never color alone |
| Red `#ff5247` | Danger only. White, not amber, for "not sure", so that red stays the only alarm |
| Dark text `#05130c` on the block | One ink per block makes it look like a sign, and it is easy to read |
| Bahnschrift for headlines | DIN, the lettering of machines and signs: exact and solid. Comes with Windows, so the app stays offline |
| Segoe UI for text | What Windows itself uses, easy to read when small |
| The fangs | The one motif: the mark, the mouth that closes during a scan, and the setup window, where they fill up. They turn green when they work |
| Meter marks | Each mark is one file: more waiting files push the needle further into its zone |
| Corners of 4 px | Exact edges; nothing is a pill except the on/off switches |
| Hairlines instead of cards | Lists are read top to bottom; a box per row would shout |
| Motion | The needle swings to a new result, the week's line draws once, the mouth follows the scan. Nothing loops |

## The website

The same look, for people who download mods and tools and don't know fangscan yet. One job: say what it does, what it misses, and hand over the installer once there is one.
**Dial:** ENERGY 3 / RHYTHM 2 / MOTION 3. The page shows the product by letting you use it. One full field of green, for the promise that matters most: files stay on the PC.

Every sentence must be true today. No numbers about detection until it has been measured on real malware, no quotes nobody said.

Every movement explains something, plays once or follows the scroll, and never loops:

- **The mouth** bites the file you pick and opens with the result. The three results are real, from scans of harmless samples. Scan them again when the app changes its words.
- **The boxes** grow as you scroll, because fangscan goes into them one after the other.
- **The eye** switches between what the script does watched and unwatched. That is the whole idea of the sandbox.
- **The VirusTotal text, the pictures and the lines** follow the scroll, so the eye lands where the reading is.

Without `site.js`, or when Windows is set to show no animations, the page stands still and says the same. Nothing is loaded from another website.

## The report

The page `--html` writes uses the same block, labels and words as the app, so a result reads the same in both. The block is green only if something was really checked. What to do stands left, the reasons stand right.

## The README and the docs

The README is the front page, so the top of the repository holds only it, `code/` and `docs/`. It opens like a mouth: the cover first, then doors to click for whoever wants to know more. The jaws of the cover open once and stay open.

Pictures carry the explanation, text only what has to be copied or read exactly. `node docs/images/draw.js` draws all of them in this palette. Every picture says in its alt text everything it shows, for people who can't see it.
