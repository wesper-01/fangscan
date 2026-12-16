// Everything that moves on the front page. Without this file the page shows the same content, standing still.
const $ = id => document.getElementById(id), page = document.documentElement, moves = !matchMedia("(prefers-reduced-motion: reduce)").matches;
const wait = ms => new Promise(done => setTimeout(done, moves ? ms : 0));
page.classList.add("js");
page.classList.toggle("move", moves);

// ---------- the mouth: bites the file you pick and opens with what fangscan said about it ----------
const mouth = $("mouth"), ask = $("ask");
const shut = now => mouth.style.setProperty("--shut", now);
let busy = false;
async function bite(show, file) {
  if (busy) return;
  busy = true;
  if (file && moves) {
    const from = file.getBoundingClientRect(), all = mouth.getBoundingClientRect(), prey = Object.assign(document.createElement("div"), { className: "prey", textContent: file.textContent });
    Object.assign(prey.style, { left: from.left + "px", top: from.top + "px", lineHeight: from.height + "px" });
    mouth.append(prey);
    file.style.visibility = "hidden";
    const x = all.left + all.width / 2 - from.left - from.width / 2, y = all.top + all.height / 2 - from.top - from.height / 2;
    prey.animate({ transform: ["none", `translate(${x}px, ${y}px) scale(1.15)`] }, { duration: 380, easing: "cubic-bezier(.3, 0, .2, 1)", fill: "forwards" });
    await wait(180);
  }
  shut(1);
  await wait(760);
  mouth.querySelector(".prey")?.remove();
  if (file) file.style.visibility = "";
  for (const part of mouth.querySelectorAll(".inside")) part.hidden = part !== show;
  if (show.dataset.color) mouth.dataset.color = show.dataset.color; else delete mouth.dataset.color;
  shut(0);
  (show.querySelector("h2") ?? fed).focus({ preventScroll: true });
  busy = false;
}
let fed; // the file that was picked last, so that the keyboard goes back to it
for (const file of ask.querySelectorAll("button")) {
  file.onclick = () => bite($(file.dataset.says), fed = file);
  file.onpointerenter = () => busy || shut(.07); // it can smell it
  file.onpointerleave = () => busy || shut(0);
}
for (const again of mouth.querySelectorAll(".again")) again.onclick = () => bite(ask);
if (moves) mouth.animate({ "--shut": [1, 0] }, { duration: 1000, delay: 150, easing: "cubic-bezier(.6, 0, .1, 1)", fill: "backwards" });

// ---------- the boxes: scrolling goes into them, one after the other ----------
const dig = $("checks"), boxes = [...dig.querySelectorAll(".box")], steps = [...dig.querySelectorAll(".step")];
function look() {
  const room = dig.offsetHeight - innerHeight, at = Math.min(1, Math.max(0, -dig.getBoundingClientRect().top / room)) * 2.5 - .2;
  const deep = Math.min(2, Math.max(0, at)); // rests a moment at the first and the last box
  boxes.forEach((box, i) => {
    const size = .42 ** (i - deep);
    box.style.transform = `scale(${size})`;
    box.style.opacity = i === 2 ? 1 : Math.min(1, Math.max(0, (2.2 - size) / .8));
  });
  steps.forEach((step, i) => step.classList.toggle("on", i === Math.round(deep)));
}
if (moves) {
  let asked = false;
  const soon = () => { if (!asked) { asked = true; requestAnimationFrame(() => { asked = false; look(); }); } };
  addEventListener("scroll", soon, { passive: true });
  addEventListener("resize", soon);
  look();
}

// ---------- the script that behaves while you watch ----------
const eye = $("eye"), pair = $("pair"), [lab, real] = pair.children;
for (const line of pair.querySelectorAll("li")) line.style.setProperty("--i", [...line.parentNode.children].indexOf(line));
function watch(on) {
  eye.setAttribute("aria-checked", on);
  pair.classList.toggle("alone", !on);
  lab.inert = !on;
  real.inert = on;
}
eye.hidden = false;
eye.onclick = () => watch(eye.getAttribute("aria-checked") === "false");
watch(true);
new IntersectionObserver((seen, self) => { if (seen[0].isIntersecting) { pair.classList.add("seen"); self.disconnect(); } }, { threshold: .4 }).observe(pair);
