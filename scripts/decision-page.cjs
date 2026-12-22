#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 NOMARK
// SPDX-License-Identifier: Apache-2.0
/**
 * Intent: turn a review JSON (one diagram, up to 8 decision cards) into one
 *   self-contained HTML page the owner answers by tapping, and read the answers
 *   they paste back. Pattern: littlemight.com/decision-pages; own implementation.
 * Failure Mode: fail-closed. `build` writes nothing when the review breaks a rule.
 *   `answers` exits 1 when the paste names another page, was made from a changed
 *   page (review_sha mismatch), or holds an id, choice or length the page could
 *   not have produced.
 * Trust Boundary: the diagram is agent-written markup inlined into the page, and
 *   the paste is owner-typed text. The diagram is refused if it can run script or
 *   load anything; the page carries a CSP with no network sources; card text is
 *   rendered with textContent only.
 * Invariants: review_sha is the sha256 of the validated review, embedded in the
 *   page and echoed in every copied answer block, so an answer always binds to
 *   the exact cards that were shown.
 * Validation: scripts/__tests__/decision-page.test.cjs.
 * Usage: node scripts/decision-page.cjs build <review.json> [-o out.html]
 *        node scripts/decision-page.cjs answers <review.json> [--paste <file>] (stdin otherwise)
 * Exit codes: 0 ok · 1 refused (invalid review or answers) · 2 usage.
 */
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const ID_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const DECISION_ID_RE = /^[A-Za-z0-9:._@/-]{1,128}$/;
const LIMITS = { title: 60, summary: 140, diagram: 40000, cardsMax: 8, headline: 70, detailLines: 2, detailLine: 90, placeholder: 120, ifNoAnswer: 90, answer: 1000 };
const KINDS = ["decide", "answer"];
const CHOICES = ["approve", "no"];
const RISKS = ["low", "medium", "high", "critical"];
const REVERSIBILITY = ["reversible", "partially_reversible", "irreversible", "unknown"];

class PageError extends Error {}

function str(value, field, max, required = true) {
  if (value === undefined || value === null) {
    if (required) throw new PageError(`${field} is required`);
    return undefined;
  }
  if (typeof value !== "string") throw new PageError(`${field} must be a string`);
  const v = value.trim();
  if (required && !v) throw new PageError(`${field} is required`);
  if (v.length > max) throw new PageError(`${field} is ${v.length} chars, max is ${max}`);
  return v || undefined;
}

function oneOf(value, field, allowed) {
  if (value === undefined || value === null) return undefined;
  if (!allowed.includes(value)) throw new PageError(`${field} must be one of ${allowed.join("|")}`);
  return value;
}

function checkDiagram(svg) {
  if (typeof svg !== "string" || !svg.trim()) throw new PageError("diagram is required (inline <svg>)");
  const s = svg.trim();
  if (s.length > LIMITS.diagram) throw new PageError(`diagram is ${s.length} chars, max is ${LIMITS.diagram}`);
  const low = s.toLowerCase();
  if (!low.startsWith("<svg") || !low.endsWith("</svg>")) throw new PageError("diagram must start with <svg and end with </svg>");
  const squashed = low.replace(/[\s\x00-\x1f]+/g, "").replace(/&#x?0*(9|a|d|10|13);/g, "");
  const refusals = [
    [/<(script|foreignobject|iframe|object|embed|image|img|audio|video|animate|set)\b/, "elements that run script, embed content or animate attributes"],
    [/<[^>]*[\s/"']on[a-z]+\s*=/, "on* event handlers"],
    [/javascript:|javascript&colon;|data:/, "javascript: or data: URLs"],
    [/(?:xlink:)?href\s*=\s*["'](?!#)/, "links other than #fragment references"],
    [/url\((?!["']?#)/, "url() other than #fragment references"],
    [/@import/, "@import"],
  ];
  for (const [re, what] of refusals) {
    if (re.test(low) || re.test(squashed)) throw new PageError(`diagram must not contain ${what}`);
  }
  return s;
}

function validateCard(card, i, seen) {
  const where = `card ${i + 1}`;
  if (!card || typeof card !== "object" || Array.isArray(card)) throw new PageError(`${where} must be an object`);
  if (typeof card.id !== "string" || !ID_RE.test(card.id)) throw new PageError(`${where} id must match ${ID_RE.source}`);
  if (seen.has(card.id)) throw new PageError(`${where} id '${card.id}' is a duplicate`);
  seen.add(card.id);
  const kind = oneOf(card.kind ?? "decide", `${where} kind`, KINDS);
  const detail = card.detail === undefined ? [] : typeof card.detail === "string" ? [card.detail] : card.detail;
  if (!Array.isArray(detail)) throw new PageError(`${where} detail must be a string or list of strings`);
  if (detail.length > LIMITS.detailLines) throw new PageError(`${where} detail has ${detail.length} lines, max is ${LIMITS.detailLines}`);
  const out = {
    id: card.id,
    headline: str(card.headline, `${where} headline`, LIMITS.headline),
    detail: detail.map((l) => str(l, `${where} detail line`, LIMITS.detailLine)),
    kind,
  };
  const recommended = oneOf(card.recommended, `${where} recommended`, CHOICES);
  if (recommended && kind === "answer") throw new PageError(`${where} recommended only applies to decide cards`);
  if (card.confidence !== undefined) {
    if (!recommended) throw new PageError(`${where} confidence needs a recommended choice`);
    if (typeof card.confidence !== "number" || card.confidence < 0 || card.confidence > 1) throw new PageError(`${where} confidence must be a number in [0,1]`);
  }
  if (card.placeholder !== undefined && kind !== "answer") throw new PageError(`${where} placeholder only applies to answer cards`);
  if (card.decision_id !== undefined && (typeof card.decision_id !== "string" || !DECISION_ID_RE.test(card.decision_id))) {
    throw new PageError(`${where} decision_id must match ${DECISION_ID_RE.source}`);
  }
  const optional = {
    recommended,
    confidence: card.confidence,
    placeholder: str(card.placeholder, `${where} placeholder`, LIMITS.placeholder, false),
    decision_id: card.decision_id,
    risk: oneOf(card.risk, `${where} risk`, RISKS),
    reversibility: oneOf(card.reversibility, `${where} reversibility`, REVERSIBILITY),
    if_no_answer: str(card.if_no_answer, `${where} if_no_answer`, LIMITS.ifNoAnswer, false),
  };
  for (const [k, v] of Object.entries(optional)) if (v !== undefined) out[k] = v;
  return out;
}

function validateReview(data) {
  if (!data || typeof data !== "object" || Array.isArray(data)) throw new PageError("review must be a JSON object");
  if (typeof data.slug !== "string" || !ID_RE.test(data.slug)) throw new PageError(`slug must match ${ID_RE.source}`);
  if (!Array.isArray(data.cards) || data.cards.length < 1 || data.cards.length > LIMITS.cardsMax) {
    throw new PageError(`cards must be a list of 1 to ${LIMITS.cardsMax} items`);
  }
  const seen = new Set();
  const review = {
    slug: data.slug,
    title: str(data.title, "title", LIMITS.title),
    summary: str(data.summary, "summary", LIMITS.summary, false) || "",
    diagram: checkDiagram(data.diagram),
    cards: data.cards.map((c, i) => validateCard(c, i, seen)),
  };
  return review;
}

function reviewSha(review) {
  return crypto.createHash("sha256").update(JSON.stringify(review)).digest("hex").slice(0, 16);
}

function escapeHtml(s) {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

function scriptJson(obj) {
  return JSON.stringify(obj).replace(/</g, "\\u003c").replace(/>/g, "\\u003e").replace(/&/g, "\\u0026").replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");
}

const TEMPLATE = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>{{TITLE}}</title>
<meta name="claude:search" content="A decision page: a diagram and tap-to-answer cards, each answered with Approve, Not this or a typed answer, and a Copy answers button that produces a JSON block to paste back into the chat.">
<style>
:root{--ink:#14254a;--muted:#5a6684;--line:#dfe2ea;--accent:#fb6f45;--ok:#1d7a4f;--no:#b3261e;--bg:#f6f7fa}
*{box-sizing:border-box}
body{margin:0;font:16px/1.45 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:var(--ink);background:var(--bg)}
main{max-width:560px;margin:0 auto;padding:20px 16px 120px}
h1{font-size:22px;line-height:1.25;margin:4px 0 6px}
.summary{color:var(--muted);margin:0 0 14px}
.diagram{background:#fff;border:1px solid var(--line);border-radius:14px;padding:12px}
.diagram svg{display:block;width:100%;height:auto}
.card{background:#fff;border:1px solid var(--line);border-radius:14px;padding:14px;margin-top:12px}
.card.done{border-color:var(--ink)}
.n{font-size:12px;color:var(--muted)}
.hl{font-weight:700;font-size:17px;margin:2px 0 6px}
.detail{margin:0 0 8px;padding:0;list-style:none;color:var(--muted);font-size:14px}
.tags{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px}
.tag{font-size:12px;border:1px solid var(--line);border-radius:999px;padding:2px 8px;color:var(--muted)}
.tag.high,.tag.critical,.tag.irreversible{border-color:var(--no);color:var(--no)}
.btns{display:flex;gap:8px}
button{font:inherit;border-radius:10px;border:1.5px solid var(--ink);background:#fff;color:var(--ink);padding:10px 12px;flex:1;cursor:pointer}
button.on.approve{background:var(--ok);border-color:var(--ok);color:#fff}
button.on.no{background:var(--no);border-color:var(--no);color:#fff}
.rec{font-size:12px;color:var(--muted);margin-top:6px}
textarea,input{font:inherit;width:100%;border:1px solid var(--line);border-radius:10px;padding:8px;margin-top:8px;color:var(--ink)}
.note-link{background:none;border:0;padding:6px 0 0;color:var(--muted);text-decoration:underline;font-size:13px;flex:none}
.bar{position:fixed;left:0;right:0;bottom:0;background:#fff;border-top:1px solid var(--line);padding:12px 16px}
.bar div{max-width:560px;margin:0 auto;display:flex;gap:10px;align-items:center}
.bar .count{color:var(--muted);font-size:14px;flex:1}
.bar button{flex:none;background:var(--ink);color:#fff}
#fallback{display:none;margin-top:12px;height:180px}
</style>
</head>
<body>
<main>
<h1>{{TITLE}}</h1>
{{SUMMARY}}
<div class="diagram">{{DIAGRAM}}</div>
<div id="cards"></div>
<textarea id="notes" placeholder="Anything else? (optional)"></textarea>
<textarea id="fallback" readonly></textarea>
</main>
<div class="bar"><div><span class="count" id="count"></span><button id="copy" type="button">Copy answers</button></div></div>
<script>
(function(){
var D={{DATA}};
var KEY="decision-page:"+D.slug+":"+D.review_sha;
var st={answers:{},notes:""};
try{var saved=JSON.parse(localStorage.getItem(KEY)||"null");if(saved&&saved.answers)st=saved;}catch(e){}
function save(){try{localStorage.setItem(KEY,JSON.stringify(st));}catch(e){}count();}
function el(tag,cls,text){var e=document.createElement(tag);if(cls)e.className=cls;if(text!=null)e.textContent=text;return e;}
function cap(s){return s.slice(0,D.answerMax);}
var root=document.getElementById("cards");
D.cards.forEach(function(c,i){
  var a=st.answers[c.id]||(st.answers[c.id]={});
  var box=el("section","card");
  box.appendChild(el("div","n",(i+1)+" of "+D.cards.length));
  box.appendChild(el("div","hl",c.headline));
  if(c.detail.length){var ul=el("ul","detail");c.detail.forEach(function(l){ul.appendChild(el("li",null,l));});box.appendChild(ul);}
  var tags=el("div","tags");
  if(c.risk)tags.appendChild(el("span","tag "+c.risk,"Risk: "+c.risk));
  if(c.reversibility)tags.appendChild(el("span","tag "+c.reversibility,c.reversibility.replace("_"," ")));
  if(c.if_no_answer)tags.appendChild(el("span","tag","If no answer: "+c.if_no_answer));
  if(tags.childNodes.length)box.appendChild(tags);
  if(c.kind==="answer"){
    var inp=el("input");inp.placeholder=c.placeholder||"";inp.maxLength=D.answerMax;inp.value=a.answer||"";
    inp.oninput=function(){a.answer=cap(inp.value);mark();save();};
    box.appendChild(inp);
  }else{
    var row=el("div","btns"),yes=el("button","approve","Approve"),no=el("button","no","Not this");
    yes.type=no.type="button";
    function paint(){yes.classList.toggle("on",a.choice==="approve");no.classList.toggle("on",a.choice==="no");}
    yes.onclick=function(){a.choice=a.choice==="approve"?null:"approve";paint();mark();save();};
    no.onclick=function(){a.choice=a.choice==="no"?null:"no";paint();mark();save();};
    row.appendChild(yes);row.appendChild(no);box.appendChild(row);paint();
    if(c.recommended){var r="Recommended: "+(c.recommended==="approve"?"Approve":"Not this");if(typeof c.confidence==="number")r+=" ("+Math.round(c.confidence*100)+"% confident)";box.appendChild(el("div","rec",r));}
  }
  var nl=el("button","note-link",a.note?"Edit note":"Add a note");nl.type="button";
  var ta=el("textarea");ta.maxLength=D.answerMax;ta.value=a.note||"";ta.style.display=a.note?"block":"none";
  nl.onclick=function(){ta.style.display="block";ta.focus();};
  ta.oninput=function(){a.note=cap(ta.value);save();};
  box.appendChild(nl);box.appendChild(ta);
  function mark(){box.classList.toggle("done",!!(a.choice||(a.answer&&a.answer.trim())));}
  mark();root.appendChild(box);
});
var notes=document.getElementById("notes");notes.maxLength=D.answerMax;notes.value=st.notes||"";
notes.oninput=function(){st.notes=cap(notes.value);save();};
function answered(c){var a=st.answers[c.id]||{};return c.kind==="answer"?!!(a.answer&&a.answer.trim()):!!a.choice;}
function count(){var n=D.cards.filter(answered).length;document.getElementById("count").textContent=n+" of "+D.cards.length+" answered";}
function build(){
  var lines=["Decision page answers: "+D.title+" ("+D.slug+")"],out={slug:D.slug,review_sha:D.review_sha,answers:{},notes:(st.notes||"").trim()};
  D.cards.forEach(function(c,i){
    var a=st.answers[c.id]||{},o={},note=(a.note||"").trim(),line=(i+1)+". "+c.headline+": ";
    if(c.kind==="answer"){var t=(a.answer||"").trim();if(t){o.answer=t;line+="ANSWER: "+t;}else line+="SKIPPED";}
    else if(a.choice){o.choice=a.choice;line+=a.choice==="approve"?"APPROVE":"NOT THIS";}else line+="SKIPPED";
    if(note)o.note=note;
    lines.push(line);if(note)lines.push("   note: "+note);
    if(o.choice||o.answer||o.note)out.answers[c.id]=o;
  });
  if(out.notes)lines.push("Notes: "+out.notes);
  return lines.join("\\n")+"\\n\\n\`\`\`json\\n"+JSON.stringify(out)+"\\n\`\`\`\\n";
}
document.getElementById("copy").onclick=function(){
  var text=build(),btn=this,fb=document.getElementById("fallback");
  function shown(){fb.value=text;fb.style.display="block";fb.focus();fb.select();btn.textContent="Select all and copy";}
  if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(text).then(function(){btn.textContent="Copied. Paste it in the chat";},shown);}else shown();
};
count();
})();
</script>
</body>
</html>
`;

function renderPage(review) {
  const data = { ...review, review_sha: reviewSha(review), answerMax: LIMITS.answer };
  delete data.diagram;
  return TEMPLATE.replaceAll("{{TITLE}}", escapeHtml(review.title))
    .replace("{{SUMMARY}}", review.summary ? `<p class="summary">${escapeHtml(review.summary)}</p>` : "")
    .replace("{{DATA}}", () => scriptJson(data))
    .replace("{{DIAGRAM}}", () => review.diagram);
}

function extractAnswerBlock(text) {
  const blocks = [...String(text).matchAll(/```json\s*\n([\s\S]*?)\n?```/g)];
  const raw = blocks.length ? blocks[blocks.length - 1][1] : String(text).trim();
  try {
    return JSON.parse(raw);
  } catch (err) {
    throw new PageError(`no answer JSON found in the paste: ${err.message}`);
  }
}

/**
 * Read a pasted answer block against the page it must have come from. Trusts
 * the JSON block, never the human-readable lines above it.
 */
function parseAnswers(text, review) {
  const got = extractAnswerBlock(text);
  if (!got || typeof got !== "object" || Array.isArray(got)) throw new PageError("answer block must be a JSON object");
  if (got.slug !== review.slug) throw new PageError(`answers are for page '${got.slug}', not '${review.slug}'`);
  const sha = reviewSha(review);
  if (got.review_sha !== sha) throw new PageError(`answers were made on a different version of this page (review_sha ${got.review_sha}, current ${sha}); rebuild and resend the page`);
  const answers = got.answers ?? {};
  if (typeof answers !== "object" || Array.isArray(answers)) throw new PageError("answers must be an object");
  const cards = new Map(review.cards.map((c) => [c.id, c]));
  const result = [];
  for (const [id, a] of Object.entries(answers)) {
    const card = cards.get(id);
    if (!card) throw new PageError(`answer for unknown card '${id}'`);
    if (!a || typeof a !== "object" || Array.isArray(a)) throw new PageError(`answer for '${id}' must be an object`);
    const extra = Object.keys(a).filter((k) => !["choice", "answer", "note"].includes(k));
    if (extra.length) throw new PageError(`answer for '${id}' has unknown fields: ${extra.join(", ")}`);
    const note = str(a.note, `note for '${id}'`, LIMITS.answer, false);
    if (card.kind === "answer") {
      if (a.choice !== undefined) throw new PageError(`'${id}' is an answer card and takes no choice`);
      const answer = str(a.answer, `answer for '${id}'`, LIMITS.answer, false);
      result.push({ id, decision_id: card.decision_id, kind: card.kind, choice: null, answer: answer ?? null, note: note ?? null });
    } else {
      if (a.answer !== undefined) throw new PageError(`'${id}' is a decide card and takes no typed answer`);
      if (a.choice !== undefined && !CHOICES.includes(a.choice)) throw new PageError(`choice for '${id}' must be approve or no`);
      result.push({ id, decision_id: card.decision_id, kind: card.kind, choice: a.choice ?? null, answer: null, note: note ?? null });
    }
  }
  const answered = new Set(result.filter((r) => r.choice || r.answer).map((r) => r.id));
  return {
    slug: review.slug,
    review_sha: sha,
    answers: result,
    unanswered: review.cards.filter((c) => !answered.has(c.id)).map((c) => c.id),
    notes: str(got.notes, "notes", LIMITS.answer, false) ?? null,
  };
}

function readReview(file) {
  let data;
  try {
    data = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (err) {
    throw new PageError(`cannot read review ${file}: ${err.message}`);
  }
  return validateReview(data);
}

function main(argv) {
  const [cmd, file, ...rest] = argv;
  const flag = (name) => {
    const i = rest.indexOf(name);
    return i === -1 ? undefined : rest[i + 1];
  };
  if (!["build", "answers"].includes(cmd) || !file) {
    process.stderr.write("usage: decision-page.cjs build <review.json> [-o out.html] | answers <review.json> [--paste file]\n");
    return 2;
  }
  try {
    const review = readReview(file);
    if (cmd === "build") {
      const out = flag("-o") || file.replace(/(\.review)?\.json$/, "") + ".html";
      fs.writeFileSync(out, renderPage(review));
      process.stdout.write(`${JSON.stringify({ page: path.resolve(out), slug: review.slug, review_sha: reviewSha(review), cards: review.cards.length })}\n`);
    } else {
      const text = fs.readFileSync(flag("--paste") || 0, "utf8");
      process.stdout.write(`${JSON.stringify(parseAnswers(text, review))}\n`);
    }
    return 0;
  } catch (err) {
    if (!(err instanceof PageError)) throw err;
    process.stderr.write(`error: ${err.message}\n`);
    return 1;
  }
}

if (require.main === module) process.exitCode = main(process.argv.slice(2));

module.exports = { validateReview, reviewSha, renderPage, parseAnswers, readReview, PageError, LIMITS };
