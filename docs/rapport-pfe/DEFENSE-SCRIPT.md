# VMR — 10-minute presentation: slide outline and speaker script

**Project:** Design and Development of an On-Premise Vulnerability Management and
Remediation Platform (VMR)
**Presenters:** Silini Montassar & Selmi Ayser — ITEAM University, academic year 2025–2026
**Host organisation:** STB (Société Tunisienne de Banque)
**Audience assumed:** PFE jury — professors from software engineering and networks, plus
the industrial supervisor. No prior knowledge of vulnerability management, and no
patience for vendor jargon.
**One story, twelve slides:** the bank already scans. The talk is the chain after the scan —
which finding first, how to change a live system safely, and how to prove it afterwards.
Every slide answers one of those three questions.

---

## Timing

| # | Slide | Slot | Words | Speech @150 wpm |
|---|-------|------|-------|-----------------|
| 1 | Title | 0:30 | 71 | 0:28 |
| 2 | Introduction | 0:50 | 110 | 0:44 |
| 3 | Plan | 0:20 | 48 | 0:19 |
| 4 | The problem | 0:55 | 135 | 0:54 |
| 5 | Design | 0:50 | 106 | 0:42 |
| 6 | The pipeline | 1:30 | 224 | 1:30 |
| 7 | Features and values | 1:05 | 154 | 1:02 |
| 8 | Running live | 1:40 | 173 | 1:09 |
| 9 | Architecture | 0:50 | 106 | 0:42 |
| 10 | Evidence | 0:30 | 89 | 0:36 |
| 11 | Impact and roadmap | 0:35 | 97 | 0:39 |
| 12 | Conclusion | 0:25 | 73 | 0:29 |
| | **Total** | **10:00** | **1,386** | **9:14** |

Speech fills about nine minutes of the ten; the rest is clicks, pauses and the hand-over.
If you are running late on stage, the only safe cut is the second screenshot in the demo —
never the conclusion.

**Two presenters:** Montassar takes 1–3 and 9–10; Ayser takes 4–8 and 11–12, so the
hand-over happens where the demo begins. Say it out loud ("Ayser will show you how it
works") — a silent switch looks like a mistake.

---

## Before you start

- Backend running on `localhost:3001`, console on `localhost:3000`, logged in as
  **analyst** (not SuperAdmin — the demo shows a role being respected).
- Four browser tabs open, in this order: dashboard, findings queue, remediations board,
  audit trail. Pre-load them; a spinner on stage costs you ten seconds of credibility.
- Font size at 125%, browser zoom 110%, notifications off, phone on silent.
- If the live stack fails, switch to the four screenshots in the report. Rehearse that
  switch once, so the recovery is smooth rather than a scramble.
- Slide 13 exists but is **hidden**: it never appears in the slide show. It is the worked
  score, for the inevitable "show me the maths". Reach it from the slide-number box, not
  with the arrow keys.

---

## Slide 1 — Title (0:30)

**On screen**
- VMR — Vulnerability Management and Remediation
- An on-premise platform that finds, ranks, fixes and proves
- Silini Montassar & Selmi Ayser · ITEAM University · STB · 2025–2026

**Visual:** the report cover, reduced to title and subtitle on a dark band, with the three
logos in a single footer strip. No diagram on this slide.

**Script**
> Good morning. I'm Montassar, and with me is Ayser. In the next ten minutes we want to
> answer one question: when a company has thousands of security warnings, which one does it
> fix today — and how does it prove, six months later, that the fix actually happened? We
> built a platform that answers both. It runs entirely on your own machines, and you will
> see it working before we finish.

**Cue:** no clicking, no laptop fiddling. Stand still, say the question, then move on.

---

## Slide 2 — Introduction (0:50)

**On screen**
- The project: the chain after the scan
- STB already scans. VMR is the chain after the scan: prioritise, change, prove.
- Three questions: which finding first, how to change safely, how to prove it
- Not a better scanner — the missing chain

**Visual:** context on the left (team, host, objective, scope) and a navy card on the right
with the three questions. No biography, no module list.

**Script**
> The project ran inside STB, in the team that operates the bank's security. Their
> constraint shapes everything: the estate cannot reach a public cloud, so a hosted scanner
> is not an option, and an audit finding must still be provable years later. The bank
> already scans — that part works. What was missing was the chain after the scan. So VMR is
> not a better scanner. It answers three questions: which finding do we fix first, how do
> we change a live system without breaking it, and how do we prove the change was
> authorised and actually worked? That chain — prioritisation, governed change, verifiable
> evidence — is the project.

**Cue:** "not a better scanner" pre-empts the jury's first objection. Say it before they can
ask it.

---

## Slide 3 — Plan (0:20)

**On screen**
- Five parts, ten minutes
- 01 The problem — where does existing tooling stop?
- 02 Design — which decisions follow from that?
- 03 The pipeline — what happens to one finding, end to end?
- 04 Running live — does it work outside the slide?
- 05 Evidence and limits — how do we know, and where does it stop?

**Visual:** five numbered rows with a thin rule, the question on the right. No icons — this
slide is a map.

**Script**
> Five parts. The problem, and exactly where existing tooling stops. The design decisions
> that follow from it. The pipeline, end to end, following one finding. The platform running
> live. And the part a jury should weigh most: how we convinced ourselves it works, and
> where it stops working.

**Cue:** read the five lines at speed. Twenty seconds, then move.

---

## Slide 4 — The problem (0:55)

**On screen**
- Three tools, no chain
- A scanner, a spreadsheet and a folder of screenshots
- 3,770 findings · 184 known-exploited · 3 machines · 0 chain of custody

**Visual:** three cards — scanner, spreadsheet, screenshots — each with the verb it performs
and the reason it fails. A stat row underneath.

**Script**
> Start with a bank. Its security team opens the scanner on Monday and finds three thousand
> seven hundred weaknesses across the estate. Fix the wrong one and nothing improves; patch
> everything at once and the payment system fails at month end. So three questions follow:
> which weakness first, how do we change a live system without breaking it, and how do we
> prove to an auditor that the change was authorised and actually worked? Most organisations
> answer with three separate things: a scanner, a spreadsheet, and a folder of
> screenshots. The scanner is good at finding. The spreadsheet is where good intentions go
> to die. And a screenshot proves nothing to anyone who was not in the room. During our
> internship we saw exactly this: the scanning was fine, everything after the scan was
> missing.

**Cue:** slow down on "everything after the scan was missing" — it is the thesis of the whole
talk.

---

## Slide 5 — Design (0:50)

**On screen**
- Four decisions, not four features
- Risk, not CVSS alone · governed change · tamper-evident evidence · on-premise
- Each decision closes one of the gaps on the previous slide

**Visual:** four labelled blocks in a 2×2 grid, one per decision, each with a one-line
rationale underneath. No architecture yet.

**Script**
> So we built the part after the scan. Four decisions rather than four features. First,
> prioritise by risk, not by CVSS alone: severity is one input of six, because a
> known-exploited defect on a payment server outranks a severe one on a lab machine. Second,
> govern every change server-side — approval, maintenance window, change freeze, one package
> operation per host — and enforce it on the automated path too, not only on the manual one.
> Third, make the evidence tamper-evident: every audit entry carries the fingerprint of the
> entry before it. Fourth, run entirely on-premise: no cloud dependency, no per-asset licence,
> nothing leaving the bank's network.

**Cue:** count the four decisions on your fingers. The jury will remember the structure even
if they forget a clause.

---

## Slide 6 — The pipeline (1:30)

**On screen**
- Four steps, end to end
- Discover — Go agent · inventory of packages, patches, services
- Rank — 0–100 · severity, KEV, maturity, criticality, exposure, internet
- Fix — approval · window · freeze · one per host · signed
- Prove — before and after + hash chain
- Every refusal carries a code, a reason, and an audit entry

**Visual:** a four-step horizontal flow with one icon per step and a single line of
micro-caption under each. No architecture detail — that is slide 9.

**Script**
> Four steps. First, discover: a single small program on each machine reads what is installed
> — packages, patches, running services. Nothing to install, no internet needed, and it runs
> on old Windows machines too. Second, rank: every weakness gets a score from zero to one
> hundred, built from six things — severity, whether it is on the known-exploited list,
> how mature the exploit is, how critical the machine is, how exposed it is, and whether
> it faces the internet. The score is arithmetic, and the console
> shows every term, so an operator can recompute it by hand and disagree with it. Third, fix
> — and this is where we differ from a scanner. Fixing is not a button that fires. The task
> needs an approval; it must fall inside a maintenance window; no change freeze may be
> active; and only one package operation may run on a machine at a time, because two package
> managers on one host corrupt each other. A blast-radius cap keeps automation from reaching
> the whole fleet in one night. The server signs the instruction, so a captured command
> cannot be replayed. Fourth, prove: the machine reports
> the state before and after, and the platform seals the event into a ledger. A refusal is an
> outcome too — it carries a reason and an audit entry, never a silent skip.

**Cue:** this is the densest slide. Count the four steps on your fingers; the jury follows a
hand better than a paragraph.

---

## Slide 7 — Features and values (1:05)

**On screen**
- What each one buys you
- Explainable score → you can defend the order
- Governed change → the change board says yes
- Verifiable record → the auditor checks alone

**Visual:** three cards, each split in two: feature on the left, value in bold on the right.
One line of evidence under each card — a score breakdown, a refusal code, a chain badge.

**Script**
> Three features, and the value each one brings. The first is an explainable score:
> commercial tools give you a number and a shrug, ours shows the arithmetic, so when your
> manager asks why this server is above that one you answer with four lines instead of an
> opinion. The second is governed change: approval, window, freeze, one operation per host,
> enforced by the server on every path. The automated path calls the same dispatch function as
> the manual one, so a policy cannot quietly bypass a control. That is the difference between
> a tool your change board tolerates and one it approves. The third is a verifiable record:
> each event is sealed with the fingerprint of the event before it, so altering one line
> breaks the chain. An auditor can run that check without trusting our application — in our
> laboratory instance it re-verified a hundred and seven thousand events in a few seconds.

**Cue:** the 107,000 number is a lab number. Say "laboratory instance" — a jury forgives small
scale, never an inflated claim.

---

## Slide 8 — Running live (1:40)

**On screen**
- Four screens, one argument
- 01 The estate at a glance — 3 machines offline · risk 64
- 02 The queue, ordered by risk — 3,770 findings · 184 KEV
- 03 The gate refuses — outside the maintenance window
- 04 The chain verifies — 107,872 events

**Visual:** the live console, full screen. No slide furniture while it runs.

**Script**
> Let me show you. This is the estate at a glance: three machines, all offline, an overall
> risk of sixty-four. Now the queue, ordered by risk, not by date. Three thousand seven
> hundred findings; a hundred and eighty-four are known to be exploited in the wild. Open the first row: here is the score, and here is every term that produced it —
> severity, KEV membership, exploit maturity, how critical the machine is, exposure, and
> internet-facing. Add them and you get the
> number on the row. Nothing is hidden behind a vendor formula. Now try to dispatch this task.
> It refuses: we are outside the maintenance window, and it tells us which gate refused and
> why. That is the product working: the refusal has a code, a reason, and an entry in the
> trail. Finally, the audit page. This badge covers only the page you can see, so the button
> beside it checks the entire chain — a hundred and seven thousand events — and reports
> whether anything was changed, removed or reordered.

**Cue:** five clicks only — dashboard, queue, first row, dispatch, audit. If a page takes more
than three seconds to load, keep talking about what is coming rather than apologising for the
wait.

---

## Slide 9 — Architecture (0:50)

**On screen**
- Four pieces, one process
- Agent → Server → Console, with the ledger beneath
- Go agent · TypeScript service · Next.js console · hash-chained ledger
- 18 background workers · SQLite or PostgreSQL · Redis pub/sub for realtime

**Visual:** a left-to-right flow — agent, server, console — with the ledger as a bar beneath
them. Technology in small type under each role, subordinate to the job it does.

**Script**
> Under the hood there are four pieces, and each one has a job you already know. On every
> machine sits one small program, written in Go, that needs nothing installed — think of it as
> a clipboard that reads and reports. In the office, a server written in TypeScript makes
> every decision: it scores, it checks permissions, it signs commands. People work through a
> web console built with Next.js. And behind all of it sits the ledger, where each page carries
> a fingerprint of the page before, so a missing or edited page is visible. Four pieces, one
> process to run, and no internet connection required.

**Cue:** resist naming Prisma, Express, React. The jury will ask if they care.

---

## Slide 10 — Evidence (0:30)

**On screen**
- A green tick is not evidence
- Our tests passed while the feature was broken
- Break it on purpose · watch it fail · restore, byte for byte
- T03 — KEV 9.8 → risk ≥ 90 → 24 h SLA, proved by reverting the guard

**Visual:** two states side by side — a green test with the feature removed, and the same
test red after the guard was added. Red and green only, no text inside the boxes.

**Script**
> The hardest problem was not in the product. Some of our tests passed even when the feature
> was broken, which is worse than having no test, because a green tick is reported as
> evidence. So we made one rule mechanical: break the fix on purpose, watch the test fail,
> then restore the file and prove it is byte-for-byte identical. It cost us time, and it is
> the reason we trust the numbers on the next slide. Our test suites now fail on purpose if
> someone quietly re-introduces a skip.

**Cue:** this slide buys you credibility for everything else. Do not rush it.

---

## Slide 11 — Impact and roadmap (0:35)

**On screen**
- What works, and what does not
- Today: 10/10 acceptance scenarios · 73 verified / 17 failed · 460 backend test files
- Next: external timestamp on the checkpoints · separate the workers · network and container scanning

**Visual:** a two-column split — "today" with three ticked lines, "next" with three arrows.
No progress bars.

**Script**
> Where we are: a working platform, deployed on a Windows host, passing all ten of our
> end-to-end acceptance scenarios, with seventy-three tasks verified against seventeen failed
> in the remediation board — verification is not a formality. We are honest about scale: our
> field rounds covered a handful of machines, not a data centre. Next, in order of value:
> anchor the signed checkpoints to an external timestamp so the proof does not depend on our server,
> separate the background workers so the platform can scale past one host, and add network and
> container scanning under the same governance.

**Cue:** "honest about scale" is a strength in a defence, not a confession.

---

## Slide 12 — Conclusion (0:25)

**On screen**
- Three contributions. Three limits.
- A score an operator can recompute · every control on every path · evidence without trust
- One host · no external timestamp · no network scanning
- Security you can prove, not just perform.

**Visual:** the two lists side by side on navy, with the four words from the title slide above
them in small type. Nothing else.

**Script**
> To close. Three contributions: a risk score an operator can recompute, a remediation path
> where every control is enforced server-side on both the manual and the automated route, and
> an evidence chain that verifies without trusting the application. Three limits, stated
> plainly: one host, no external timestamp, no network scanning. The next step is the
> timestamp. Security you can prove, not just perform. Thank you — we are happy to take your
> questions.

**Cue:** stop talking. Leave the slide up. The silence is the invitation.

---

## Likely questions, one-line answers

1. **"Why not buy a commercial suite?"** — They assume the estate can reach a cloud and
   charge per asset; we close the chain for estates that cannot, and we do not claim their
   detection breadth.
2. **"How is your score better than CVSS?"** — CVSS is one term of six; a known-exploited
   defect on a payment server outranks a severe one on a lab machine, and every term is
   visible.
3. **"What if the agent is compromised?"** — It has no shell: a closed vocabulary of typed
   actions, a pinned certificate per device, and commands signed by the server.
4. **"Does it scale?"** — Today one server process with in-process workers; that is why
   scaling is on the roadmap rather than in the claims.
5. **"Why should we trust your audit trail?"** — Recompute each hash and compare it with the
   stored link; the limits are stated: it is not externally timestamped, and it does not
   resist whoever controls the server at write time.
6. **"Who did what?"** — Agree the split before the defence and answer in one sentence each.
   Never let the jury discover an overlap live.

## Backup slide (only if asked)

The worked score: CVSS 8.8 → 35.2, known-exploited +20, exploitation 9/10 → 2.7, tier-3
weight 7 → 21, exposure 6/10 → 1.2, internet-facing +5, total 85.1, stored as 85. It sits on
slide 13, which is **hidden**: it never appears in the slide show, and answers "show me the
maths" in ten seconds. Reach it with the slide-number box, not the arrow keys.
