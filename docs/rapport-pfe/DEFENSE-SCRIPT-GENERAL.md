# VMR — 10-minute presentation for a general audience

**Project:** an on-premise platform that finds, ranks, fixes and documents software
weaknesses on a company's own machines (VMR).
**Presenters:** Silini Montassar & Selmi Ayser — ITEAM University, 2025–2026
**Host organisation:** STB (Société Tunisienne de Banque)
**Audience assumed:** people with no software background — family, students from other
fields, a school open day, a public-facing demo. Nobody here knows what a vulnerability
scanner is, and nobody should have to.
**Rule for this version:** no product names, no file formats, no protocol names. If a word
would need a footnote, it is replaced by the job it does.
**One story, twelve slides:** a bank has three thousand known weaknesses. The talk answers
one question — what happens after the scan? Every slide is one step in that answer.

---

## Timing

| # | Slide | Slot | Words | Speech @150 wpm |
|---|-------|------|-------|-----------------|
| 1 | Title | 0:25 | 78 | 0:31 |
| 2 | Introduction | 0:50 | 117 | 0:47 |
| 3 | Plan | 0:20 | 53 | 0:21 |
| 4 | The problem | 0:55 | 101 | 0:40 |
| 5 | What we built | 0:55 | 123 | 0:49 |
| 6 | How it works | 1:30 | 199 | 1:20 |
| 7 | What you get | 1:05 | 133 | 0:53 |
| 8 | Live demo | 1:40 | 146 | 0:58 |
| 9 | Under the hood | 0:50 | 107 | 0:43 |
| 10 | The hard part | 0:30 | 76 | 0:30 |
| 11 | Where it stands | 0:35 | 89 | 0:36 |
| 12 | Conclusion | 0:25 | 64 | 0:26 |
| | **Total** | **10:00** | **1,286** | **8:34** |

Speech fills about nine minutes of the ten; the rest is the demo's clicks and the pause
before questions. If you are behind on stage, cut the second demo click, never the
conclusion.

**Two presenters:** Montassar takes 1–3 and 9–10, Ayser takes 4–8 and 11–12. Say the
hand-over out loud ("Ayser will show you how it works"); a silent switch looks like a
mistake.

---

## Before you start

- One sentence you must be able to say without notes: *"It decides what to fix first, fixes
  it with permission, and keeps a proof anyone can check."*
- Demo tabs pre-loaded in this order: overview, the list, the logbook. Logged in as a
  normal analyst, not the administrator — the demo shows a permission being respected.
- If the live system fails, switch to the four screenshots in the report without apology.
  Rehearse that switch once.
- Do not define a single term unless the story needs it. A general audience forgives
  simplification; it does not forgive being lectured.
- Slide 13 exists but is **hidden**: it never appears in the slide show. It is the worked
  score, for the one person who asks "show me the maths". Reach it with the slide-number
  box, not with the arrow keys.

---

## Slide 1 — Title (0:25)

**On screen**
- Three thousand problems. One week. Where do you start?
- VMR — a platform that finds software weaknesses, decides which to fix first, fixes them safely, and proves it
- Silini Montassar & Selmi Ayser · ITEAM University · STB

**Visual:** the report cover, reduced to the question on a dark band, with the three logos
in a single footer strip. No diagram on this slide.

**Script**
> Good morning. I'm Montassar, and this is Ayser. Imagine you are told that the computers in
> your local bank have three thousand known weaknesses — and you have one week and four
> people to deal with them. Which one do you fix first? And six months later, how do you
> prove you fixed the one that mattered? That question is our project. It runs on your own
> machines, and you will see it working in a few minutes.

**Cue:** the question is the hook. Ask it, then stop for one beat before "that question is
our project".

---

## Slide 2 — Introduction (0:50)

**On screen**
- What VMR is, and why we built it
- A platform that manages a weakness from found to fixed — and proven
- Three questions: which first, how to change safely, how to prove it
- Not antivirus · not a scanner · not cloud

**Visual:** the definition on the left, the three questions numbered under it, and a navy
card on the right listing what the platform is not. No biography: the team and the host
appear only in the strip at the bottom.

**Script**
> VMR stands for Vulnerability Management and Remediation. It is a platform that runs on a
> company's own computers, and it manages a weakness from the moment it is found to the
> moment it is fixed — and proven. It answers the three questions a security team faces
> every week. One: which weakness do we fix first? Two: how do we change a live system
> without breaking it? Three: how do we prove to an auditor that the fix was authorised and
> actually worked? It is not antivirus, and it is not a scanner — the bank already scans.
> It is everything that happens after the scan. We built it during our internship at STB,
> the Tunisian bank.

**Cue:** this is the definition slide. If the audience remembers one sentence, it is
"everything that happens after the scan".

---

## Slide 3 — Plan (0:20)

**On screen**
- Five parts, ten minutes
- 01 The problem — why can't we just patch everything?
- 02 What we built — what does VMR actually do?
- 03 How it works — one weakness, from found to proven
- 04 The system, running — the platform, live, in four screens
- 05 Where it stands — what works, what doesn't, what's next

**Visual:** five numbered rows, each with the question it answers on the right. A thin rule
between rows, nothing else.

**Script**
> Five parts. The problem: why can't we just patch everything? What we built: what VMR
> actually does. How it works: one weakness, followed from discovery to proof. The system
> running live. And where it stands today — what works, and what does not. Each part
> answers a question the next part depends on.

**Cue:** read the five lines at speed. This slide is a map, not a chapter; twenty seconds is
already generous.

---

## Slide 4 — The problem (0:55)

**On screen**
- Three thousand weaknesses. Four people. One week.
- A bank already scans. The hard part starts after the scan.
- Fix the wrong one — nothing improves
- Fix everything — the payment system fails at month end
- Prove it six months later — a screenshot in an email
- Finding problems is solved. Everything after the finding is not.

**Visual:** one image only — the dot grid, with a single red point, standing for the one
weakness that matters. No charts.

**Script**
> Start with the bank. Its security team opens the scanner on Monday and finds three
> thousand seven hundred weaknesses across its machines. Four people, one week. If they fix
> the wrong one, nothing improves. If they fix everything at once, the payment system can
> fail at month end — and the people waiting for their salaries pay for it. And when the
> auditor comes back six months later and asks "prove that you fixed the dangerous one",
> the answer is a screenshot in an email. That is the gap. Finding problems is a solved
> problem. Deciding, changing and proving is not.

**Cue:** slow down on "everything after the finding is not" — it is the thesis of the whole
talk.

---

## Slide 5 — What we built (0:55)

**On screen**
- One platform, four jobs
- Find — a small helper lists what is installed
- Rank — a score out of 100, from six visible terms
- Fix — only with approval, inside agreed hours, one at a time
- Prove — before and after, sealed in a logbook
- One system · your own machines · no internet

**Visual:** four icons in a row — clipboard, bars, padlock, ledger — each above its verb
and one sentence. A rule under them with the three constraints.

**Script**
> So we built the part that comes after the scan. One platform, four jobs, in this order.
> Find: a small helper on every machine lists what is installed — nothing to install, no
> internet needed. Rank: every weakness gets a score out of a hundred, built from six
> facts: how bad the flaw is, whether it is on the known-exploited list, how mature the
> exploit is, how important the machine is, how exposed it is, and whether it faces the
> internet. Fix: only with approval, only inside agreed hours,
> never during a freeze, one operation at a time. Prove: the machine reports its state
> before and after, and the platform seals that into a logbook. Four jobs, one system, on
> your own machines.

**Cue:** count the four jobs on your fingers. The audience remembers four words, not four
sentences.

---

## Slide 6 — How it works (1:30)

**On screen**
- One weakness, from found to proven
- 01 Found — a package on the payment server has a known hole
- 02 Ranked 85 — 35 + 20 + 3 + 21 + 1 + 5
- 03 Fixed — approved, in the window, one operation, signed
- 04 Proven — before and after, sealed into the chain
- A refusal is an outcome too — with a reason and an audit entry

**Visual:** four rows, one per stage, with the stage on the left, what happened in the
middle, and the evidence on the right. One red number, 85, is the only colour on the slide.

**Script**
> Let me follow one real weakness through all four jobs. A package on the payment server has
> a known hole. The helper on that machine reports it: here is the software, here is the
> version, here is the machine. That is discovery. Now the score. Severity gives thirty-five
> points. It is already being exploited in the wild: plus twenty. Exploitation maturity:
> three. The payment server is a tier-three asset: twenty-one. Exposure: one.
> Internet-facing: five. Add them: eighty-five out of a hundred. Every term is on the
> screen, so an operator can recompute it and argue with it. Now the fix. The task needs an
> approval. It must fall inside the maintenance window. No freeze may be active. One package
> operation per machine. The server signs the instruction, so a captured command cannot be
> replayed. It runs, and the machine reports the state before and after. Then the proof:
> that record is sealed into the logbook, each entry carrying the fingerprint of the one
> before. If anyone changes a line, the chain breaks and the check says so. And if the
> system refuses — outside the window, for example — the refusal is recorded with its
> reason, not silently skipped.

**Cue:** this is the densest slide. Follow the four stage words on the left and let the
numbers do the work; do not read the arithmetic twice.

---

## Slide 7 — What you get (1:05)

**On screen**
- Three things, and what each one buys you
- A score you can explain → you can defend the order
- Changes nobody can sneak through → the change board says yes
- A record that survives an audit → the auditor checks alone

**Visual:** three cards, each split in two: the feature on the left, the value in bold on
the right. One line of evidence under each card.

**Script**
> Three things you actually get. The first is a score you can explain: when your manager
> asks why this server comes before that one, you answer with six numbers instead of an
> opinion. The second is governed change: approval, window, freeze, one at a time —
> enforced by the server on every path, not by good intentions. That is the difference
> between a tool the change board tolerates and one it approves. The third is a record that
> survives an audit: every entry is sealed with the fingerprint of the entry before it, like
> a logbook where each page carries the seal of the previous page. An auditor can verify the
> whole chain without trusting our application. In our test system it re-verified a hundred
> and seven thousand entries in a few seconds.

**Cue:** the 107,000 number is a lab number. Say "in our test system" — a general audience
forgives small scale, never an inflated claim.

---

## Slide 8 — Live demo (1:40)

**On screen**
- The platform, live
- 01 The estate on one screen — 3 machines, all offline, risk 64
- 02 The queue, sorted by danger — 3,770 findings, 184 exploited
- 03 A refusal, with a reason — outside the agreed hours
- 04 The whole logbook, checked — 107,000 entries in seconds

**Visual:** the live system, full screen. No slide furniture while it runs.

**Script**
> Let me show you. This is the whole estate on one screen: three machines, all offline, an
> overall risk of sixty-four. Now the queue, sorted by danger, not by date: three thousand
> seven hundred findings, a hundred and eighty-four already exploited. Open the first row:
> here is the score, and here is every term that produced it. Add them and you get the
> number on the row — nothing is hidden. Now try to dispatch the fix. It refuses, because
> we are outside the agreed hours, and it tells us which rule stopped it. That is the system
> working, not failing: a no with a reason is worth more than a yes nobody can explain.
> Finally the logbook. This badge covers only the page you can see, so this button checks
> all hundred and seven thousand entries and reports whether anything was changed, removed
> or reordered.

**Cue:** four clicks — overview, list, first row, logbook. If a page is slow, keep narrating;
never apologise for the software in front of an audience.

---

## Slide 9 — Under the hood (0:50)

**On screen**
- Four parts, one program
- Agent — one small program per machine, nothing to install
- Server — scores, checks permissions, signs commands
- Console — where people approve and read evidence
- Ledger — every decision appended, each entry sealed
- One process · no internet needed

**Visual:** a left-to-right flow — agent, server, console — with the ledger as a bar beneath
them. Each box carries a plain-language job and the technology in small grey type.

**Script**
> Under the hood there are four parts. On every machine, an agent — one small program
> written in Go, with nothing to install; think of it as a clipboard that reads and reports.
> In the office, a server written in TypeScript that makes every decision: it scores, it
> checks permissions, it signs commands. People work through a console — a web application.
> And behind everything sits the ledger: an append-only record where each entry seals the
> one before. Four parts, one process to run, no internet connection. We did not invent new
> security. We connected the pieces that already exist — which is the part everybody skips.

**Cue:** resist naming any product. If someone asks afterwards, answer then — not on stage.

---

## Slide 10 — The hard part (0:30)

**On screen**
- Our tests passed while the feature was broken
- Break it on purpose · watch it fail · restore, byte for byte

**Visual:** a green tick in a card labelled "test passed", with a crimson line underneath:
"with the feature removed". The colour carries the contradiction; no other text.

**Script**
> The hardest problem was not the product. Some of our tests passed even when the feature
> was broken. A green tick is reported as evidence, so a test that cannot fail is worse than
> no test. We made one rule mechanical: break the fix on purpose, watch the test fail,
> restore the file, and prove it is byte-for-byte identical. It cost us time, and it is the
> reason we trust the numbers on the next slide.

**Cue:** the green tick is the whole slide. Point at it, then at the crimson line.

---

## Slide 11 — Where it stands (0:35)

**On screen**
- It works. It has not met a whole bank yet.
- Today: 10/10 acceptance tests · ordinary Windows machines · 3,770 findings under governance
- Next: proof that stands alone · more machines · network equipment

**Visual:** a two-column "today / next" with tick marks and arrows. No percentages, no
progress bars.

**Script**
> Where we are: it works, it runs on ordinary Windows machines, and it passes all ten of
> our end-to-end tests. We are honest about the limits: we tested it on a handful of
> machines, not a whole bank. Next, in order of value: make the proof stand on its own, so
> nobody has to take our word for it; let it grow beyond a single server; and cover the
> network equipment around the computers — the switches and routers — because that is where
> a lot of attacks begin.

**Cue:** "we are honest about the limits" earns more credit than any number on this slide.

---

## Slide 12 — Conclusion (0:25)

**On screen**
- Finding problems was already solved. Deciding, changing and proving was not.
- Find it. Rank it. Fix it. Prove it.
- Questions

**Visual:** the four words large, in white on navy, with one line under them: "Security you
can prove, not just perform."

**Script**
> To close. Finding problems was already solved before we started. Deciding which one
> matters, changing it without breaking anything, and proving afterwards that you did — that
> was not. That is the gap we built into. Most security tools tell you what is wrong. This
> one finishes the job, on your own machines. Thank you — we would be glad to take your
> questions.

**Cue:** stop talking and leave the slide up. The silence is the invitation.

---

## Questions a general audience actually asks

1. **"Is this antivirus?"** No. Antivirus blocks bad files as they arrive; this finds known
   holes in the software you already have and manages the repair.
2. **"Why not just let the computer update itself?"** Automatic updates do not know which
   machine matters more, cannot respect a change freeze, and leave no proof for an auditor.
   Many of these machines cannot reach the internet at all.
3. **"Could this break my computer?"** That is exactly what the permission rules prevent, and
   why "no" is a normal answer rather than a failure.
4. **"Where does my data go?"** Nowhere. It runs on your own network.
5. **"Who is it for?"** Banks, hospitals, factories, public administrations, defence — places
   that cannot send their data to a cloud.
6. **"Did you build all of it?"** Answer honestly and briefly, and agree the split with your
   partner before the talk. Never let the audience discover an overlap live.

## If you have one extra minute

Show the score breakdown again and invite someone from the audience to add the six numbers
out loud. A number the audience computes themselves is a number they believe — and it costs
you nothing but a pause. Slide 13 holds it, but the slide is hidden: open it from the
slide-number box, not by pressing the arrow keys, or you will walk past it.
