---
title: "Maldev Academy, certified: a retex on what I explored"
date: 2026-12-13
draft: false
description: "My feedback after passing the Maldev Academy certification: the subjects I explored, where my blue-team background helped, and who this cert is for."
summary: "A short retex after passing the Maldev Academy certification: the topics it covers, where a blue-team background helps, and who it is for. No deep technical detail, just the map of the ground."
tags: ["malware-dev", "malware-analysis", "windows", "reverse-engineering", "edr", "evasion"]
categories: ["Malware Development"]
series: []
---

{{< alert icon="triangle-exclamation" >}}
Educational content. Everything referenced here was studied and tested in an isolated lab, to
understand how this software works. None of it is meant to be used against systems you are not
authorized to test.
{{< /alert >}}

{{< figure
  src="certificate.jpg"
  alt="Maldev Academy certificate of completion for the Malware Development course, awarded to Mame Birame SENE"
  caption="Certificate of completion for the Maldev Academy Malware Development course."
  >}}

I spend my days on the blue side: investigating, hunting, responding. I went through Maldev Academy
and sat the certification not to collect a badge, but because you cannot properly take a sample apart
if you have never built the primitive it relies on. Building and analyzing malware are the same
subject seen from two ends, and I wanted a real map of both.

This is a retex, not a tutorial: the subjects I explored, where my background helped, and where the
cert sits — without the technical detail of any single technique. The thread running through all of
it: malware does not invent new powers, it reuses the ones Windows already hands out.

## What Maldev Academy is

A self-paced course of more than sixty modules, from Windows fundamentals up to EDR evasion,
persistence and post-exploitation, each paired with source you write and run yourself. It was rebuilt
as a "2.0" through 2026, with every module now shipping in both C and Rust. The certification is
practical: you are given objectives and you build, not a multiple-choice quiz.

## Where my background helped, and where it did not

A lot transferred. I already think in telemetry — what generates an event, what an analyst sees, where
the gaps are — and that is exactly the mindset the evasion half rewards, because every technique is a
statement about what a defender can observe. Where it did not help was the low-level development
itself: there is a real gap between recognizing a function in a report and building the primitive by
hand. The friction was never conceptual, only the discipline of implementing each idea.

## The subjects I explored

- **Windows internals and the PE format** — user vs kernel mode, system calls, the layered API down to
  `ntdll`, virtual memory, and the structure of every `.exe` and `.dll`. The foundation everything
  else rests on.
- **Payloads** — placement, encryption, string and import obfuscation, the many ways to trigger
  execution, and staging the real payload from elsewhere.
- **Process injection and creation** — the largest catalogue: running code inside another process, and
  manipulating how a process is born so it does not look like what it is.
- **AV and EDR evasion** — the hardest part. How detection actually works across a user-mode component
  and a kernel driver (signatures, API hooking, ETW, AMSI, memory scanning, kernel callbacks), and the
  techniques built to get under each. The lesson: no single trick is enough, a modern EDR must be
  answered on every layer at once.
- **Credential access and post-exploitation** — dumping LSASS and the SAM, stealing browser cookies
  and logins, token manipulation, keylogging, screenshots, in-memory tooling.
- **Persistence** — registry, file system, services and scheduled tasks, WMI, COM hijacking, Electron.
  Getting code to run is only half the job.
- **Delivery, C2 and anti-analysis** — DLL sideloading, BYOVD, packing, command-and-control, and the
  guardrails real malware ships with: anti-debug and anti-VM, kill dates and kill switches, execution
  gated on time or location.

## How I prepared

1. **Do every module in order**, without skipping the fundamentals the hard parts assume.
2. **Build each thing myself** instead of just reading it — the source in both C and Rust made that an
   even better test of whether I had understood something.
3. **Read everything as a defender too**: for each subject, what trace does it leave and how would I
   hunt it?
4. **Treat analysis as part of the study** — the artifacts you learn to produce are the ones you learn
   to spot.

## Where this cert sits, and who it is for

Maldev Academy is not a red-team operator certification — it will not teach engagement tradecraft or
C2 operation end to end. What it gives you is the ground underneath all of that. If you come from
offense, it is a rigorous way to replace borrowed tools with real understanding. If, like me, you come
from detection and response, it is one of the best things you can do for your blue-team work: every
subject you explore is one you will recognize faster in a real incident.

The real value was never the list of techniques, but that once you understand the foundations, a new
technique stops being something to memorize and becomes something you can reason about on your own.
Next on my bench: the kernel side, and reversing real samples to see these subjects in the wild.

## References

- [Maldev Academy](https://maldevacademy.com/)
