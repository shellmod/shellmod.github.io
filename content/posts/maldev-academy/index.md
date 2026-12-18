---
title: "Maldev Academy, certified: a retex on what I explored"
date: 2026-12-13
draft: false
description: "My feedback after finishing Maldev Academy and passing the certification: the subjects I explored along the way, where my blue-team background helped, and where this cert sits if you come from detection and response."
summary: "A retex after passing the Maldev Academy certification. The topics I explored, where a blue-team background helps and where it does not, how I studied, and who this cert is for. No deep technical detail, just the map of the ground it covers."
tags: ["malware-dev", "malware-analysis", "windows", "reverse-engineering", "edr", "evasion"]
categories: ["Malware Development"]
series: []
---

{{< alert icon="triangle-exclamation" >}}
Educational content. Everything referenced here was studied and tested in an isolated lab, for the
single purpose of understanding how this software works. None of it is meant to be used against
systems you are not authorized to test.
{{< /alert >}}

{{< figure
  src="certificate.jpg"
  alt="Maldev Academy certificate of completion for the Malware Development course, awarded to Mame Birame SENE"
  caption="Certificate of completion for the Maldev Academy Malware Development course."
  >}}

I spend my days on the blue side: investigating, hunting, responding. So when I decided to go through
Maldev Academy and sit the certification, it was not to collect a badge or to walk away with a pile of
ready-made tools. The decision took about as long as it took to realize something that had been
bothering me for a while: you cannot properly take a sample apart if you have never built the
primitive it relies on. Building and analyzing malware are the same subject seen from two ends, and I
wanted a real map of both.

This post is a retex, not a tutorial. It describes the subjects I explored along the path, where my
background helped and where it did not, and where this cert sits — without going into the technical
detail of any single technique. If a single idea runs through all of it, it is this: malware does not
invent new powers. It reuses the ones Windows already hands out, and the whole craft is understanding
those mechanisms better than the defender does.

## What Maldev Academy actually is

Maldev Academy is a self-paced course built around more than sixty modules, from Windows fundamentals
up to EDR evasion, persistence and post-exploitation, each paired with source you are expected to
write and run yourself. It is not static: the whole thing was rebuilt as a "2.0" through 2026, and the
source for every module now ships in both C and Rust. The certification at the end is practical: you
are given objectives and you build, not a multiple-choice quiz.

The advertised scope is broad, but the real content is narrower and deeper than the module list
suggests. It is the same dozen foundations, revisited from a new angle every time.

## Where my background helped, and where it did not

Coming from detection and response, a lot transferred better than I expected. I already thought in
terms of telemetry: what generates an event, what an analyst sees, where the gaps are. That is exactly
the mindset the evasion half of the course rewards, because every technique is ultimately a statement
about what a defender can and cannot observe. Reading about a bypass, I could usually picture the log
it was trying to avoid.

Where it did not help was the low-level development itself. I had read about the Windows API and
syscalls for years without ever writing the code, and there is a real gap between recognizing a
function in a report and building the primitive by hand. The friction was never conceptual. It was the
discipline of actually implementing each idea, which is precisely the gap the course exists to close.

## The subjects I explored

Rather than walk through techniques, here is the ground the certification actually covers, grouped the
way it settled in my head.

### Windows internals and the PE format

The foundation everything else rests on: how Windows separates user mode from kernel mode, how a
program asks the kernel for anything through system calls, how the API is layered from the documented
Win32 surface down to the native functions in `ntdll`, and how virtual memory is organized. On top of
that, the Portable Executable format — the structure of every `.exe` and `.dll` — which you have to
read fluently to do either development or analysis. This block is where I spent the time that paid off
everywhere else.

### Payloads: placement, encryption, obfuscation and execution

How a payload is stored, hidden and finally run. The subjects here are payload encryption and
encoding, string and import obfuscation so a binary gives away as little as possible before it runs,
and the many ways to actually trigger execution. Then staging — pulling the real payload from
elsewhere rather than shipping it inside the binary.

### Process injection and process creation

The largest catalogue in the course: running your code inside another process, and manipulating how a
process is created so it does not look like what it really is. This is where the long list of named
techniques lives, from the classic approaches to the ones that tamper with a process at birth. What
mattered to me was not memorizing the list but seeing what each one varies, and what trace each leaves.

### AV and EDR evasion

The hardest and most interesting part, and the reason the course exists. The subjects: how antivirus
and EDR actually detect, across both a user-mode component and a kernel driver — signatures, API
hooking, ETW, AMSI, memory scanning, kernel callbacks — and the families of techniques built to get
under each one, including unhooking, syscall-based approaches, the patchless methods, and keeping a
payload unreadable while it sits idle. The lesson that ties it together is that no single trick is
enough: a modern EDR has to be answered on every layer at once.

### Credential access and post-exploitation

How Windows stores and brokers secrets, and the subjects that follow from it: dumping credentials from
LSASS and the SAM, stealing browser cookies and saved logins, token manipulation, keylogging,
screenshots, and running tooling in memory. Every one only makes sense once you know the Windows
subsystem it abuses.

### Persistence

A full block on surviving a reboot: the registry, the file system, Windows services and scheduled
tasks, WMI, COM object hijacking, even Electron applications. A useful reminder that getting code to
run is only half the job — and that each of these is also a detection opportunity.

### Delivery, C2 and anti-analysis

The parts that surround the payload: DLL sideloading, bringing your own vulnerable driver, packing,
payload staging, working with a command-and-control framework, and the guardrails real malware ships
with — anti-debugging and anti-VM checks, kill dates and kill switches, execution gated on time or
location. These are the subjects that decide whether a sample detonates on an analyst's sandbox or
waits for the real target.

## How I prepared

Four habits did most of the work:

1. **Do every module, in order, without skipping the fundamentals.** They build on each other, and the
   basics I was tempted to skim were exactly the ones the hard parts assumed.
2. **Build each thing myself instead of just reading it.** Running provided code teaches you nothing;
   implementing it, breaking it and fixing it is what makes a subject stick. Having the source in both
   C and Rust made this an even better test of whether I had actually understood something.
3. **Read everything as a defender too.** For each subject I asked what trace it leaves and how I would
   hunt it. That doubled the value and kept it anchored to my actual job.
4. **Treat analysis as part of the study.** The artifacts you learn to produce are exactly the ones you
   learn to spot. Understanding how a technique is built is the fastest way to recognize it in the wild.

## A word on scope

I have kept this general on purpose. Nothing here is a working offensive tool, and that is deliberate:
everything was studied in an isolated lab to understand detection, not to be pointed at systems I am
not authorized to test.

## Where this cert sits, and who it is for

Maldev Academy is not a red-team operator certification and does not pretend to be one — it will not
teach you engagement tradecraft or C2 operation end to end. What it gives you is the ground underneath
all of that. If you come from offense, it is a rigorous way to replace a bag of borrowed tools with
real understanding. If, like me, you come from detection and response, it is one of the best things you
can do for your blue-team work, because every subject you explore is one you will recognize faster when
it shows up in a real incident.

The real value was never the long list of techniques. It was that, once you genuinely understand the
foundations, a new technique stops being something to memorize and becomes something you can reason
about on your own. That is the difference between running tools and understanding the field, and it is
the whole reason I did this.

Next on my bench: going deeper on the kernel side, and reversing real samples to see these subjects in
the wild rather than only in a lab.

## References

- [Maldev Academy](https://maldevacademy.com/)
