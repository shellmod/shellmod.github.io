---
title: "Maldev Academy, certified: a retex on the concepts that actually mattered"
date: 2026-12-13
draft: false
description: "My feedback after finishing Maldev Academy and passing the certification. Not a list of tricks, but the key concepts the course forced me to truly master: Windows internals, the PE format, injection, EDR evasion, and how all of it ties back to analysis."
summary: "A retex after passing the Maldev Academy certification. Where my blue-team background helped and where it did not, the concepts that were genuinely hard, how I studied them, and where this cert sits if you come from detection and response."
tags: ["malware-dev", "malware-analysis", "windows", "reverse-engineering", "edr", "evasion"]
categories: ["Malware Development"]
series: []
---

{{< alert icon="triangle-exclamation" >}}
Educational content. Everything referenced here was built and tested in an isolated lab, for the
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
bothering me for a while: you cannot properly take a sample apart if you have never written the
primitive it relies on, and you cannot build a convincing primitive if you have never watched one
fall apart under a debugger. Building and analyzing malware are the same subject seen from two ends,
and I wanted real command of both.

This post is a retex, not a walkthrough. It is about the path, where my background helped and where
it did not, the concepts that were genuinely hard, and how I studied them. If a single idea runs
through all of it, it is this: malware does not invent new powers. It reuses the ones Windows already
hands out, and the whole craft is understanding those mechanisms better than the defender does.

## What Maldev Academy actually is

Maldev Academy is a self-paced course built around more than sixty modules, from Windows fundamentals
up to EDR evasion, persistence and post-exploitation, each paired with source you are expected to
write and run yourself. It is not static: the whole thing was rebuilt as a "2.0" through 2026, and the
source for every module now ships in both C and Rust, which matters more than it sounds — being able
to express the same primitive in two languages is a good test of whether you actually understood it or
just copied it. The certification at the end is practical: you are given objectives and you build, not
a multiple-choice quiz.

The advertised scope is broad — Windows internals, the PE format, payload execution and staging, the
full catalogue of process injection, AV and EDR evasion, credential access, persistence — but the real
content is narrower and deeper than the module list suggests. It is the same dozen foundations,
revisited from a new angle every time.

## Where my background helped, and where it did not

Coming from detection and response, a lot transferred better than I expected. I already thought in
terms of telemetry: what generates an event, what an analyst sees, where the gaps are. That is exactly
the mindset the evasion half of the course rewards, because every technique is ultimately a statement
about what a defender can and cannot observe. Reading about a bypass, I could usually picture the log
it was trying to avoid.

Where it did not help was the low-level C and the Windows API itself. I had read about `ntdll` and
syscalls for years without ever writing the code, and there is a real gap between recognizing
`NtAllocateVirtualMemory` in a report and calling it correctly, with the right `OBJECT_ATTRIBUTES`
and an `NTSTATUS` you actually check. The friction was never conceptual. It was the discipline of
building the primitive by hand, which is precisely the gap the course exists to close.

## The ground floor: how Windows really works

Everything else rests on four ideas, and the certification does not let you fake your way past them.

### User mode, kernel mode, and the one supervised door

A modern CPU runs code at two privilege levels. In user mode you find ordinary programs — a browser, a
text editor, a piece of malware — with deliberately limited access: no direct hardware, no reading
another process's memory. In kernel mode sits the kernel, with full control of the machine.

A user program that wants to open a file, allocate memory or spawn a thread cannot just do it. It has
to ask. That request is a system call: the program places an operation number and its arguments in
registers, executes the `syscall` instruction, and the CPU switches into kernel mode at one fixed,
guarded entry point. There is exactly one supervised door into the kernel, and you do not get to jump
anywhere else. Understanding that single door is the key to half of the evasion techniques later on.

### The three API layers

The same action can be expressed at different heights of the stack, and knowing which height you are
calling at is fundamental.

{{< mermaid >}}
graph TD
  A[Your program] --> B[Win32 API<br/>kernel32.dll, advapi32.dll]
  B --> C[Native API<br/>ntdll.dll, the Nt* functions]
  C --> D[syscall instruction]
  D --> E[Windows kernel]
{{< /mermaid >}}

- **Win32 API** is the documented, stable surface — `CreateFileW`, `VirtualAlloc`, `CreateProcessW`,
  exported by `kernel32.dll` and friends. For anything that ultimately needs the kernel, these are
  wrappers.
- **Native API** is the lowest user-mode layer, the `Nt*` and `Zw*` functions in `ntdll.dll`. It is
  largely undocumented, its signatures can shift between Windows versions, and it carries its own
  types: `UNICODE_STRING`, `OBJECT_ATTRIBUTES`, and the `NTSTATUS` you check with `NT_SUCCESS()`.
- **The syscall boundary** itself. Every `Nt*` stub does almost nothing: set up registers, execute
  `syscall`.

The practical lesson is that the lower you call, the fewer intermediate layers a defender can sit in
and watch you. Much of the course is a slow, deliberate descent down this diagram.

### Virtual memory, and why region type is a signal

Every process gets its own private virtual address space. The addresses a program uses are not
physical RAM; Windows maps them, and can back a page with RAM, a page file, a mapped file or an
executable image, moving pages around without the program noticing.

What I had underestimated is that Windows classifies every memory region by *type*, and that type is
itself a tell:

| Region type | Created by | What it means |
|-------------|-----------|----------------|
| **Private** | `VirtualAlloc`, `VirtualAllocEx` | Empty memory backed by no file. Heap, stack, and also raw shellcode. |
| **Mapped** | `MapViewOfFile`, `NtMapViewOfSection` | Backed by a file or a section object. |
| **Image** | `NtMapViewOfSection(SEC_IMAGE)` | A PE properly mapped from disk, the way a legitimate DLL is loaded. |

A memory scanner that finds executable code in a *private* region asks the obvious question: where did
this come from, if no file on disk corresponds to it? Private, executable, and especially RWX memory
is one of the loudest things you can produce. A large part of advanced injection and sleep obfuscation
exists for exactly one reason — to make attacker code look like it lives in a legitimate *image*
region instead of a naked private one.

### The PE format

The Portable Executable is the format of every `.exe` and `.dll`, and you cannot do development or
analysis without reading it fluently. Two mental models I had to internalize:

- **File offset vs RVA.** A file offset is the distance from the start of the file on disk. A Relative
  Virtual Address is the distance from the base of the image *once loaded in memory*. The headers are
  full of RVAs — entry point, import and export tables, resources, exceptions, TLS — and translating
  between the two is the single most common operation when you parse a PE by hand.
- **Headers and sections.** The DOS header, NT headers and section headers describe the layout; the
  sections carry the content, each with a default protection. A release binary with an
  execute-read-write section is already suspicious, because benign compilers rarely produce that.

Learning to parse these headers by hand is what makes reflective loading, manual mapping and process
hollowing comprehensible rather than magical — and it is the same skill you use to reverse an unknown
sample.

## The hardest part: the architecture of a modern EDR

If the ground floor was about discipline, this was the part that genuinely stretched me, and it is
where the course stops being a bag of tricks and becomes one harder problem. The most important
sentence in the whole certification, for me, is that no isolated technique is enough to get past a
modern EDR. An EDR is not a signature scanner. It is a stack of independent detection mechanisms
running across two layers — a user-mode DLL injected into your process and a kernel-mode driver — and
you have to satisfy all of them at once.

The six mechanisms worth knowing by heart:

| Mechanism | How it observes you |
|-----------|---------------------|
| Signatures | static patterns, on disk and in memory |
| Userland hooking | an inline `jmp` patched over the first bytes of `ntdll` `Nt*` functions |
| ETW | kernel-native event tracing: process and thread creation, image loads, .NET activity |
| AMSI | scans scripts and .NET assemblies in memory before they execute |
| Memory scanning | hunts RWX pages, hook trampolines, suspicious stacks after execution |
| Kernel callbacks and minifilters | the driver is notified of process, image and registry events from the kernel |

### Getting under the userland hooks

When the EDR injects its DLL, it patches the beginning of the `Nt*` functions in `ntdll`. A normal
unhooked stub starts like this:

```asm
4C 8B D1          mov r10, rcx
B8 XX XX 00 00    mov eax, SSN        ; the syscall number
0F 05             syscall
```

A hook overwrites those first bytes with a `jmp` to the EDR's code, which inspects your arguments
before deciding whether to let the real syscall run. The counters the course builds, in increasing
elegance:

- **Unhooking** restores the original `ntdll` bytes from a clean copy (from disk, from a suspended
  process, from the KnownDlls cache).
- **Direct syscalls via Hell's Gate.** Instead of calling the hooked function, you read its own bytes,
  extract the syscall number, and execute your own `syscall`. If the start is hooked, you walk forward
  until you find the real `mov r10, rcx` / `mov eax, SSN` pattern past the hook.
- **Indirect syscalls** go further and make the `syscall` appear to originate from inside `ntdll`
  rather than from your own code, defeating detections that check where the instruction came from.

### The technique that reframed everything: hardware breakpoints

AMSI and ETW can both be silenced by patching the function that does the reporting — but the cleaner
approach, and my favorite part of the whole course, is patchless. A debug register can intercept a
function without modifying a single byte in memory, so there is no patched trampoline for a memory
scanner to find. You trade a loud artifact for a silent one, which is most of the art. That shift,
from "break the check" to "never leave the artifact the check looks for", is the thing that changed
how I read every other technique afterwards.

### Sleep obfuscation

Even a perfect loader has a weakness: while the payload sits idle between tasks, it is still in memory,
readable, waiting to be scanned. Sleep obfuscation encrypts the payload *during* its own sleep so no
readable signature is ever exposed at rest:

| Step | Action |
|------|--------|
| 1 | the payload finishes its task and enters sleep |
| 2 | it is encrypted in place (often RC4 via `SystemFunction032`) |
| 3 | its memory protection drops to read-only or read-write |
| 4 | it stays encrypted for the duration of the sleep |
| 5 | protection is restored to executable |
| 6 | it is decrypted and execution resumes |

Since the sleeping code cannot run its own encryption, the orchestration is driven from outside, by
ROP chains or queued APCs. Ekko, Zilean and Foliage are the named variants, and the advanced ones add
stack spoofing so a scanner inspecting thread stacks sees a believable call chain instead of the
attacker's frames.

### The lesson that ties it together

Unhook `ntdll` and you have done nothing about ETW. Silence ETW and memory scanning still finds your
RWX shellcode mid-sleep. Get the loader through cleanly and the C2 payload can still betray you with a
recognizable named pipe. Evasion is a budget you spend across every layer at once, and that systemic
view is what the certification taught me that no single blog post about a single bypass ever did.

## The rest of the surface, briefly

Several large blocks round out the course and are worth naming even though I will not expand them here.

**Injection and process creation.** A long catalogue — classic, APC and mapping injection, thread
hijacking, threadless injection, reflective and sRDI loading, function and module stomping, then the
family that rewrites how a process is *born* so it lies about what it is: process hollowing,
herpaderping, ghosting, ghostly hollowing, PPID and command-line spoofing. Each one is an exercise in
understanding, very precisely, the order in which Windows creates a process and where the gaps are.

**Credential access and post-exploitation.** Dumping LSASS through handle duplication, through
`RtlReportSilentProcessExit`, through the seclogon race, bypassing PPL, reading the SAM locally,
remotely and from disk, stealing Firefox and Chrome cookies and saved logins, token manipulation, plus
keylogging, screenshots, and in-memory execution of .NET assemblies and Beacon Object Files. Every one
is only understandable once you know the Windows subsystem it abuses, which is the whole point.

**Persistence.** A full block on surviving a reboot: the registry, the file system, Windows services
and scheduled tasks, WMI event subscriptions, COM object hijacking, even Electron applications. It is
a useful reminder that getting code to run is only half the job, and that each of these is also a
detection opportunity I now recognize faster.

**Delivery, C2 and guardrails.** The course does not stop at the loader. There is DLL sideloading and
BYOVD, a packer and PE manipulation, payload staging, hands-on work with the Havoc C2, and the
anti-analysis guardrails real malware ships with: anti-debugging and anti-VM checks, kill dates and
kill switches, working-hours and IP-based execution gating. These are the parts that decide whether a
payload detonates on the analyst's sandbox or waits for the real target — and knowing them is exactly
what lets you strip a sample's guardrails during analysis.

## How I prepared

Four habits did most of the work:

1. **Do every section, in order, without skipping the code.** The modules build on each other, and the
   fundamentals I was tempted to skim were exactly the ones the hard parts assumed.
2. **Re-implement each technique from scratch.** Running the provided code teaches you nothing. Typing
   it, breaking it, and fixing your own `NTSTATUS` is what makes it stick. When a technique felt
   shaky, rewriting it in the other language — C after Rust, or the reverse — was a brutal but honest
   way to find out whether I had understood it.
3. **Read everything as a defender too.** For each technique I asked what artifact it leaves and how I
   would hunt it. That doubled the value and kept it anchored to my actual job.
4. **Treat analysis as part of the study, not an afterthought.** Parsing a PE by hand, spotting the
   Hell's Gate byte pattern, recognizing an empty import table resolved by hashing — these are exactly
   the artifacts you learn to produce, and therefore exactly the ones you learn to spot. Building the
   technique is the fastest way I know to understand its traces.

## A word on scope

I have kept this general on purpose. Nothing here is a working offensive tool, and that is deliberate:
everything was built and studied in an isolated lab to understand detection, not to be pointed at
systems I am not authorized to test. The concepts are public research covered across the course
modules; the value was never in any single payload but in understanding why each one works and what it
leaves behind.

## Where this cert sits, and who it is for

Maldev Academy is not a red-team operator certification and does not pretend to be one — it will not
teach you engagement tradecraft or C2 operation end to end. What it gives you is the substrate
underneath all of that: the API layers, virtual memory and region types, the PE format, and the real
architecture of the defender. If you come from offense, it is a rigorous way to replace a bag of
borrowed tools with first principles. If, like me, you come from detection and response, it is one of
the best things you can do for your blue-team work, because every technique you build is one you will
recognize faster when it shows up in a real incident.

The real value was never the two hundred named techniques. It was that, once you genuinely understand
the foundations, a new technique stops being something to memorize and becomes a recombination you can
reason about — and often reconstruct — on your own. That is the difference between running tools and
understanding the field, and it is the whole reason I did this.

Next on my bench: going deeper on the kernel side, and reversing real samples to see these concepts in
the wild rather than only in a lab. Respect the foundations, write the primitive by hand, and the
analysis you already do gets sharper on its own.

## References

- [Maldev Academy](https://maldevacademy.com/)
- Hell's Gate, Ekko sleep obfuscation and the hardware-breakpoint bypasses are based on public
  research covered throughout the course modules.
