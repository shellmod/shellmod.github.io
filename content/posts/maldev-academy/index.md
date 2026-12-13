---
title: "Maldev Academy, certified: the essential concepts I had to master"
date: 2026-12-13
draft: false
description: "I finished Maldev Academy and got certified. A thorough walkthrough of the concepts the course forced me to actually understand: Windows internals, the PE format, process injection, EDR evasion and the analysis that ties it together."
summary: "Finished Maldev Academy and certified. Not a list of tricks but a walkthrough of the foundations: how Windows exposes its primitives, how a PE really works, how injection and evasion are built, and how all of it looks under analysis."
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

## Why I went through this

I just finished Maldev Academy and passed the certification. I did not take it to collect a badge or
to accumulate a pile of ready-made tools. I took it because I wanted real command of two things that
are usually taught as if they were separate: how malware is built, and how it is analyzed. They are
the same subject seen from two ends. You cannot properly take a sample apart if you have never
written the primitive it relies on, and you cannot write a convincing primitive if you have never
watched one fall apart under a debugger.

So this post is not a catalogue of techniques. It is a walkthrough of the concepts the course
actually forced me to understand, written the way I wish someone had explained them to me before I
started. If a single idea runs through all of it, it is this: malware does not invent new powers. It
reuses the ones Windows already hands out, and the whole craft is about understanding those
mechanisms better than the defender does.

## Part 1. The ground floor: how Windows really works

### User mode, kernel mode, and the syscall

A modern CPU runs code at two privilege levels. In user mode you find ordinary programs: a browser,
a text editor, a piece of malware. Their access is deliberately limited. They cannot touch hardware
directly, and they cannot read another process's memory. In kernel mode you find the kernel itself,
which has full control of the machine.

A user program that wants to open a file, allocate memory or spawn a thread cannot just do it. It
has to ask the kernel. That request is a system call. Mechanically, the program places an operation
number and its arguments in registers, then executes the `syscall` instruction, which switches the
CPU into kernel mode and jumps to one fixed, guarded entry point. The kernel checks permissions,
does the work, and hands control back. There is exactly one supervised door into the kernel, and you
do not get to jump anywhere else. Understanding that single door is the key to half of the evasion
techniques later on.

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

- **Win32 API** is the documented, stable surface Microsoft gives to developers: `CreateFileW`,
  `VirtualAlloc`, `CreateProcessW`, exported by `kernel32.dll` and friends. For anything that
  ultimately needs the kernel, these are wrappers.
- **Native API** is the lowest user-mode layer, the `Nt*` and `Zw*` functions in `ntdll.dll`
  (`NtAllocateVirtualMemory`, `NtCreateThreadEx`, `NtProtectVirtualMemory`). It is largely
  undocumented, its signatures can change between Windows versions, and it carries its own types:
  `UNICODE_STRING`, `OBJECT_ATTRIBUTES`, and the `NTSTATUS` return code you check with
  `NT_SUCCESS()`.
- **The syscall boundary** itself. Every `Nt*` stub does almost nothing: it sets up registers and
  executes `syscall`.

The practical lesson is that the lower you call, the fewer intermediate layers a defender can sit in
and watch you. That is why so much of the course is a slow descent down this diagram.

### Virtual memory and why region type matters

Every process gets its own private virtual address space. The addresses a program uses are not
physical RAM addresses; Windows maps them, and can back a page with RAM, a page file, a mapped file
or an executable image, moving pages around without the program noticing. This is paging, and it is
why a process can reserve far more memory than the machine physically has.

What turned out to be essential, and what I had underestimated, is that Windows classifies every
memory region by *type*, and that type is itself a signal:

| Region type | Created by | What it means |
|-------------|-----------|----------------|
| **Private** | `VirtualAlloc`, `VirtualAllocEx` | Empty memory backed by no file. Heap, stack, and also raw shellcode. |
| **Mapped** | `MapViewOfFile`, `NtMapViewOfSection` | Backed by a file or a section object. |
| **Image** | `NtMapViewOfSection(SEC_IMAGE)` | A PE file properly mapped from disk, the way a legitimate DLL is loaded. |

Here is why this matters. A memory scanner that finds executable code sitting in a *private* region
asks an obvious question: where did this executable code come from, if no file on disk corresponds to
it? Private, executable, and especially read-write-execute (RWX) memory is one of the loudest things
you can produce. A large part of advanced injection and sleep obfuscation exists for exactly one
reason, to make attacker code look like it lives in a legitimate *image* region instead of a naked
private one.

### The PE format

The Portable Executable is the format of every `.exe` and `.dll` on Windows, and you cannot do either
development or analysis without reading it fluently. The two mental models I had to internalize:

- **File offset vs RVA.** A file offset is the distance in bytes from the start of the file on disk.
  A Relative Virtual Address is the distance from the base of the image *once it is loaded in
  memory*. The headers are full of RVAs: the entry point, the import and export tables, the resource
  tree, exception data, thread-local storage. Translating between the two is the single most common
  operation when you parse a PE by hand.
- **Headers and sections.** The DOS header, the NT headers and the section headers describe the
  layout; the sections carry the content, each with a default memory protection:

| Section | Typical protection | Holds |
|---------|-------------------|-------|
| `.text` | execute + read | the code |
| `.rdata` | read only | constants, import names |
| `.data` | read + write | writable globals |
| `.reloc` | read only | relocation fixups |

A release binary whose section is marked execute-read-write is already suspicious, because benign
compilers rarely produce that. Learning to parse these headers by hand is what makes techniques like
reflective loading, manual mapping and process hollowing comprehensible rather than magical, and it
is the same skill you use when you reverse an unknown sample.

## Part 2. Making a payload run, and hiding it at rest

Before any injection, the course teaches how a payload executes in your own process and how to keep
it from being obvious on disk.

Execution comes down to three steps: get memory, put the code there, and transfer execution to it.
The naive path is `VirtualAlloc` to get RWX memory, `memcpy` the shellcode in, and `CreateThread`
on it. It works, and it gets caught instantly, which is precisely why the course uses it as a
starting point to then dismantle. Execution itself can be triggered in many quieter ways than a new
thread: callback functions that Windows invokes for you, fibers, APC queues, and so on.

Hiding the payload at rest is its own discipline:

- **Encryption and encoding.** XOR is the entry point, self-inverse and trivial to implement, but a
  short or repeating key falls to known-plaintext analysis, and the real weakness is almost always
  that the key sits in the binary right next to the payload. The lesson is less about the cipher and
  more about key handling: build the key at runtime, fragment it, or derive it from a system value.
  Stronger options like RC4 (via the undocumented `SystemFunction032`) and AES follow.
- **String hashing.** Clear strings like `"VirtualAlloc"` or `"cmd.exe"` are free signatures sitting
  in `.rdata`. Replacing each with a numeric hash (djb2, FNV-1a, Jenkins and others) means the binary
  never contains the readable name at all; you resolve the function at runtime by hashing the exports
  and comparing.
- **IAT hiding and API hashing.** The import table is a map of everything your binary intends to
  call, which tells an analyst your capabilities before you execute a single instruction. Resolving
  APIs dynamically, with hashed names and a custom `GetProcAddress`, keeps that map empty.

## Part 3. Process injection and process creation

Injection is running your code inside *another* process, usually to borrow its legitimacy. The
course covers a long list, but they organize cleanly once you see what each one varies:

- **Classic injection** allocates memory in the target, writes the payload, and starts it with a
  remote thread or a queued APC.
- **Mapping injection** uses section objects instead of `WriteProcessMemory`, which changes the
  memory region type and the telemetry it produces.
- **Thread hijacking** never creates a thread at all; it suspends an existing one, repoints its
  instruction pointer at the payload, and resumes it.
- **Function and module stomping** overwrite code that already lives in a legitimate image region, so
  the payload executes from memory that does not look private.

A related family rewrites how a process is *born* so it lies about what it is: process hollowing
(start a legitimate process suspended, replace its image), herpaderping and ghosting (manipulate the
file on disk between creation and execution so the image backing the process no longer matches what
runs), PPID spoofing (make a process appear to be a child of something trustworthy), and command-line
argument spoofing. Each one is an exercise in understanding, very precisely, the order in which
Windows creates a process and where the gaps are.

## Part 4. The real adversary: AV and EDR

This is where the course stops being a bag of tricks and becomes a single, harder problem. The most
important sentence in the whole certification, for me, is that no isolated technique is enough to get
past a modern EDR. An EDR is not a signature scanner. It is a stack of independent detection
mechanisms running across two layers, a user-mode DLL injected into your process and a kernel-mode
driver, and you have to satisfy all of them at once.

The six mechanisms worth knowing by heart:

| Mechanism | How it observes you |
|-----------|---------------------|
| Signatures | static patterns, on disk and in memory |
| Userland hooking | an inline `jmp` patched over the first bytes of `ntdll` `Nt*` functions |
| ETW | kernel-native event tracing: process and thread creation, image loads, .NET activity |
| AMSI | scans scripts and .NET assemblies in memory before they execute |
| Memory scanning | hunts RWX pages, hook trampolines, suspicious stacks after execution |
| Kernel callbacks and minifilters | the driver is notified of process, image and registry events from the kernel |

### Userland hooking, and getting under it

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
- **Direct syscalls via Hell's Gate.** Instead of calling the hooked function, you read the function's
  own bytes, extract the syscall number (the two bytes after the `B8` opcode), and execute your own
  `syscall` instruction. If the start of the function is hooked, Hell's Gate walks forward byte by
  byte until it finds the real `mov r10, rcx` / `mov eax, SSN` pattern past the hook, with guards so
  it does not run into the next function.
- **Indirect syscalls** go one step further and make the `syscall` appear to originate from inside
  `ntdll` rather than from your own code, which defeats detections that check where the instruction
  came from.

### AMSI and ETW

AMSI loads `amsi.dll` into script hosts and calls `AmsiOpenSession` then `AmsiScanBuffer` on each
command before it runs; a match blocks execution. Because it is pure static signature matching on
content, obfuscation already weakens it, and the course shows both byte-patching the scan function
and the cleaner patchless approach using hardware breakpoints. ETW is the kernel's own tracing
pipeline, and silencing it (again by patching, or patchlessly via hardware breakpoints on the
reporting function) blinds a major telemetry source.

The hardware-breakpoint techniques were my favorite part. A debug register can intercept a function
without modifying a single byte in memory, so there is no patched trampoline for a memory scanner to
find. You trade a loud artifact for a silent one, which is most of the art.

### Sleep obfuscation

Even a perfect loader has a weakness: while the payload sits idle between tasks, it is still in
memory, readable, waiting to be scanned. Sleep obfuscation encrypts the payload *during* its own
sleep so no readable signature is ever exposed at rest. The cycle:

| Step | Action |
|------|--------|
| 1 | the payload finishes its task and enters sleep |
| 2 | it is encrypted in place (often RC4 via `SystemFunction032`) |
| 3 | its memory protection drops to read-only or read-write |
| 4 | it stays encrypted for the duration of the sleep |
| 5 | protection is restored to executable |
| 6 | it is decrypted and execution resumes |

Since the sleeping code cannot run its own encryption, the orchestration is driven from outside, by
ROP chains or queued APCs. Ekko, Zilean and Foliage are the named variants, and the more advanced
ones add stack spoofing so a scanner inspecting thread stacks sees a believable call chain instead of
the attacker's frames.

### The lesson that ties it together

Unhook `ntdll` and you have done nothing about ETW. Silence ETW and memory scanning still finds your
RWX shellcode mid-sleep. Get the loader through cleanly and the C2 payload can still betray you with a
recognizable named pipe or a noisy command. Evasion is a budget you spend across every layer at once,
and that systemic view is the thing the certification taught me that no single blog post about a
single bypass ever did.

## Part 5. Credential access and post-exploitation

The course does not stop at execution. A solid block covers credential access, which forces you to
understand how Windows actually stores and brokers secrets: how `winlogon` passes credentials to
LSASS, how LSASS validates them against the SAM or via Kerberos, and where the sensitive material
ends up in memory. From there the techniques follow: dumping LSASS through handle duplication, through
`RtlReportSilentProcessExit`, through the seclogon race condition, bypassing PPL protection, and
reading the SAM both from disk and remotely. Alongside it there is keylogging, screenshot capture,
and executing .NET assemblies and Beacon Object Files in memory. Every one of these is only
understandable once you know the underlying Windows subsystem it abuses, which is the whole point.

## Part 6. The analysis side

I insisted on treating analysis as part of the same study, not an afterthought. Everything above has
a mirror image. Parsing PE headers by hand is the same skill whether you are building a reflective
loader or triaging an unknown binary. Knowing that private RWX memory is suspicious is what you build
a hunt around. Recognizing the Hell's Gate byte pattern, an encrypted `.rdata` blob, an empty import
table resolved by hashing, a process whose on-disk image no longer matches its memory: these are
exactly the artifacts you learn to produce, and therefore exactly the artifacts you learn to spot.
Building the technique is the fastest way I know to understand its traces.

## What mastery actually means here

The real value of the certification was not the two hundred named techniques. It was the substrate
underneath them. Once you genuinely understand the API layers, virtual memory and region types, the
PE format, and the architecture of the defender, a new technique stops being something to memorize
and becomes a recombination you can reason about from first principles, and often reconstruct on your
own. That is the difference between running tools and understanding the field, and it is the whole
reason I did this.

Next on my bench: going deeper on the kernel side, and reversing real samples to see these concepts
in the wild rather than only in a lab.

## References

- [Maldev Academy](https://maldevacademy.com/)
- Hell's Gate, Ekko sleep obfuscation and the hardware-breakpoint bypasses are based on public
  research covered throughout the course modules.
