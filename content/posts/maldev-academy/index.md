---
title: "Maldev Academy, certified: the concepts that actually matter"
date: 2026-12-13
draft: false
description: "I finished Maldev Academy and got certified. A short synthesis of the key concepts, and why a SOC analyst should learn to build the thing they hunt."
summary: "Finished Maldev Academy and certified. The key concepts in one place: Windows internals, process injection, EDR evasion, and why knowing how the payload is built makes the detection sharper."
tags: ["malware-dev", "windows", "edr", "evasion", "purple-team"]
categories: ["Malware Development"]
series: []
---

{{< alert icon="triangle-exclamation" >}}
Educational content. Everything referenced here was built and tested in an isolated lab to
understand attacker techniques and improve detection. Nothing is meant to be used against systems
you are not authorized to test.
{{< /alert >}}

## Why a SOC analyst spends months writing malware

I just finished Maldev Academy and passed the certification. On paper that looks like a red-team
move for someone who spends his days on the blue side. In practice it was the most defensive thing
I did all year.

It is hard to write a good detection for a technique you have never built. Reading "process
injection, T1055" in a MITRE matrix does not tell you where the technique is loud and where it is
silent. Building it does. Every module in this course ended, for me, with the same question: what
does this leave behind that I can hunt? That is the purple loop, and it is the reason I took the
course at all.

{{< mermaid >}}
graph LR
  A[Build the technique<br/>red] --> B[Observe the telemetry<br/>blue]
  B --> C[Write / tune the detection]
  C --> D[Re-test against it]
  D --> A
{{< /mermaid >}}

What follows is a short map of what the course covers and the handful of ideas I keep coming back
to.

## The foundation: Windows gives attackers their primitives

Before any evasion, you need Windows internals, because malware does not invent capabilities. It
abuses the ones Windows already exposes. The model that everything else hangs on is the layering of
the API surface:

- **Win32 API** (`CreateFileW`, `VirtualAlloc`, `CreateProcessW`) is the documented, stable layer in
  `kernel32.dll` and friends. For anything touching the kernel, these are just wrappers.
- **Native API** (`NtAllocateVirtualMemory`, `NtCreateThreadEx`, and so on) is the lowest user-mode
  layer, exported by `ntdll.dll`. It is largely undocumented and comes with its own types
  (`UNICODE_STRING`, `OBJECT_ATTRIBUTES`, `NTSTATUS`).
- **The syscall boundary** is where every `Nt*` stub ends up: a `syscall` instruction that moves the
  CPU into kernel mode through a single, guarded gate.

The practical consequence is simple. The deeper you call, the fewer places a defender has to watch
you, and that idea drives most of the evasion techniques further down.

## Offensive building blocks

The bulk of the course is a catalogue of techniques. Grouped, they are much easier to hold in your
head than their 200-odd individual names:

| Family | What it is | A few techniques from the course |
|--------|------------|----------------------------------|
| Payload execution | Getting shellcode to run in your own process | Fibers, callbacks, APC, thread hijacking |
| Process injection | Running code in *another* process | DLL / shellcode injection, mapping injection, APC, thread hijacking, function stomping |
| Process creation tricks | Spawning a process that lies about itself | Process hollowing, herpaderping, ghosting, PPID spoofing, argument spoofing |
| Payload obfuscation | Hiding the payload at rest | Encryption, IPv4/IPv6-fuscation, entropy reduction, staging (web / registry) |
| Sleep obfuscation | Hiding the payload while it waits | Ekko, Zilean, Foliage, stack spoofing |

Most of this is not interesting on its own anymore. A raw `VirtualAllocEx`, `WriteProcessMemory`,
`CreateRemoteThread` chain gets flagged instantly. What makes the course worth the time is the next
part: why these get caught, and what it takes to not get caught.

## The real game: the EDR

If I had to keep one lesson from the whole certification, it would be this: no single technique is
enough to bypass a modern EDR.

An EDR is not a signature scanner. It is a stack of independent detection mechanisms running across
two layers, a user-mode DLL and a kernel driver, and you have to answer all of them at the same
time:

| Detection mechanism | How it watches | Common counter from the course |
|---------------------|----------------|-------------------------------|
| Signatures | Static patterns on disk or in memory | Encryption, obfuscation, entropy reduction |
| Userland hooking | Inline `jmp` patched into `ntdll` `Nt*` stubs | NTDLL unhooking, Hell's Gate / HellsHall, indirect syscalls |
| ETW | Kernel-native event tracing (processes, images, .NET) | Patchless ETW bypass via hardware breakpoints, provider patching |
| AMSI | Scans scripts and .NET assemblies before execution | Byte patching, patchless bypass via HBPs |
| Memory scanning | Post-exec hunt for RWX pages, trampolines, dirty stacks | Sleep obfuscation, module stomping, stack spoofing |
| Kernel callbacks / minifilters | Driver notified on process, image and registry events | Block DLL policy, BYOVD, running quieter |

Unhook `ntdll` and you have done nothing about ETW. Kill ETW and memory scanning still finds your
RWX shellcode mid-sleep. Get the loader through clean and the C2 payload can still betray you with a
recognizable named pipe or a noisy post-exploitation command. You end up spending an evasion budget
across every layer at once, which is why mature environments are genuinely hard to beat, and why "I
used a FUD loader" does not mean much.

The techniques I liked most were the hardware-breakpoint ones: patchless AMSI and ETW bypasses, and
threadless injection that leaves no modified byte in memory for a scanner to find. They trade a loud
artifact for a quiet one, which is most of the job.

## Post-exploitation, briefly

The course does not stop at execution. There is a solid block on credential access: LSASS dumping
via handle duplication, `RtlReportSilentProcessExit`, the seclogon race, PPL bypasses, dumping SAM
from disk and remotely, plus keylogging, screenshots and a tour of C2 (Havoc, executing .NET
assemblies, Beacon Object Files). Each of these has a loud, well-known detection, and seeing them
built is what makes those detections make sense.

## What I take away

- Depth beats tricks. The value is not a bag of 200 techniques, it is understanding the Windows
  substrate well enough that a new technique becomes a recombination you can reason about.
- Detection is the mirror image of evasion. Every bypass in the course maps to a telemetry source I
  watch at work: the allocate-RW, write, flip-to-RX pattern, a DLL loaded from an odd path,
  PowerShell running without `powershell.exe`. I can hunt these now because I built the thing that
  produces them.
- Custom tooling is not automatically stealthy. The course is blunt about this, and it is right.
  Behavior, reputation, memory inspection and policy catch you regardless of language or packer.

If you work on the blue side and you have ever shipped a detection you could not fully justify,
learning to build the attack is the fastest way to earn that justification. Knowing both sides is
what makes each one sharper, which has been the point of this blog from the start.

## References

- [Maldev Academy](https://maldevacademy.com/)
- Hell's Gate / HellsHall, Ekko sleep obfuscation and the hardware-breakpoint bypasses are based on
  public research mirrored throughout the course modules.
