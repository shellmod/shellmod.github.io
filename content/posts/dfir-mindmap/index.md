---
title: "My DFIR mindmap: the whole investigation on one page"
date: 2026-12-18
draft: false
description: "A DFIR mindmap I built to keep the full forensics and incident response workflow in view: evidence acquisition, memory and disk forensics, Windows artifacts, network and log analysis, timelines, malware triage and the tooling for each."
summary: "I built my own DFIR mindmap to keep the whole forensics and incident response workflow on one page. Here it is, with how I use it on the blue side so nothing gets skipped under pressure."
tags: ["dfir", "forensics", "incident-response", "blue-team", "soc"]
categories: ["DFIR"]
series: []
---

Digital forensics and incident response is a wide field. On a single case you move from memory to
disk, from Windows event logs to browser artifacts, from a raw timeline to a registry hive, each with
its own tools and its own traps. When you are deep in an incident at two in the morning, the hard part
is rarely the analysis itself. It is remembering every place worth looking before you call something
clean.

So I built my own mindmap, the one below, to keep the whole territory in front of me. It does not do
the work, it just makes sure nothing gets skipped.

## The mindmap

{{< figure
  src="featured.svg"
  alt="DFIR mindmap covering incident response, evidence acquisition, memory forensics, disk and filesystem, Windows artifacts, network forensics, log and SIEM analysis, timeline analysis, malware triage and tooling"
  caption="My DFIR reference mindmap. Open it full size to follow each branch."
  >}}

It is organized around ten branches, five on each side of the central node.

- **Incident Response** is the backbone: preparation, detection and triage, containment, eradication,
  recovery, lessons learned.
- **Evidence Acquisition** keeps order of volatility first, so nothing perishable is lost before it is
  captured.
- **Memory** and **Disk and Filesystem** forensics are the two deep-dive lanes: processes and injected
  code on one side, the MFT, journals and carved files on the other.
- **Windows Artifacts** is the one I lean on most in practice: event logs, registry, prefetch, amcache
  and shimcache, LNK and jump lists, SRUM.
- **Network Forensics** and **Log and SIEM Analysis** cover the view from the wire and from the
  telemetry.
- **Timeline Analysis** is where it all converges into a single story.
- **Malware Triage** and **Tooling** sit at the edges, because every branch eventually needs both.

## How I use it

I do not read it top to bottom. It works as a checklist and a memory aid:

- **Scoping a case.** At the start it reminds me of every evidence source in play, so I collect what
  matters before volatile data disappears.
- **Not missing an artifact.** When I think a host is done, I scan the relevant branch to confirm I did
  not skip something obvious.
- **Onboarding and handover.** It is a fast way to show a junior analyst the shape of the field, and a
  clean reference to point to when I pass a case off.

A map is only as good as the understanding behind it, and this one assumes you already know what each
node means. But once you do, having the whole landscape on one page is the difference between a hunt
that follows a plan and one that runs on remembering everything under pressure.

This is a living reference. I will keep adding branches as my own workflow grows.
