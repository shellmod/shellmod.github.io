---
title: "A DFIR mindmap worth keeping on the wall"
date: 2026-12-18
draft: false
description: "A DFIR mindmap by Ludovic Coulon (@LasCC) that I keep close for incident response: the artifacts, tools and analysis paths of digital forensics on one page, and how I actually use it on the blue side."
summary: "Sharing a DFIR mindmap built by Ludovic Coulon that maps the whole forensics and incident response workflow on a single page. Why a map like this helps during an investigation, and how I use it in my day-to-day blue-team work."
tags: ["dfir", "forensics", "incident-response", "blue-team", "soc"]
categories: ["DFIR"]
series: []
---

{{< alert icon="circle-info" >}}
The mindmap below was created by **Ludovic Coulon** ([@LasCC](https://github.com/LasCC)) and published on
[mindmap.ludovic-coulon.com](https://mindmap.ludovic-coulon.com/). All credit for it goes to him. I am
only sharing it because it is one of the most useful DFIR references I keep at hand.
{{< /alert >}}

Digital forensics and incident response is a wide field. On a single investigation you can move from
memory to disk, from Windows event logs to browser artifacts, from a timeline to a registry hive,
each with its own tools and its own gotchas. When you are deep in an incident at two in the morning,
the hard part is rarely the analysis itself. It is remembering every place worth looking before you
call something clean.

That is exactly what a good mindmap solves. It does not do the work for you, but it keeps the whole
map of the territory in front of you so nothing gets skipped. The one below, by Ludovic Coulon, is the
one I come back to the most.

## The mindmap

{{< figure
  src="featured.svg"
  alt="DFIR mindmap by Ludovic Coulon covering digital forensics and incident response artifacts, tools and analysis paths"
  caption="DFIR mindmap by Ludovic Coulon (@LasCC). Source: mindmap.ludovic-coulon.com"
  >}}

It is dense on purpose. Open it full size and you can follow each branch of the forensics and incident
response process, from the evidence sources down to the specific artifacts and the tooling you reach
for at each step. For the original and his other maps, including the Android and iOS FOR585 ones, go
straight to the source: [mindmap.ludovic-coulon.com](https://mindmap.ludovic-coulon.com/).

## How I actually use it

I do not read it top to bottom. I use it as a checklist and a memory aid in three ways.

- **Scoping an investigation.** At the start of a case it reminds me of every evidence source in play,
  so I decide what to collect before volatile data disappears, not after.
- **Not missing an artifact.** Mid-analysis, when I think I am done with a host, I scan the relevant
  branch to confirm I have not skipped something obvious: a prefetch entry, a shimcache, a browser
  profile, a scheduled task.
- **Onboarding and handover.** It is a fast way to show a junior analyst the shape of the field, and a
  clean reference to point to when I hand a case off.

A map is only as good as the understanding behind it, and this one assumes you already know what each
node means. But once you do, having the whole landscape on one page is the difference between a hunt
that follows a plan and one that relies on remembering everything under pressure.

## Credit

The mindmap is the work of Ludovic Coulon ([@LasCC](https://github.com/LasCC)). Please go to
[mindmap.ludovic-coulon.com](https://mindmap.ludovic-coulon.com/) for the original, and follow his work
if you find it useful.
