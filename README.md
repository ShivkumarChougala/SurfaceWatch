SurfaceWatch is not just a scanner.

It is a system built to answer one core question:

> **“What can an attacker see and interact with from the outside?”**

Instead of treating exposure as a static snapshot, SurfaceWatch is designed to observe, analyze, and track how a system appears from an attacker’s perspective.

## Problem it solves

Organizations often do not have a clear understanding of:

- what services are publicly accessible  
- what infrastructure is exposed unintentionally  
- how their attack surface is changing over time  
- which exposed services may introduce risk  

Traditional tools rely heavily on:
- port-based assumptions  
- periodic scans  
- static reports  

This creates gaps in visibility and often misses real-world exposure patterns.

Instead of assuming:
- port 80 = HTTP  
- port 443 = HTTPS  

SurfaceWatch verifies services by actually interacting with them and analyzing responses.

## Core Concept

SurfaceWatch is built on one key principle:

> **Exposure should be understood through interaction, not assumption.**

Every identified endpoint is:
- probed
- observed
- analyzed
- classified based on real evidence  

This allows more accurate and reliable identification of services.

## Vision

SurfaceWatch is being developed into a full attack surface intelligence platform with capabilities such as:

- continuous monitoring of external assets  
- detection of new exposed services  
- tracking changes in infrastructure  
- identification of sensitive or high-risk exposures  
- alerting on meaningful changes  
- API access for integration  
- dashboard for real-time visibility  

The long-term goal is to provide:

> **Continuous visibility into external exposure with actionable intelligence.**

## Design Principles

SurfaceWatch is built with the following principles:

- Evidence over assumptions  
- Modular architecture  
- Probe-driven intelligence  
- Structured and extensible data  
- Incremental development  
- Real-world attacker perspective  

## Usage

```bash
python -m surfacewatch.main scan target example.com
