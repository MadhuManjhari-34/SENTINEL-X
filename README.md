
# SENTINEL X — Autonomous Cyber Defense Lab

## Overview

A Python-based defensive cybersecurity research project
that analyses network events and identifies suspicious
behaviour using rule-based detection.

## Day 1: Network Anomaly Detection

### Implemented Features
- JSONL event ingestion
- TCP SYN request analysis
- SYN flood indicator detection
- Port scan indicator detection
- Automated JSON incident reports

### Detection Rules

| Rule | Threshold | Severity |
|---|---|---|
| SYN Flood | 5 SYN events in 10 seconds | HIGH |
| Port Scan | 5 unique ports in 30 seconds | MEDIUM |

## Technology Stack
- Python 3
- JSON / JSONL
- VS Code
- Git

## Test Results
- Events processed: 10
- Alerts generated: 2
- SYN flood indicator: Detected
- Port scan indicator: Detected

## Project Structure

- data/ — Synthetic network events
- src/ — Detection engine
- reports/ — Generated incident reports

## Note

This prototype uses synthetic traffic.
Its alerts are indicators, not confirmation of real attacks.

## Version
0.1.0 — Initial prototype

