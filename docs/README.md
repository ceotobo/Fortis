# Coursework 2 — Fortis Enhancement Project

Fork of [kenobicjj/Fortis](https://github.com/kenobicjj/Fortis) by **ceotobo**.
This folder holds all project evidence. The application code stays in its
original folders (`core/`, `engine/`, `server/`, `desktop/`) so imports and
setup scripts keep working; enhancements live alongside it (see map below).

## Map to the brief

| Brief stage / deliverable | Where to find it |
|---|---|
| Stage 1 — Deployment & troubleshooting | [`01-deployment/`](01-deployment/) |
| Stage 2 — Knowledge validation | [`02-validation/`](02-validation/) + [`../eval/`](../eval/) |
| Stage 3 — Engineering enhancements | [`03-enhancements/`](03-enhancements/) |
| Technical report (report.pdf) | [`04-report/`](04-report/) — final PDF also at repo root |
| AI engineering reflection | [`05-ai-reflection/`](05-ai-reflection/) |
| Demonstration video | [`06-video/`](06-video/) |

## Repository layout

```
Fortis/
├── core/ engine/ server/ desktop/   # application (original structure)
├── eval/                            # evaluation harness (Stage 2)
│   ├── datasets/                    #   original question sets + gold answers
│   ├── harness/                     #   scripts that run and score Fortis
│   └── results/                     #   dated result files (CSV/JSON)
├── docs/                            # all coursework evidence
│   ├── 01-deployment/               #   deployment log + screenshots
│   ├── 02-validation/               #   methodology + results write-up
│   ├── 03-enhancements/             #   one decision record per enhancement
│   ├── 04-report/                   #   report source + figures
│   ├── 05-ai-reflection/            #   running AI-use log
│   └── 06-video/                    #   video link + script
└── .github/workflows/               # CI (added in Stage 3)
```

## Environment used

| Item | Value |
|---|---|
| OS | Windows 11 |
| CPU | Intel Core Ultra 7 265 |
| RAM | 64 GB (4800 MT/s) |
| GPU | NVIDIA GeForce RTX 5080, 16 GB VRAM (driver 616.92, CUDA 13.4) |
| Python | 3.12.10 |
| Shell | Windows PowerShell 5.1 |
