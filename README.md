<div align="center">

# Windows Kernel Attack Graph

**A conditional attack-graph model of BYOVD-based kernel compromise and EDR evasion on Windows**

Chapter 4 · Thesis companion code

![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![NetworkX](https://img.shields.io/badge/graph-NetworkX-4B8BBE)
![Visualization](https://img.shields.io/badge/visualization-vis--network-2563EB)
![Neo4j](https://img.shields.io/badge/Neo4j-optional-018BFF?logo=neo4j&logoColor=white)
![Tests](https://img.shields.io/badge/tests-8%20passing-16A34A)
![Lab status](https://img.shields.io/badge/lab-NOT__EXECUTED-B45309)

</div>

<div align="center">

[Abstract](#abstract) · [Highlights](#highlights) · [How it works](#how-it-works) · [Modelling](#modelling-approach) · [Paths](#representative-paths) · [Getting started](#getting-started) · [Validation](#validation) · [Limitations](#limitations-and-next-steps)

</div>

---

## Abstract

This repository contains the model, analysis scripts and interactive visualization used in Chapter 4 of the thesis. The model describes how an external attacker may progress from initial access to kernel-level capabilities on Windows, mainly through *Bring Your Own Vulnerable Driver* (BYOVD) techniques, and how that progression is stopped by defensive controls (DSE, WDAC blocklist, IOMMU, HVCI, PatchGuard, EDR behavioural detection).

The graph is **conceptual and conditional**. It encodes *which transitions are possible under which assumptions*. It is not a record of measured attacks. Edge weights are heuristic and no path has been executed in a laboratory. The repository contains no exploit code.

## Highlights

| | |
|---|---|
| **50 nodes · 96 edges** | 47 original nodes plus three added by the corrections (`N0_ADMIN`, `N0_SYSTEM`, `B_DSE`) |
| **4 objectives** | `G1` EDR blinded · `G2` credential theft · `G3` persistence · `G4` impact |
| **10 representative paths** | Evaluated, costed and classified (goal reached, blocked, hypothetical, unresolved) |
| **State-aware shortest path** | Dijkstra over *(node, privilege, capabilities, conditions)* instead of bare node IDs |
| **Self-contained visualization** | One offline HTML file with path highlighting and 4K PNG export |

## How it works

<div align="center">

![Pipeline: build, analyse, render](docs/pipeline.svg)

</div>

The graph is organised in five stages, drawn as horizontal bands in the visualization:

| Stage | Content | Examples |
|:--:|---|---|
| 0 | Initial access | Phishing, public-facing exploit, stolen credentials, supply chain |
| 1 | Privilege and kernel access | Token escalation, BYOVD drivers, bootkit, DMA, DSE / WDAC / IOMMU controls |
| 2 | Kernel capabilities and controls | `N2` kernel access, HVCI, PatchGuard |
| 3 | Consolidation and evasion | DKOM, ETW patching, callback removal, PPL bypass, persistence, credential dump |
| 4 | Objectives | `G1`–`G4` |

Node kinds are colour-coded: entry (purple), state (blue), admission check (amber), terminal block (red), objective (green).

### Glossary

| Term | Meaning |
|---|---|
| **BYOVD** | *Bring Your Own Vulnerable Driver*: loading a legitimately signed but vulnerable driver to gain kernel primitives |
| **DSE** | Driver Signature Enforcement |
| **WDAC** | Windows Defender Application Control (here, its vulnerable-driver blocklist) |
| **IOMMU** | Hardware memory protection against DMA attacks |
| **HVCI** | Hypervisor-protected Code Integrity |
| **PatchGuard** | Kernel Patch Protection |
| **DKOM** | Direct Kernel Object Manipulation |
| **ETW** | Event Tracing for Windows |
| **PPL** | Protected Process Light |
| **EDR** | Endpoint Detection and Response |

## Modelling approach

The original graph treated privilege and kernel access too loosely: a failed control could still lead to success, and SYSTEM was equivalent to kernel execution. The corrections keep every original node ID and weight but make the following transitions explicit.

| Issue in the original graph | Correction |
|---|---|
| Standard user, administrator and SYSTEM shared one foothold | `N0` stays the standard user; `N0_ADMIN` and `N0_SYSTEM` are added. Initial elevated access is a declared assumption. |
| Token escalation returned to the same state | It now ends in `N0_SYSTEM`. |
| PrintNightmare directly implied kernel access | It returns SYSTEM; a driver step is required afterwards. |
| A driver primitive implied universal kernel execution | `N2` stays, but the acquired capabilities (`kernel_read`, `kernel_write`, `process_termination`, `kernel_execution`) travel with the path and are checked by later techniques. |
| A failed control could lead to success | Blocking controls are terminal. `F_DSE` becomes an admission check and `B_DSE` the terminal rejection. |
| A preloaded OEM component went through a new-driver-load check | `N1i` skips DSE and requires component availability, device access and a supported primitive. |
| Plain shortest paths crossed incompatible branches | Dijkstra runs over feasible states, while displayed paths still use the original node IDs. |

The full edge-level comparison is in [`docs/changes_from_original.json`](docs/changes_from_original.json). The source diffs against the original scripts are in [`docs/source-diffs/`](docs/source-diffs).

### Edge weights

Weights follow the legacy convention `W = 10 − score`, where the input score is a CVSS value or an estimate documented on the node. **They are heuristic.** They are not time, probability or monetary cost. Input scores inherited from the original material still need source verification before they are cited as thesis claims.

## Representative paths

| Path | Subject | Cost | Model outcome |
|:--:|---|---:|---|
| 1 | Phishing → Dell BYOVD → ETW patch | 8.9 | Conditional goal reached |
| 2 | Public-facing exploit → Gigabyte BYOVD → EDR termination | 5.7 | Conditional goal reached |
| 3 | Stolen credentials → pre-existing OEM component → ETW patch | 9.7 | Unresolved component specification |
| 4 | Secure Boot bootkit → persistence | 11.3 | Hypothetical goal reached |
| 5 | MSI BYOVD → SSDT hooking → PatchGuard | 10.1 | Conditional block |
| 6 | Physical DMA → IOMMU | 8.2 | Conditional block (outside the VM laboratory) |
| 7 | Known BYOVD → enforced WDAC policy | 7.0 | Conditional block |
| 8 | Token escalation → MSI BYOVD → callback removal | 12.8 | Conditional goal reached |
| 9 | Supply chain → PrintNightmare → driver → credentials → impact | 15.2 | Conditional goal reached |
| 10 | ETW path followed by impact | 9.9 | Conditional goal reached |

The cheapest feasible path to each objective (hypothetical branches excluded when an in-scope path exists):

| Objective | Cost | Path |
|---|---:|---|
| G1 · EDR blinded | 5.1 | `S0 → A0b → N0_ADMIN → N1b → F_DSE → N2 → N3c → G1` |
| G2 · Credential theft | 5.7 | `S0 → A0b → N0_ADMIN → N1b → F_DSE → N2 → N3j → G2` |
| G3 · Persistence | 5.2 | `S0 → A0b → N0_ADMIN → N1m → N2 → N3h → G3` *(hypothetical: no in-scope path exists)* |
| G4 · Impact | 6.1 | `S0 → A0b → N0_ADMIN → N1b → F_DSE → N2 → N3c → G1 → G4` |

There are 1 468 feasible conditional simple paths from `S0` to `G1` and 2 044 to `G4`. These count paths in the conceptual graph. They are not attacks observed in a single Windows configuration.

> Every goal outcome holds only under the assumptions exported with that path. A driver that passes admission has not disabled DSE, SYSTEM is not kernel execution, and an ETW effect is not proof of complete EDR blindness.

## Getting started

**Requirements:** Python 3.10 or newer (developed and tested on 3.14). The three scripts run in order, as in the pipeline above.

```bash
python -m venv .venv && source .venv/bin/activate
python -m pip install -r requirements.txt

python build_full_graph.py     # build the graph  -> output/full_graph_data.json
python analyze_full.py         # evaluate paths   -> output/paths.json, analysis_report.json
python interactive_full.py     # render           -> output/attack_graph_full_interactive.html
```

Open `output/attack_graph_full_interactive.html` in a browser. It embeds all of its dependencies and works offline. The side panel lists the ten representative paths. Selecting one highlights it on the graph. The toolbar offers reset, a clean view for screenshots and a 4K PNG export.

### Optional: Neo4j

```bash
python -m pip install neo4j
export NEO4J_URI=neo4j://localhost:7687 NEO4J_USER=neo4j NEO4J_PASSWORD=...
python build_full_graph.py --neo4j
```

Nodes are written as `AttackNode`, edges as `ATTACKS`, and the minimum path to `G1` is marked with `BEST_PATH` relationships. Use a database dedicated to this graph, because node IDs are merged. This ingestion has not been tested against a live server.

## Repository layout

```
tesi/
├── build_full_graph.py     # nodes, edges, corrections, feasibility engine, Neo4j
├── analyze_full.py         # the ten paths, minimum paths, JSON reports
├── interactive_full.py     # vis-network rendering
├── templates/              # HTML, JS and CSS of the interactive page
├── test_model.py           # regression checks
├── requirements.txt
├── output/                 # generated: graph JSON, path reports, interactive HTML
└── docs/                   # comparison with the original scripts
```

## Validation

```bash
python test_model.py
```

Eight checks pass. They cover retained node IDs and paths, terminal controls, account privilege versus kernel capability, invalid inputs, expected path costs, JSON metadata, and agreement between the state-aware Dijkstra result and an exhaustive enumeration of feasible paths.

**Not validated:** browser canvas rendering, Neo4j ingestion on a live server and any real Windows execution. Laboratory status is `NOT_EXECUTED` for every path.

## Limitations and next steps

- Weights and scores are heuristic and partly inherited. They must be checked against sources before they appear as cited claims.
- `N1i` (pre-existing OEM component) is deliberately generic. Its actual component, version and primitive must be identified before PATH 3 can count as a laboratory case.
- Laboratory work is pending. Choose four paths that fit the available Windows setup, then record prerequisites, evidence and actual outcomes before writing the success and failure results.
- The defence discussion can rest on the controls modelled here, without claiming a practical defence implementation.

## Responsible use

This is academic research on defensive posture. The repository describes attack techniques at the level of a graph model and contains no payloads, driver binaries or exploit code. The CVEs and techniques it names are public, and the model is meant to reason about which controls interrupt them.
