# Autonomous Defense Matrix

Dry-run security automation lab that connects simulated adversary telemetry to
ETL parsing, SOAR playbook matching, and incident-report generation.

## Purpose

This project is the Level 9 bridge in the NiteOpsTech / NanoMesh roadmap. It
does not attack real systems and it does not execute firewall or Docker
containment commands. Instead, it proves the defensive workflow safely:

```text
simulated firewall telemetry
-> security log ETL
-> incident classification
-> SOAR playbook matching
-> dry-run containment commands
-> JSON incident report
```

## Why It Exists

NanoMesh is intended to become a low-level defensive telemetry project. Before
building kernel/eBPF telemetry, this matrix validates the higher-level response
loop with deterministic sample data.

## Current Capabilities

- Generates a repeatable firewall telemetry sample.
- Parses `ALERT_DROP` events into structured incident payloads.
- Detects likely reverse-shell/C2 egress on port `4444`.
- Detects likely SSH lateral movement on port `22`.
- Matches incidents to SOAR-style playbooks.
- Renders containment commands in dry-run mode only.
- Writes `matrix_incident_report.json` for review.

## Run

From this repository:

```bash
python master_defense_coordinator.py
```

On Windows terminals that do not default to UTF-8:

```powershell
$env:PYTHONIOENCODING='utf-8'
python master_defense_coordinator.py
```

## Expected Output

The run should evaluate two incidents:

- `REVERSE_SHELL_CONTAINMENT`
- `LATERAL_MOVEMENT_MITIGATION`

The generated report includes:

- incident IDs
- severity
- indicators
- matched playbook
- analyst summary
- dry-run containment commands

## Safety Boundary

This project is intentionally defensive and lab-only.

- No real exploitation.
- No live scanning.
- No firewall changes are applied.
- No containers are paused.
- All containment commands are rendered as dry-run evidence.

## Roadmap

1. Add unit tests for playbook matching and command rendering.
2. Replace static sample logs with exported telemetry from the earlier ETL repos.
3. Add optional local AI analysis using the Ollama bridge.
4. Create a Markdown incident report for portfolio review.
5. Move to NanoMesh Phase 1: eBPF socket lifecycle telemetry.
