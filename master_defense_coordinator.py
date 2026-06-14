"""Level 9 coordinator for the NiteOpsTech autonomous defense matrix.

This module is intentionally dry-run only. It stitches the current lab layers
together without changing host firewall rules, pausing containers, or touching
production services.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent
REPORT_PATH = Path(__file__).with_name("matrix_incident_report.json")
SAMPLE_LOG_PATH = Path(__file__).with_name("matrix_sample_firewall.log")

sys.path.insert(0, str(REPO_ROOT))

from log_etl_engine import run_security_log_etl  # noqa: E402


def write_sample_firewall_log(path: Path) -> None:
    """Create deterministic telemetry for the matrix demo."""
    path.write_text(
        "\n".join(
            [
                "May 30 20:37:55 core-fw-01 kernel: [ALLOW] IN=vlan10 OUT=wan SRC=10.10.10.15 DST=8.8.8.8 PROTO=UDP SPT=53001 DPT=53",
                "May 30 20:38:00 core-fw-01 kernel: [ALERT_DROP] IN=vlan30 OUT=wan SRC=10.10.30.51 DST=185.220.101.5 PROTO=TCP SPT=53218 DPT=4444",
                "May 30 20:38:05 core-fw-01 kernel: [ALERT_DROP] IN=vlan10 OUT=vlan20 SRC=10.10.10.15 DST=10.10.20.5 PROTO=TCP SPT=51110 DPT=22",
                "May 30 20:38:12 core-fw-01 kernel: [ALLOW] IN=vlan20 OUT=wan SRC=10.10.20.42 DST=142.250.190.46 PROTO=TCP SPT=443 DPT=443",
            ]
        )
        + "\n",
        encoding="utf-8",
    )


def load_playbooks(path: Path) -> dict:
    """Load SOAR playbook definitions."""
    return json.loads(path.read_text(encoding="utf-8"))["playbooks"]


def match_playbook(incident: dict, playbooks: dict) -> tuple[str | None, dict | None]:
    """Find the first playbook matching the incident target port."""
    target_port = incident["indicators"]["targeted_port"]
    for name, playbook in playbooks.items():
        if playbook["trigger_condition"].get("targeted_port") == target_port:
            return name, playbook
    return None, None


def render_action(action: dict, incident: dict) -> dict:
    """Render a containment command without executing it."""
    indicators = incident.get("indicators", {})
    target_key = action["target"]
    target_value = indicators.get(target_key, target_key)
    command = action["command_template"].format(target_value=target_value)
    return {
        "step": action["step"],
        "action": action["action"],
        "target": target_key,
        "target_value": target_value,
        "dry_run_command": command,
    }


def analyze_incident(incident: dict, playbook_name: str | None) -> str:
    """Return a local, deterministic analyst summary for the dry-run report."""
    indicators = incident["indicators"]
    if indicators["targeted_port"] == 4444:
        return (
            "Likely C2 or reverse-shell egress attempt. Prioritize blocking the "
            "external destination and preserving source-host evidence."
        )
    if indicators["targeted_port"] == 22:
        return (
            "Likely lateral movement or credential-spray attempt over SSH. "
            "Prioritize isolating the source host and reviewing auth logs."
        )
    if playbook_name:
        return "Mapped to a known playbook. Review rendered containment commands."
    return "No mapped playbook. Escalate for analyst review."


def build_report(incidents: list[dict], playbooks: dict) -> dict:
    """Build the Level 9 matrix report."""
    evaluated = []
    for incident in incidents:
        playbook_name, playbook = match_playbook(incident, playbooks)
        actions = []
        requires_ai = False
        incident_type = "Unmapped anomaly"

        if playbook:
            requires_ai = bool(playbook.get("requires_ai_analysis"))
            incident_type = playbook["incident_type"]
            actions = [
                render_action(action, incident)
                for action in playbook.get("remediation_actions", [])
            ]

        evaluated.append(
            {
                "incident_id": incident["incident_id"],
                "severity": incident["severity_level"],
                "incident_type": incident_type,
                "matched_playbook": playbook_name,
                "requires_ai_analysis": requires_ai,
                "analyst_summary": analyze_incident(incident, playbook_name),
                "indicators": incident["indicators"],
                "dry_run_actions": actions,
            }
        )

    return {
        "matrix_level": 9,
        "mode": "dry-run",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source_log": str(SAMPLE_LOG_PATH),
        "incidents_evaluated": len(evaluated),
        "incidents": evaluated,
        "next_level": "NanoMesh Phase 1: eBPF socket lifecycle telemetry",
    }


def main() -> int:
    print("[MATRIX] Level 9 autonomous defense matrix dry run starting.")
    write_sample_firewall_log(SAMPLE_LOG_PATH)

    print(f"[MATRIX] Sample telemetry written: {SAMPLE_LOG_PATH}")
    incidents = run_security_log_etl(str(SAMPLE_LOG_PATH))
    playbooks = load_playbooks(REPO_ROOT / "playbooks.json")
    report = build_report(incidents, playbooks)

    REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(f"[MATRIX] Incidents evaluated: {report['incidents_evaluated']}")
    for incident in report["incidents"]:
        print(
            "[MATRIX] "
            f"{incident['incident_id']} -> {incident['matched_playbook']} "
            f"({len(incident['dry_run_actions'])} dry-run actions)"
        )
    print(f"[MATRIX] Report written: {REPORT_PATH}")
    print("[MATRIX] Dry run complete. No system commands were executed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
