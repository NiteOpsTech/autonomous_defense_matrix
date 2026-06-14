import unittest

import master_defense_coordinator as matrix


class TestMasterDefenseCoordinator(unittest.TestCase):
    def test_reverse_shell_playbook_match(self):
        playbooks = {
            "REVERSE_SHELL_CONTAINMENT": {
                "trigger_condition": {"targeted_port": 4444}
            }
        }
        incident = {"indicators": {"targeted_port": 4444}}

        name, playbook = matrix.match_playbook(incident, playbooks)

        self.assertEqual(name, "REVERSE_SHELL_CONTAINMENT")
        self.assertIsNotNone(playbook)

    def test_render_action_uses_destination_indicator(self):
        action = {
            "step": 1,
            "action": "NETWORK_ISOLATION",
            "target": "destination_ip",
            "command_template": "sudo iptables -A OUTPUT -d {target_value} -j DROP",
        }
        incident = {
            "indicators": {
                "source_ip": "10.10.30.51",
                "destination_ip": "185.220.101.5",
                "targeted_port": 4444,
            }
        }

        rendered = matrix.render_action(action, incident)

        self.assertEqual(rendered["target_value"], "185.220.101.5")
        self.assertIn("185.220.101.5", rendered["dry_run_command"])

    def test_build_report_keeps_dry_run_actions(self):
        incidents = [
            {
                "incident_id": "INC-TEST-001",
                "severity_level": "HIGH",
                "indicators": {
                    "source_ip": "10.10.10.15",
                    "destination_ip": "10.10.20.5",
                    "targeted_port": 22,
                },
            }
        ]
        playbooks = {
            "LATERAL_MOVEMENT_MITIGATION": {
                "incident_type": "High-Priority Internal SSH Pivot Attempt",
                "trigger_condition": {"targeted_port": 22},
                "requires_ai_analysis": False,
                "remediation_actions": [
                    {
                        "step": 1,
                        "action": "HOST_BLOCK",
                        "target": "source_ip",
                        "command_template": "sudo iptables -A INPUT -s {target_value} -j DROP",
                    }
                ],
            }
        }

        report = matrix.build_report(incidents, playbooks)

        self.assertEqual(report["mode"], "dry-run")
        self.assertEqual(report["incidents_evaluated"], 1)
        self.assertEqual(
            report["incidents"][0]["matched_playbook"],
            "LATERAL_MOVEMENT_MITIGATION",
        )
        self.assertEqual(len(report["incidents"][0]["dry_run_actions"]), 1)


if __name__ == "__main__":
    unittest.main()
