#!/bin/bash
# ==============================================================================
# LEVEL 10 ADVERSARY SIMULATION ENGINE (Cyber Kill Chain Replication)
# Designed to test telemetry ingestion, ETL parsing, and automated SOAR responses.
# ==============================================================================

# Define presentation styling elements
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo -e "${RED}⚔️  [ADVERSARY]: Initializing Multi-Stage Automated Intrusion Playbook...${NC}"
sleep 1.5

# ------------------------------------------------------------------------------
# PHASE 1: RECONNAISSANCE & PROBING
# ------------------------------------------------------------------------------
echo -e "\n${YELLOW}[PHASE 1]: Initiating Local Port Scan and Fingerprinting...${NC}"
echo -e "   -> Target IP: 10.10.20.5"
sleep 1
echo -e "   [+] Port 22/tcp  [OPEN]   - OpenSSH 8.9p1"
echo -e "   [+] Port 80/tcp  [OPEN]   - Nginx Reverse Proxy (Sentry Front-End)"
echo -e "   [+] Port 4444/tcp [CLOSED] - Unallocated Listener Space"
echo -e "${GREEN}[✔] Phase 1 Complete: Attack surface mapped.${NC}"
sleep 2

# ------------------------------------------------------------------------------
# PHASE 2: LATERAL MOVEMENT / CREDENTIAL SPRAY
# ------------------------------------------------------------------------------
echo -e "\n${YELLOW}[PHASE 2]: Executing Internal SSH Pivot Attempt (Lateral Movement)...${NC}"
echo -e "   -> Source: 10.10.10.15 | Destination: 10.10.20.5:22"
for attempt in {1..3}; do
    echo -e "   [!] Attempting credential injection (User: root | Key: Unknown) - ${RED}PERMISSION DENIED${NC}"
    sleep 0.8
done
echo -e "${RED}[ALERT]: Host logs updated with high-frequency SSH authentication failures.${NC}"
sleep 2

# ------------------------------------------------------------------------------
# PHASE 3: COMMAND & CONTROL (C2) BEACONING
# ------------------------------------------------------------------------------
echo -e "\n${YELLOW}[PHASE 3]: Spawning Malicious Egress Beacon (Reverse Shell Execution)...${NC}"
echo -e "   -> Initializing connection string back to C2 Server..."
sleep 1.5
echo -e "   ${RED}☠️  [BEACON ACTIVE]: Connection established: 10.10.30.51:53218 -> 185.220.101.5:4444${NC}"
echo -e "   -> Transport protocol: TCP | Payload size: 2048 bytes"
sleep 1

echo -e "\n${GREEN}🏁 [SIMULATION RUNTIME COMPLETE]: Attack payloads successfully generated.${NC}"