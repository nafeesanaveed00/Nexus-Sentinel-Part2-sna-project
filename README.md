# NEXUS SENTINEL — Zero Trust Security & Intelligent Network Operations Platform

**Part 2** of the SNA semester project. It is built on **[NEXUS AD MANAGER (Part 1)](https://github.com/husnain-831/Nexus-AD-Manager)**: all Part 1 features (Samba AD user/group/OU/computer management, password policy, GPOs, Zero Trust MFA/devices/policies, Cisco lab) are kept and run inside the new console. The Part 1 repository was only read and was never modified.

Original requirements: [`docs/PART2_REQUIREMENTS.md`](docs/PART2_REQUIREMENTS.md) · Presentation: [`docs/presentation/`](docs/presentation/) (PowerPoint + PDF)

## Stack
| Layer | Technology |
|---|---|
| UI | React 18, TypeScript, Vite, Tailwind CSS (custom dark theme), Recharts, Lucide |
| API | Python 3.12, FastAPI, SQLAlchemy, SQLite, ldap3, PyJWT, Fernet, fpdf2 |
| Platform | Ubuntu VM on VMware Workstation · Samba AD DC · Cisco Packet Tracer lab |

## Features (Part 2)
| # | Feature | Where | Real or simulated |
|---|---|---|---|
| 1 | SOC dashboard: threat level, security score, 24 h activity, live stream | `/` | Real data, with a toggle to include simulated data |
| 2 | Suspicious-login detection (new source IP, off-hours, success after failures) | Threat Detection | **Real**: runs on every console sign-in |
| 3 | Brute-force and password-spray detection with temporary account lockout | Threat Detection | **Real** lockout enforcement |
| 4 | Zero Trust access management (Part 1 engine, MFA, device trust) | Zero Trust section | Real |
| 4b | Console operator MFA (TOTP, replay-protected), enrolled on Roles & Operators | Login | Real |
| 5 | RBAC: 5 roles, server-side checks on **every** write API (Part 1 routes included) | Roles & Operators | Real |
| 6 | Security event monitoring (SIEM-style normalised stream, filters, CSV) | Security Events | Real + labelled simulated |
| 7 | Endpoint security (Linux agent: firewall, AV, LUKS, patches, SSH, ports) | Endpoint Security | **Real** via `scripts/endpoint-agent.sh` |
| 8 | Network device monitoring (ICMP/TCP probes every 60 s, latency history) | Device Monitoring | **Live** for VMware hosts; Packet Tracer devices are **modelled** |
| 9 | Animated interactive topology (packet flow, VLAN focus, ACL-deny replay) | Network Topology | Mixed, each node labelled |
| 10 | VLAN and ACL visualisation (inter-VLAN matrix from the R1 ACLs) | Network Topology | From the Part 1 config |
| 11 | Incident management (board, timeline, notes, playbooks) | Incidents | Real |
| 12 | Controlled automated response: propose → approve → execute → rollback | Response Center | Real; Cisco ACLs are **generated, never pushed** |
| 13 | Vulnerability assessment (config audit + private-range port scan) | Vulnerabilities | Real |
| 14 | Compliance monitoring (17 controls → CIS v8 / NIST CSF 2.0, trend) | Compliance | Real; simulated data is excluded |
| 15 | AD health (DNS, 389/636/88/53/445, RootDSE, locked accounts, GPOs) | AD Health | Real against the configured DC |
| 16 | Backup and recovery (online SQLite backup, SHA-256, integrity check, safety copy) | Backup & Recovery | Real |
| 17 | PDF and CSV reports (executive + 8 report types) | Reports | Real; every row is tagged REAL/SIMULATED |
| + | Attack Simulation Lab (6 MITRE-mapped scenarios, one-click clear) | Simulation Lab | **Simulated**, violet tag |

### Honesty about simulated data
* All generated data is stored with `is_simulated = true`. It shows a violet **SIMULATED** badge, can be filtered out ("Live only"), is excluded from compliance, and is footnoted in PDFs.
* Simulated attacker IPs come from RFC 5737 documentation ranges (`203.0.113.0/24`, `198.51.100.0/24`).
* Response actions on simulated incidents are **dry runs**. They never lock or disable real accounts.
* The Packet Tracer lab is not bridged to the VM, so its devices are a model and are labelled that way.

### Response guard rails
Every action needs approval (`response:approve`). Auto-execution is **off by default**, and only time-boxed IP blocks can run automatically. Loopback is never blocked. Operators cannot disable themselves or the last Enterprise Administrator. An optional two-person rule is available.

## Roles
| Role | Can |
|---|---|
| Enterprise Administrator | everything |
| Security Manager | SOC, approve responses, vulns, compliance, Zero Trust, simulation |
| Security Analyst | triage, incidents, propose responses, scans, simulation |
| Network Operator | network monitoring targets, propose containment |
| Auditor | read-only |

## Install & run on Ubuntu
**Everyday use:** double-click the **NEXUS SENTINEL** icon on the desktop (or find it in the app menu). It runs `scripts/open-sentinel.sh`, which starts the app if needed and opens http://localhost:4173.

```bash
./scripts/install-ubuntu.sh          # apt when sudo is available, otherwise user-local uv + Node 22 (no root needed)
./scripts/start.sh                   # production: UI http://<vm-ip>:4173, API 127.0.0.1:8000
./scripts/start.sh --dev             # hot reload on :5173
./scripts/status.sh | ./scripts/stop.sh
./scripts/run-tests.sh               # pytest + type-check + build
./scripts/backup.sh "nightly"        # CLI backup (cron-friendly)
```
**Real Samba AD DC (one command):** `sudo ./scripts/setup-samba-dc-docker.sh` builds a Samba AD DC in Docker (corp.example.test, loopback-only ports, seeded OUs/groups/users), switches SENTINEL to Live mode and saves the generated passwords to `backend/data/samba-dc-credentials.txt`. Then restart with `./scripts/stop.sh && ./scripts/start.sh`.

On first visit, create the Enterprise Administrator (there are no default credentials). For a live directory, open **System Settings**, switch to *Live*, and enter the Samba DC (see `docs/SAMBA_AD_DC_SETUP.md`).

**Endpoint agent** (on any Linux host that can reach the console). The key is on the Endpoint Security page:
```bash
SENTINEL_URL=http://<vm-ip>:4173 SENTINEL_AGENT_KEY=<key> ./scripts/endpoint-agent.sh
```

## Demo script
1. Sign in, then open **SOC Dashboard**.
2. Sign in 5 times with a wrong password from another browser. The account is locked (HTTP 423) and **Threat Detection** shows a *real* brute-force alert and an incident.
3. **Simulation Lab**: run *Brute-force*. A critical incident opens and an IP-block proposal appears in **Response Center**. Approve it, then roll it back.
4. **Network Topology**: click *Replay HR → Finance ACL deny*, focus a VLAN, and check the ACL matrix.
5. **Vulnerabilities**: run the configuration scan, then **Compliance**: evaluate. **Backup**: back up and verify, then evaluate compliance again (DAT-02/03 now pass).
6. **Reports**: download the Executive PDF.
7. **Simulation Lab**: *Clear simulated data*.

## Tests
`./scripts/run-tests.sh` runs everything. `--e2e` also runs the browser tests (first run: `cd frontend && npx playwright install chromium`).
* **Browser (Playwright)** `frontend/e2e`: 6 tests on an isolated throwaway stack. They cover first-time setup, a rejected login, all 21 pages rendering without JS errors, the simulation → incident → approve flow, the topology ACL replay, and backup + PDF download.
* **Backend (pytest)** `backend/tests`: 23 tests (7 inherited from Part 1, 16 new), including console MFA. They cover detection and lockout, IP-block enforcement and rollback, loopback protection, RBAC (Auditor/Analyst limits, last-admin protection), the incident lifecycle, simulation flagging and dry runs, live probes, agent auth, scan scope limits, backup/verify/restore, AD health, and the PDF/CSV reports.

## Layout
```
backend/app/core/rbac.py            roles, permissions, RBAC middleware
backend/app/models/sentinel.py      Part 2 tables
backend/app/services/               detection, incidents, response, netmon, endpoints,
                                    vulnerability, compliance, adhealth, backup, reports, soc, simulation
backend/app/routers/sentinel_*.py   /api/sentinel/* endpoints
frontend/src/pages/sentinel/        Part 2 pages · frontend/src/components/ui/sentinel.tsx UI kit
scripts/                            install, start/stop/status, backup, endpoint agent, tests
```
Known limits: client IPs are taken from `X-Forwarded-For` only when the request comes from the local UI proxy. Console MFA is optional per operator; enable it on *Roles & Operators*.
