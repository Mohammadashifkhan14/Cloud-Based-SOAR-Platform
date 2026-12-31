
# 🛡️ Cloud-Based SOAR Platform

### Automated Threat Detection, Threat Intelligence and Incident Response

![AWS](https://img.shields.io/badge/AWS-Cloud-FF9900?logo=amazonwebservices)
![Python](https://img.shields.io/badge/Python-Backend-3776AB?logo=python)
![Wazuh](https://img.shields.io/badge/Wazuh-SIEM-005571)
![Flask](https://img.shields.io/badge/Flask-Dashboard-000000?logo=flask)
![Linux](https://img.shields.io/badge/Linux-Ubuntu-E95420?logo=ubuntu)
![Status](https://img.shields.io/badge/Project-Completed-success)

## 📌 Project Overview

The Cloud-Based SOAR (Security Orchestration, Automation and Response) Platform is an academic cybersecurity project designed to centralize security monitoring, threat intelligence, risk assessment and incident response.

The platform is deployed on AWS and integrates Wazuh with Python-based automation modules, external threat intelligence APIs and a custom Flask dashboard.

## 🎯 Project Objectives

- Centralize security monitoring.
- Identify suspicious network and authentication activities.
- Automate threat intelligence collection.
- Classify threats based on risk scores.
- Implement incident response approval workflows.
- Automatically block suspicious IP addresses under configured detection rules.
- Maintain tamper-evident security audit logs.
- Visualize security incidents through a centralized dashboard.

## 🏗️ System Architecture

```mermaid
flowchart TD
    A[EC2-03: Authorized Test Machine] --> B[EC2-02: Monitored Endpoint]
    B --> C[Wazuh Agent]
    C --> D[EC2-01: Wazuh Manager]
    D --> E[Python SOAR Engine]
    E --> F[VirusTotal API]
    E --> G[AbuseIPDB API]
    F --> H[Risk Assessment Engine]
    G --> H
    H --> I[Simulated Response Playbooks]
    I --> J[SHA-256 Audit Logs]
    D --> K[Wazuh Active Response]
    K --> L[Endpoint Firewall]
    K --> J
    J --> M[Flask SOAR Dashboard]
```

## ⚙️ Technology Stack

| Component | Technology |
|---|---|
| Cloud Infrastructure | AWS EC2, VPC |
| Operating System | Ubuntu Linux |
| Security Monitoring | Wazuh SIEM |
| Threat Intelligence | VirusTotal, AbuseIPDB |
| Automation | Python |
| Backend | Flask, Gunicorn |
| Frontend | HTML, CSS, JavaScript |
| Database | SQLite |
| Firewall | Linux iptables |
| Audit Integrity | SHA-256 Hash Chaining |
| Service Management | systemd |

## 🚀 Key Features

### 1. Security Monitoring

Centralized collection and analysis of endpoint security events using Wazuh agents and custom detection rules.

### 2. Threat Intelligence

IP reputation analysis using VirusTotal and AbuseIPDB APIs.

### 3. Automated Risk Assessment

Weighted risk scoring based on threat intelligence results.

| Risk Score | Risk Level | Recommended Action |
|---|---|---|
| 0–39.99 | LOW | Monitor |
| 40–69.99 | MEDIUM | Investigate |
| 70–100 | HIGH | Manual Approval Required |

### 4. Incident Response Playbooks

- Automated response recommendations.
- Administrator approval and rejection.
- Simulation-based risk-driven response workflows.
- Duplicate alert handling and cooldown management.

### 5. Automatic IP Blocking

Wazuh Active Response automatically applies firewall rules on the monitored endpoint when configured SSH detection rules are triggered.

The blocked IP is automatically unblocked after the configured timeout.

### 6. Security Audit Logging

SHA-256 hash chaining is implemented to detect unauthorized modifications to audit records.

### 7. Custom SOAR Dashboard

- Security overview
- Risk distribution chart
- Threat intelligence reports
- Risk assessment
- Incident response management
- Real incident response tracking
- Audit integrity verification
- PDF report export

## 📦 Installation

For setup, configuration and testing instructions, refer to the
[Installation and Deployment Guide](docs/INSTALLATION.md).

## 🧪 Practical Testing Results

| Test | Result |
|---|---|
| Endpoint monitoring | Passed |
| Threat intelligence API integration | Passed |
| Risk score calculation | Passed |
| Response approval and rejection | Passed |
| Automated SSH threat detection | Passed |
| Rule-based IP blocking | Passed |
| Automatic IP unblocking | Passed |
| Audit chain verification | Passed |
| Audit tampering detection | Passed |
| SOAR dashboard integration | Passed |

## 📊 Observed Performance

| Metric | Result |
|---|---|
| Detection-to-block time in one authorized lab test | 2.039 seconds |
| Configured temporary IP blocking duration | 60 seconds |
| Risk assessment records | 10 |
| Real incident records | 6 |
| Reported completed block/unblock cycles | 4 |
| Verified audit records | 51 |

## 🖥️ Dashboard Screenshots

## Dashboard Screenshots

![SOAR Dashboard Overview](screenshots/02-dashboard-overview.png)

![Real Incident Response](screenshots/07-real-incident-response.png)

[View All Screenshots](./screenshots)

## 🔐 Security Considerations

- API credentials are excluded from the repository.
- Sensitive AWS infrastructure identifiers are removed.
- Active response testing is restricted to an authorized lab.
- Real firewall enforcement uses configured Wazuh detection rules.
- Risk-based response playbooks operate in simulation mode.
- Synthetic test results are distinguished from live API results.

## 🔮 Future Enhancements

- Risk-driven automated firewall enforcement
- Machine learning-based threat classification
- Additional threat intelligence integrations
- Email and messaging notifications
- Role-based access control
- Multi-cloud integration
- Advanced incident correlation

## Live Demonstration

The following video demonstrates automated threat detection
and incident response in an authorized AWS lab environment.

- Repeated SSH authentication failure detection
- Automatic source IP blocking using Wazuh Active Response
- Firewall rule verification
- Automatic IP unblocking after 60 seconds
- Real incident tracking through the custom SOAR dashboard

[Watch Live Demonstration](./soar-live-attack-demo.mp4)

## 👨‍💻 Developer

**Mohammadashifkhan Pathan**

M.Sc. IT — Infrastructure Management Services & Cybersecurity

Semester 9 Academic Project

CPC, Gujarat University

## ⚠️ Disclaimer

This project was developed for educational purposes and authorized cybersecurity testing. It is an academic proof of concept, not a production-ready security platform.

## ⭐ Support

If you find this project interesting, feel free to star the repository and share your feedback.

