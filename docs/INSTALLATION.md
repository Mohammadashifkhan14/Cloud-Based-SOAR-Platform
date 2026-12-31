
# Cloud-Based SOAR Platform — Installation Guide

## 1. Prerequisites

- Ubuntu Linux
- Python 3
- Python virtual environment
- Git
- Wazuh Manager and Agent
- tcpdump
- iptables
- VirusTotal API key
- AbuseIPDB API key

## 2. Clone the Repository

```bash
git clone https://github.com/Mohammadashifkhan14/Cloud-Based-SOAR-Platform.git

cd Cloud-Based-SOAR-Platform
```

## 3. Create a Python Virtual Environment

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## 4. Configure Threat Intelligence APIs

Create the environment configuration:

```bash
cp .env.example .env
nano .env
```

Configure your own API keys:

```env
VIRUSTOTAL_API_KEY=your_virustotal_api_key
ABUSEIPDB_API_KEY=your_abuseipdb_api_key
```

Never commit the actual .env file to GitHub.

## 5. Test Threat Intelligence

```bash
python virustotal_check.py 8.8.8.8

python abuseipdb_check.py 8.8.8.8

python threat_intel.py 8.8.8.8
```

## 6. Test Risk Assessment

```bash
python decision_engine.py 8.8.8.8
```

The decision engine calculates a weighted risk score using VirusTotal and AbuseIPDB data.

## 7. Test Incident Response

```bash
python response_playbook.py 8.8.8.8
```

Risk-based response playbooks operate in simulation mode.

## 8. Test Synthetic Threat Intelligence

The following test uses synthetic data without contacting a malicious IP address.

```bash
python -c "from simulation_intel import collect_simulated_intelligence; collect_simulated_intelligence('192.0.2.80', 'HIGH')"

python decision_engine.py 192.0.2.80

python response_playbook.py 192.0.2.80
```

## 9. Test Administrator Approval

```bash
python response_playbook.py 192.0.2.80 approve admin
```

This approval is simulation-only and does not modify the firewall.

## 10. Verify Audit Integrity

```bash
python audit_logger.py verify
```

## 11. Start the SOAR Dashboard

```bash
python app.py
```

Access the dashboard locally:

http://127.0.0.1:5000

Alternatively, run the application using Gunicorn:

```bash
gunicorn --workers 1 --bind 127.0.0.1:5000 app:app
```

For remote access, use a secure SSH tunnel. Do not expose the unauthenticated lab dashboard directly to the internet.

## 12. AWS Lab Architecture

| Instance | Purpose |
|---|---|
| EC2-01 | Wazuh Manager and SOAR Platform |
| EC2-02 | Protected Endpoint and Wazuh Agent |
| EC2-03 | Authorized Security Test Machine |

## 13. Wazuh Integration

The configurations directory contains reference configuration files for:

- Custom network event detection rules
- Synthetic threat detection rules
- SSH authentication failure detection rules
- Temporary firewall active response
- Agent log collection
- Systemd services

Configure an existing Wazuh deployment using these reference files.

Ensure the monitored agent ID, authorized test source IP, target IP, network interface, installation paths and system username match your environment.

The supplied XML fragments must be integrated into the appropriate Wazuh configuration sections rather than replacing the complete configuration file.

## 14. Network Event Collector

The collector uses tcpdump to capture controlled outbound ICMP events.

It is designed to run on the monitored endpoint.

Create the required log directory and file, configure appropriate permissions, and adapt the network interface and service configuration before deployment.

## 15. Systemd Service Configuration

Reference service files are available for:

- soar-engine.service
- soar-dashboard.service
- soar-network-collector.service

These files require the installation paths and usernames to match the deployment environment.

The alert reader must be installed at its configured path and have permission to read Wazuh alerts.

## 16. Security Considerations

- Use an isolated and authorized laboratory environment.
- Do not expose API credentials.
- Protect administrative access.
- Configure management IP allowlists before enabling firewall responses.
- Keep automatic blocking restricted to authorized test sources.
- Validate configurations before enabling services.
- Verify automatic recovery after temporary blocking.

## 17. Project Limitations

- Risk-based response playbooks are simulated.
- Real blocking uses Wazuh Active Response.
- Network collection is restricted to controlled ICMP testing.
- The dashboard is intended for local laboratory access.
- Deployment-specific settings must be adapted.
- This is an academic proof of concept, not a production-ready security platform.
