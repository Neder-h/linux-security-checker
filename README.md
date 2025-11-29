# Linux Security Config Checker

A lightweight Python tool that performs automated security configuration checks on Ubuntu/Debian systems. Inspired by CIS Benchmarks, it scans common security settings and generates a PASS/WARN/FAIL report to help identify potential misconfigurations.

## Features

- **Firewall Checks** – Verifies UFW is enabled and configured with a default deny policy
- **SSH Hardening** – Checks root login, password authentication, and protocol version settings
- **Password Policies** – Validates password max age, minimum length, and detects accounts without passwords
- **File Permissions** – Ensures `/etc/shadow` and `/etc/passwd` have secure permissions
- **System Logging** – Placeholder checks for syslog and auditd configuration
- **Filesystem Security** – Placeholder checks for `/tmp` mount options and world-writable files

## Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/linux-security-checker.git
cd linux-security-checker

# No dependencies required - uses Python 3 standard library only
python3 --version  # Requires Python 3.6+
```

## Usage

Run the security checker with default console output:

```bash
python3 security_checker.py
```

Save results to a JSON file:

```bash
python3 security_checker.py --output report.json
```

**Note:** Some checks require root privileges for full functionality:

```bash
sudo python3 security_checker.py --output report.json
```

### Example Output

```
======================================================================
  Linux Security Configuration Checker - Report
======================================================================

  [✔] Firewall - SEC-001: UFW firewall is active
  [✔] Firewall - SEC-002: Default incoming policy is properly restrictive
  [✖] SSH - SEC-003: PermitRootLogin is not set - defaults may allow root login
  [!] SSH - SEC-004: PasswordAuthentication not explicitly set - defaults to 'yes'
  [✔] SSH - SEC-005: Protocol directive not set - modern OpenSSH defaults to protocol 2
  [✔] Users & Passwords - SEC-006: Password max age is set to 90 days (≤ 90)
  [✔] File Permissions - SEC-017: /etc/shadow has secure permissions (mode: 0o640)
  [✔] File Permissions - SEC-018: /etc/passwd is not world-writable (mode: 0o644)

Summary:
  PASS: 14
  WARN: 3
  FAIL: 1
```

### Exit Codes

- `0` – All checks passed (no FAILs)
- `1` – One or more checks failed

## Limitations

This tool is a **lightweight educational project** and is not a comprehensive security audit solution:

- **Not a full CIS implementation** – Covers only a subset of CIS Benchmark controls
- **Ubuntu/Debian only** – May not work correctly on other distributions
- **No remediation** – Reports issues but does not automatically fix them
- **Point-in-time scan** – Does not provide continuous monitoring
- **Limited validation** – Some checks use simplified logic that may not catch all edge cases

For production environments, consider using established tools like [OpenSCAP](https://www.open-scap.org/), [Lynis](https://cisofy.com/lynis/), or official CIS-CAT assessments.

## Future Improvements

- [ ] Support for additional Linux distributions (RHEL, CentOS, Arch)
- [ ] HTML report generation with visual dashboard
- [ ] Integration with Ansible for automated remediation
- [ ] Additional checks (kernel parameters, network settings, installed packages)
- [ ] Configuration file to enable/disable specific checks
- [ ] Severity levels and risk scoring
- [ ] Comparison mode to track changes between scans
- [ ] Docker container for easy deployment

## License

MIT License – See [LICENSE](LICENSE) for details.

## Contributing

Contributions are welcome! Please open an issue or submit a pull request.
