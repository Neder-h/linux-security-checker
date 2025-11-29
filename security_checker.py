#!/usr/bin/env python3
"""
Linux Security Config Checker

A simple security configuration checker for Ubuntu/Debian systems,
inspired by CIS Benchmarks. Runs various security checks and generates
a PASS/WARN/FAIL report with optional JSON output.

Usage:
    python3 security_checker.py
    python3 security_checker.py --output report.json
"""

import argparse
import json
import os
import stat
import subprocess
import sys
from typing import Dict, List, Literal

# Type alias for check status
Status = Literal["PASS", "WARN", "FAIL"]


def check_firewall_enabled() -> Dict[str, str]:
    """
    Check if a firewall (ufw) is enabled and active.
    
    Returns:
        Dictionary containing check results.
    """
    try:
        result = subprocess.run(
            ["ufw", "status"],
            capture_output=True,
            text=True,
            timeout=10
        )
        
        output = result.stdout.strip()
        
        if "Status: active" in output:
            return {
                "id": "SEC-001",
                "category": "Firewall",
                "status": "PASS",
                "details": "UFW firewall is active",
                "reference": "CIS-like: Ensure host-based firewall is configured"
            }
        elif "Status: inactive" in output:
            return {
                "id": "SEC-001",
                "category": "Firewall",
                "status": "FAIL",
                "details": "UFW firewall is installed but inactive",
                "reference": "CIS-like: Ensure host-based firewall is configured"
            }
        else:
            return {
                "id": "SEC-001",
                "category": "Firewall",
                "status": "WARN",
                "details": f"Unexpected ufw status output: {output[:100]}",
                "reference": "CIS-like: Ensure host-based firewall is configured"
            }
            
    except FileNotFoundError:
        return {
            "id": "SEC-001",
            "category": "Firewall",
            "status": "WARN",
            "details": "UFW is not installed - firewall state could not be determined",
            "reference": "CIS-like: Ensure host-based firewall is configured"
        }
    except subprocess.TimeoutExpired:
        return {
            "id": "SEC-001",
            "category": "Firewall",
            "status": "WARN",
            "details": "UFW command timed out - firewall state could not be determined",
            "reference": "CIS-like: Ensure host-based firewall is configured"
        }
    except Exception as e:
        return {
            "id": "SEC-001",
            "category": "Firewall",
            "status": "WARN",
            "details": f"Failed to check firewall status: {str(e)}",
            "reference": "CIS-like: Ensure host-based firewall is configured"
        }


def check_firewall_default_policy() -> Dict[str, str]:
    """
    Check if the firewall default incoming policy is set to deny/reject.
    
    Returns:
        Dictionary containing check results.
    """
    try:
        result = subprocess.run(
            ["ufw", "status", "verbose"],
            capture_output=True,
            text=True,
            timeout=10
        )
        
        output = result.stdout.strip()
        
        # Parse the default incoming policy from verbose output
        # Example line: "Default: deny (incoming), allow (outgoing), disabled (routed)"
        for line in output.split("\n"):
            if line.lower().startswith("default:"):
                line_lower = line.lower()
                # Check if incoming policy is deny or reject
                # The format is typically "Default: deny (incoming), ..." or similar
                if "deny (incoming)" in line_lower or "reject (incoming)" in line_lower:
                    return {
                        "id": "SEC-002",
                        "category": "Firewall",
                        "status": "PASS",
                        "details": f"Default incoming policy is properly restrictive: {line.strip()}",
                        "reference": "CIS-like: Ensure default deny firewall policy"
                    }
                elif "allow (incoming)" in line_lower:
                    return {
                        "id": "SEC-002",
                        "category": "Firewall",
                        "status": "WARN",
                        "details": "Default incoming policy is 'allow' - recommend setting to 'deny' with: sudo ufw default deny incoming",
                        "reference": "CIS-like: Ensure default deny firewall policy"
                    }
        
        # If we couldn't find the default policy line
        return {
            "id": "SEC-002",
            "category": "Firewall",
            "status": "WARN",
            "details": "Could not determine default incoming policy from ufw output",
            "reference": "CIS-like: Ensure default deny firewall policy"
        }
            
    except FileNotFoundError:
        return {
            "id": "SEC-002",
            "category": "Firewall",
            "status": "WARN",
            "details": "UFW is not installed - firewall policy could not be determined",
            "reference": "CIS-like: Ensure default deny firewall policy"
        }
    except subprocess.TimeoutExpired:
        return {
            "id": "SEC-002",
            "category": "Firewall",
            "status": "WARN",
            "details": "UFW command timed out - firewall policy could not be determined",
            "reference": "CIS-like: Ensure default deny firewall policy"
        }
    except Exception as e:
        return {
            "id": "SEC-002",
            "category": "Firewall",
            "status": "WARN",
            "details": f"Failed to check firewall policy: {str(e)}",
            "reference": "CIS-like: Ensure default deny firewall policy"
        }


def check_ssh_root_login_disabled() -> Dict[str, str]:
    """
    Check if SSH root login is disabled in sshd_config.
    
    Returns:
        Dictionary containing check results.
    """
    sshd_config_path = "/etc/ssh/sshd_config"
    
    try:
        permit_root_login = None
        
        with open(sshd_config_path, "r") as f:
            for line in f:
                # Strip whitespace and skip empty lines
                line = line.strip()
                if not line:
                    continue
                
                # Skip commented lines
                if line.startswith("#"):
                    continue
                
                # Parse PermitRootLogin directive (case-insensitive)
                line_lower = line.lower()
                if line_lower.startswith("permitrootlogin"):
                    # Split on whitespace and get the value
                    parts = line.split()
                    if len(parts) >= 2:
                        permit_root_login = parts[1].lower()
        
        # Evaluate the result
        if permit_root_login in ("no", "prohibit-password", "without-password"):
            return {
                "id": "SEC-003",
                "category": "SSH",
                "status": "PASS",
                "details": f"PermitRootLogin is set to '{permit_root_login}' - root login is restricted",
                "reference": "CIS-like: Secure SSH configuration"
            }
        elif permit_root_login == "yes":
            return {
                "id": "SEC-003",
                "category": "SSH",
                "status": "FAIL",
                "details": "PermitRootLogin is set to 'yes' - root can login directly via SSH",
                "reference": "CIS-like: Secure SSH configuration"
            }
        elif permit_root_login is None:
            return {
                "id": "SEC-003",
                "category": "SSH",
                "status": "FAIL",
                "details": "PermitRootLogin is not set - defaults may allow root login",
                "reference": "CIS-like: Secure SSH configuration"
            }
        else:
            return {
                "id": "SEC-003",
                "category": "SSH",
                "status": "WARN",
                "details": f"PermitRootLogin has unexpected value: '{permit_root_login}'",
                "reference": "CIS-like: Secure SSH configuration"
            }
            
    except FileNotFoundError:
        return {
            "id": "SEC-003",
            "category": "SSH",
            "status": "WARN",
            "details": f"{sshd_config_path} not found - SSH may not be installed",
            "reference": "CIS-like: Secure SSH configuration"
        }
    except PermissionError:
        return {
            "id": "SEC-003",
            "category": "SSH",
            "status": "WARN",
            "details": f"Permission denied reading {sshd_config_path}",
            "reference": "CIS-like: Secure SSH configuration"
        }
    except Exception as e:
        return {
            "id": "SEC-003",
            "category": "SSH",
            "status": "WARN",
            "details": f"Error reading {sshd_config_path}: {str(e)}",
            "reference": "CIS-like: Secure SSH configuration"
        }


def check_ssh_password_auth() -> Dict[str, str]:
    """
    Check if SSH password authentication is disabled (key-only preferred).
    
    Returns:
        Dictionary containing check results.
    """
    sshd_config_path = "/etc/ssh/sshd_config"
    
    try:
        password_auth = None
        
        with open(sshd_config_path, "r") as f:
            for line in f:
                # Strip whitespace and skip empty lines
                line = line.strip()
                if not line:
                    continue
                
                # Skip commented lines
                if line.startswith("#"):
                    continue
                
                # Parse PasswordAuthentication directive (case-insensitive)
                line_lower = line.lower()
                if line_lower.startswith("passwordauthentication"):
                    # Split on whitespace and get the value
                    parts = line.split()
                    if len(parts) >= 2:
                        password_auth = parts[1].lower()
        
        # Evaluate the result
        if password_auth == "no":
            return {
                "id": "SEC-004",
                "category": "SSH",
                "status": "PASS",
                "details": "PasswordAuthentication is disabled - key-based auth enforced",
                "reference": "CIS-like: Secure SSH configuration"
            }
        elif password_auth == "yes":
            return {
                "id": "SEC-004",
                "category": "SSH",
                "status": "WARN",
                "details": "PasswordAuthentication is enabled - consider using key-based authentication only",
                "reference": "CIS-like: Secure SSH configuration"
            }
        elif password_auth is None:
            return {
                "id": "SEC-004",
                "category": "SSH",
                "status": "WARN",
                "details": "PasswordAuthentication not explicitly set - defaults to 'yes', consider disabling",
                "reference": "CIS-like: Secure SSH configuration"
            }
        else:
            return {
                "id": "SEC-004",
                "category": "SSH",
                "status": "WARN",
                "details": f"PasswordAuthentication has unexpected value: '{password_auth}'",
                "reference": "CIS-like: Secure SSH configuration"
            }
            
    except FileNotFoundError:
        return {
            "id": "SEC-004",
            "category": "SSH",
            "status": "WARN",
            "details": f"{sshd_config_path} not found - SSH may not be installed",
            "reference": "CIS-like: Secure SSH configuration"
        }
    except PermissionError:
        return {
            "id": "SEC-004",
            "category": "SSH",
            "status": "WARN",
            "details": f"Permission denied reading {sshd_config_path}",
            "reference": "CIS-like: Secure SSH configuration"
        }
    except Exception as e:
        return {
            "id": "SEC-004",
            "category": "SSH",
            "status": "WARN",
            "details": f"Error reading {sshd_config_path}: {str(e)}",
            "reference": "CIS-like: Secure SSH configuration"
        }


def check_ssh_protocol_version() -> Dict[str, str]:
    """
    Check if SSH is configured to use protocol version 2 only.
    
    Returns:
        Dictionary containing check results.
    """
    sshd_config_path = "/etc/ssh/sshd_config"
    
    try:
        protocol_value = None
        
        with open(sshd_config_path, "r") as f:
            for line in f:
                # Strip whitespace and skip empty lines
                line = line.strip()
                if not line:
                    continue
                
                # Skip commented lines
                if line.startswith("#"):
                    continue
                
                # Parse Protocol directive (case-insensitive)
                line_lower = line.lower()
                if line_lower.startswith("protocol"):
                    # Split on whitespace and get the value
                    parts = line.split()
                    if len(parts) >= 2:
                        protocol_value = parts[1].strip()
        
        # Evaluate the result
        # Modern OpenSSH doesn't have Protocol directive - defaults to 2
        if protocol_value is None:
            return {
                "id": "SEC-005",
                "category": "SSH",
                "status": "PASS",
                "details": "Protocol directive not set - modern OpenSSH defaults to protocol 2 only",
                "reference": "CIS-like: Secure SSH configuration"
            }
        elif protocol_value == "2":
            return {
                "id": "SEC-005",
                "category": "SSH",
                "status": "PASS",
                "details": "SSH Protocol is explicitly set to 2 only",
                "reference": "CIS-like: Secure SSH configuration"
            }
        elif "1" in protocol_value:
            # Protocol could be "1", "1,2", "2,1", etc.
            return {
                "id": "SEC-005",
                "category": "SSH",
                "status": "FAIL",
                "details": f"SSH Protocol includes version 1 (value: '{protocol_value}') - insecure, use Protocol 2 only",
                "reference": "CIS-like: Secure SSH configuration"
            }
        else:
            return {
                "id": "SEC-005",
                "category": "SSH",
                "status": "WARN",
                "details": f"SSH Protocol has unexpected value: '{protocol_value}'",
                "reference": "CIS-like: Secure SSH configuration"
            }
            
    except FileNotFoundError:
        return {
            "id": "SEC-005",
            "category": "SSH",
            "status": "WARN",
            "details": f"{sshd_config_path} not found - SSH may not be installed",
            "reference": "CIS-like: Secure SSH configuration"
        }
    except PermissionError:
        return {
            "id": "SEC-005",
            "category": "SSH",
            "status": "WARN",
            "details": f"Permission denied reading {sshd_config_path}",
            "reference": "CIS-like: Secure SSH configuration"
        }
    except Exception as e:
        return {
            "id": "SEC-005",
            "category": "SSH",
            "status": "WARN",
            "details": f"Error reading {sshd_config_path}: {str(e)}",
            "reference": "CIS-like: Secure SSH configuration"
        }


def check_password_max_age() -> Dict[str, str]:
    """
    Check if password maximum age is configured properly.
    
    Returns:
        Dictionary containing check results.
    """
    login_defs_path = "/etc/login.defs"
    
    try:
        with open(login_defs_path, "r") as f:
            for line in f:
                line = line.strip()
                # Skip comments and empty lines
                if not line or line.startswith("#"):
                    continue
                
                # Look for PASS_MAX_DAYS directive
                if line.startswith("PASS_MAX_DAYS"):
                    parts = line.split()
                    if len(parts) >= 2:
                        try:
                            max_days = int(parts[1])
                            if max_days <= 90:
                                return {
                                    "id": "SEC-006",
                                    "category": "Users & Passwords",
                                    "status": "PASS",
                                    "details": f"Password max age is set to {max_days} days (≤ 90)",
                                    "reference": "CIS-like: Password policy and account security"
                                }
                            else:
                                return {
                                    "id": "SEC-006",
                                    "category": "Users & Passwords",
                                    "status": "WARN",
                                    "details": f"Password max age is {max_days} days - consider setting to 90 days or less",
                                    "reference": "CIS-like: Password policy and account security"
                                }
                        except ValueError:
                            return {
                                "id": "SEC-006",
                                "category": "Users & Passwords",
                                "status": "WARN",
                                "details": f"PASS_MAX_DAYS value '{parts[1]}' is not a valid integer",
                                "reference": "CIS-like: Password policy and account security"
                            }
        
        # PASS_MAX_DAYS not found in file
        return {
            "id": "SEC-006",
            "category": "Users & Passwords",
            "status": "WARN",
            "details": "PASS_MAX_DAYS not found in /etc/login.defs",
            "reference": "CIS-like: Password policy and account security"
        }
        
    except FileNotFoundError:
        return {
            "id": "SEC-006",
            "category": "Users & Passwords",
            "status": "WARN",
            "details": f"{login_defs_path} not found",
            "reference": "CIS-like: Password policy and account security"
        }
    except PermissionError:
        return {
            "id": "SEC-006",
            "category": "Users & Passwords",
            "status": "WARN",
            "details": f"Permission denied reading {login_defs_path}",
            "reference": "CIS-like: Password policy and account security"
        }
    except Exception as e:
        return {
            "id": "SEC-006",
            "category": "Users & Passwords",
            "status": "WARN",
            "details": f"Error reading {login_defs_path}: {str(e)}",
            "reference": "CIS-like: Password policy and account security"
        }


def check_password_min_length() -> Dict[str, str]:
    """
    Check if minimum password length is configured.
    
    Returns:
        Dictionary containing check results.
    """
    login_defs_path = "/etc/login.defs"
    
    try:
        with open(login_defs_path, "r") as f:
            for line in f:
                line = line.strip()
                # Skip comments and empty lines
                if not line or line.startswith("#"):
                    continue
                
                # Look for PASS_MIN_LEN directive
                if line.startswith("PASS_MIN_LEN"):
                    parts = line.split()
                    if len(parts) >= 2:
                        try:
                            min_len = int(parts[1])
                            if min_len >= 8:
                                return {
                                    "id": "SEC-007",
                                    "category": "Users & Passwords",
                                    "status": "PASS",
                                    "details": f"Minimum password length is set to {min_len} characters (≥ 8)",
                                    "reference": "CIS-like: Password policy and account security"
                                }
                            else:
                                return {
                                    "id": "SEC-007",
                                    "category": "Users & Passwords",
                                    "status": "FAIL",
                                    "details": f"Minimum password length is only {min_len} characters - weak password policy, recommend at least 8",
                                    "reference": "CIS-like: Password policy and account security"
                                }
                        except ValueError:
                            return {
                                "id": "SEC-007",
                                "category": "Users & Passwords",
                                "status": "WARN",
                                "details": f"PASS_MIN_LEN value '{parts[1]}' is not a valid integer",
                                "reference": "CIS-like: Password policy and account security"
                            }
        
        # PASS_MIN_LEN not found in file
        return {
            "id": "SEC-007",
            "category": "Users & Passwords",
            "status": "WARN",
            "details": "PASS_MIN_LEN not found in /etc/login.defs - password length may be enforced by PAM",
            "reference": "CIS-like: Password policy and account security"
        }
        
    except FileNotFoundError:
        return {
            "id": "SEC-007",
            "category": "Users & Passwords",
            "status": "WARN",
            "details": f"{login_defs_path} not found",
            "reference": "CIS-like: Password policy and account security"
        }
    except PermissionError:
        return {
            "id": "SEC-007",
            "category": "Users & Passwords",
            "status": "WARN",
            "details": f"Permission denied reading {login_defs_path}",
            "reference": "CIS-like: Password policy and account security"
        }
    except Exception as e:
        return {
            "id": "SEC-007",
            "category": "Users & Passwords",
            "status": "WARN",
            "details": f"Error reading {login_defs_path}: {str(e)}",
            "reference": "CIS-like: Password policy and account security"
        }


def check_unattended_upgrades() -> Dict[str, str]:
    """
    Check if automatic security updates are enabled.
    
    Returns:
        Dictionary containing check results.
    """
    auto_upgrades_path = "/etc/apt/apt.conf.d/20auto-upgrades"
    
    try:
        # Check if the configuration file exists
        with open(auto_upgrades_path, "r") as f:
            content = f.read()
        
        # Look for the key settings
        # APT::Periodic::Update-Package-Lists "1";
        # APT::Periodic::Unattended-Upgrade "1";
        update_lists_enabled = False
        unattended_enabled = False
        
        for line in content.split("\n"):
            line = line.strip()
            if not line or line.startswith("//"):
                continue
            
            line_lower = line.lower()
            if "update-package-lists" in line_lower and '"1"' in line:
                update_lists_enabled = True
            if "unattended-upgrade" in line_lower and '"1"' in line:
                unattended_enabled = True
        
        if update_lists_enabled and unattended_enabled:
            return {
                "id": "SEC-008",
                "category": "Updates",
                "status": "PASS",
                "details": "Automatic security updates are enabled",
                "reference": "CIS-like: Ensure automatic security updates are configured"
            }
        elif unattended_enabled:
            return {
                "id": "SEC-008",
                "category": "Updates",
                "status": "WARN",
                "details": "Unattended upgrades enabled but package list updates may be disabled",
                "reference": "CIS-like: Ensure automatic security updates are configured"
            }
        else:
            return {
                "id": "SEC-008",
                "category": "Updates",
                "status": "FAIL",
                "details": "Automatic security updates are not enabled - run: sudo dpkg-reconfigure -plow unattended-upgrades",
                "reference": "CIS-like: Ensure automatic security updates are configured"
            }
            
    except FileNotFoundError:
        # Check if the package is installed
        try:
            result = subprocess.run(
                ["dpkg", "-l", "unattended-upgrades"],
                capture_output=True,
                text=True,
                timeout=10
            )
            if "ii" in result.stdout:
                return {
                    "id": "SEC-008",
                    "category": "Updates",
                    "status": "WARN",
                    "details": "unattended-upgrades package installed but not configured",
                    "reference": "CIS-like: Ensure automatic security updates are configured"
                }
        except Exception:
            pass
        
        return {
            "id": "SEC-008",
            "category": "Updates",
            "status": "FAIL",
            "details": "Automatic updates not configured - install with: sudo apt install unattended-upgrades",
            "reference": "CIS-like: Ensure automatic security updates are configured"
        }
    except Exception as e:
        return {
            "id": "SEC-008",
            "category": "Updates",
            "status": "WARN",
            "details": f"Error checking unattended upgrades: {str(e)}",
            "reference": "CIS-like: Ensure automatic security updates are configured"
        }


def check_tmp_partition_noexec() -> Dict[str, str]:
    """
    Check if /tmp is mounted with noexec option.
    
    Returns:
        Dictionary containing check results.
    """
    proc_mounts_path = "/proc/mounts"
    
    try:
        with open(proc_mounts_path, "r") as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) >= 4:
                    mount_point = parts[1]
                    mount_options = parts[3].split(",")
                    
                    if mount_point == "/tmp":
                        # Check for security options
                        has_noexec = "noexec" in mount_options
                        has_nosuid = "nosuid" in mount_options
                        has_nodev = "nodev" in mount_options
                        
                        if has_noexec and has_nosuid and has_nodev:
                            return {
                                "id": "SEC-009",
                                "category": "Filesystem",
                                "status": "PASS",
                                "details": "/tmp is mounted with noexec, nosuid, and nodev options",
                                "reference": "CIS-like: Ensure noexec option set on /tmp partition"
                            }
                        else:
                            missing = []
                            if not has_noexec:
                                missing.append("noexec")
                            if not has_nosuid:
                                missing.append("nosuid")
                            if not has_nodev:
                                missing.append("nodev")
                            
                            return {
                                "id": "SEC-009",
                                "category": "Filesystem",
                                "status": "WARN",
                                "details": f"/tmp is mounted but missing options: {', '.join(missing)}",
                                "reference": "CIS-like: Ensure noexec option set on /tmp partition"
                            }
        
        # /tmp not found as a separate mount point
        return {
            "id": "SEC-009",
            "category": "Filesystem",
            "status": "WARN",
            "details": "/tmp is not a separate partition - consider mounting tmpfs with noexec,nosuid,nodev",
            "reference": "CIS-like: Ensure noexec option set on /tmp partition"
        }
        
    except FileNotFoundError:
        return {
            "id": "SEC-009",
            "category": "Filesystem",
            "status": "WARN",
            "details": f"{proc_mounts_path} not found",
            "reference": "CIS-like: Ensure noexec option set on /tmp partition"
        }
    except Exception as e:
        return {
            "id": "SEC-009",
            "category": "Filesystem",
            "status": "WARN",
            "details": f"Error checking /tmp mount options: {str(e)}",
            "reference": "CIS-like: Ensure noexec option set on /tmp partition"
        }


def check_core_dumps_disabled() -> Dict[str, str]:
    """
    Check if core dumps are restricted/disabled.
    
    Returns:
        Dictionary containing check results.
    """
    limits_conf_path = "/etc/security/limits.conf"
    sysctl_conf_path = "/etc/sysctl.conf"
    
    hard_core_zero = False
    suid_dumpable_zero = False
    
    try:
        # Check /etc/security/limits.conf for "* hard core 0"
        try:
            with open(limits_conf_path, "r") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("#") or not line:
                        continue
                    # Look for: * hard core 0
                    parts = line.split()
                    if len(parts) >= 4:
                        if parts[0] == "*" and parts[1] == "hard" and parts[2] == "core" and parts[3] == "0":
                            hard_core_zero = True
                            break
        except FileNotFoundError:
            pass
        
        # Check sysctl for fs.suid_dumpable = 0
        # First try reading from /proc/sys
        try:
            with open("/proc/sys/fs/suid_dumpable", "r") as f:
                value = f.read().strip()
                if value == "0":
                    suid_dumpable_zero = True
        except FileNotFoundError:
            # Try sysctl command as fallback
            try:
                result = subprocess.run(
                    ["sysctl", "fs.suid_dumpable"],
                    capture_output=True,
                    text=True,
                    timeout=10
                )
                if "= 0" in result.stdout:
                    suid_dumpable_zero = True
            except Exception:
                pass
        
        # Evaluate results
        if hard_core_zero and suid_dumpable_zero:
            return {
                "id": "SEC-010",
                "category": "System",
                "status": "PASS",
                "details": "Core dumps are restricted (hard core 0 set, suid_dumpable=0)",
                "reference": "CIS-like: Ensure core dumps are restricted"
            }
        elif hard_core_zero or suid_dumpable_zero:
            missing = []
            if not hard_core_zero:
                missing.append("'* hard core 0' in limits.conf")
            if not suid_dumpable_zero:
                missing.append("fs.suid_dumpable=0")
            return {
                "id": "SEC-010",
                "category": "System",
                "status": "WARN",
                "details": f"Core dumps partially restricted - missing: {', '.join(missing)}",
                "reference": "CIS-like: Ensure core dumps are restricted"
            }
        else:
            return {
                "id": "SEC-010",
                "category": "System",
                "status": "FAIL",
                "details": "Core dumps are not restricted - security risk for sensitive data exposure",
                "reference": "CIS-like: Ensure core dumps are restricted"
            }
            
    except Exception as e:
        return {
            "id": "SEC-010",
            "category": "System",
            "status": "WARN",
            "details": f"Error checking core dump settings: {str(e)}",
            "reference": "CIS-like: Ensure core dumps are restricted"
        }


def check_syslog_configured() -> Dict[str, str]:
    """
    Check if system logging (rsyslog/syslog-ng) is properly configured.
    
    Returns:
        Dictionary containing check results.
    """
    try:
        # Check for rsyslog first (most common on Ubuntu/Debian)
        rsyslog_active = False
        syslog_ng_active = False
        
        # Check rsyslog status
        try:
            result = subprocess.run(
                ["systemctl", "is-active", "rsyslog"],
                capture_output=True,
                text=True,
                timeout=10
            )
            if result.stdout.strip() == "active":
                rsyslog_active = True
        except Exception:
            pass
        
        # Check syslog-ng status if rsyslog not active
        if not rsyslog_active:
            try:
                result = subprocess.run(
                    ["systemctl", "is-active", "syslog-ng"],
                    capture_output=True,
                    text=True,
                    timeout=10
                )
                if result.stdout.strip() == "active":
                    syslog_ng_active = True
            except Exception:
                pass
        
        # Verify log files exist
        log_files_exist = os.path.exists("/var/log/syslog") or os.path.exists("/var/log/messages")
        
        if rsyslog_active:
            return {
                "id": "SEC-011",
                "category": "Logging",
                "status": "PASS",
                "details": "rsyslog is active and running",
                "reference": "CIS-like: Ensure system logging is configured"
            }
        elif syslog_ng_active:
            return {
                "id": "SEC-011",
                "category": "Logging",
                "status": "PASS",
                "details": "syslog-ng is active and running",
                "reference": "CIS-like: Ensure system logging is configured"
            }
        elif log_files_exist:
            return {
                "id": "SEC-011",
                "category": "Logging",
                "status": "WARN",
                "details": "Log files exist but syslog daemon status could not be verified",
                "reference": "CIS-like: Ensure system logging is configured"
            }
        else:
            return {
                "id": "SEC-011",
                "category": "Logging",
                "status": "FAIL",
                "details": "No syslog daemon appears to be running - install rsyslog",
                "reference": "CIS-like: Ensure system logging is configured"
            }
            
    except Exception as e:
        return {
            "id": "SEC-011",
            "category": "Logging",
            "status": "WARN",
            "details": f"Error checking syslog status: {str(e)}",
            "reference": "CIS-like: Ensure system logging is configured"
        }


def check_audit_daemon() -> Dict[str, str]:
    """
    Check if the audit daemon (auditd) is installed and running.
    
    Returns:
        Dictionary containing check results.
    """
    try:
        # Check if auditd service is active
        try:
            result = subprocess.run(
                ["systemctl", "is-active", "auditd"],
                capture_output=True,
                text=True,
                timeout=10
            )
            if result.stdout.strip() == "active":
                return {
                    "id": "SEC-012",
                    "category": "Logging",
                    "status": "PASS",
                    "details": "auditd is active and running",
                    "reference": "CIS-like: Ensure auditd is installed and running"
                }
        except FileNotFoundError:
            pass
        
        # Check if auditd package is installed
        try:
            result = subprocess.run(
                ["dpkg", "-l", "auditd"],
                capture_output=True,
                text=True,
                timeout=10
            )
            if "ii" in result.stdout:
                return {
                    "id": "SEC-012",
                    "category": "Logging",
                    "status": "WARN",
                    "details": "auditd is installed but not running - start with: sudo systemctl start auditd",
                    "reference": "CIS-like: Ensure auditd is installed and running"
                }
        except Exception:
            pass
        
        return {
            "id": "SEC-012",
            "category": "Logging",
            "status": "WARN",
            "details": "auditd is not installed - install with: sudo apt install auditd",
            "reference": "CIS-like: Ensure auditd is installed and running"
        }
        
    except Exception as e:
        return {
            "id": "SEC-012",
            "category": "Logging",
            "status": "WARN",
            "details": f"Error checking auditd status: {str(e)}",
            "reference": "CIS-like: Ensure auditd is installed and running"
        }


def check_no_empty_passwords() -> Dict[str, str]:
    """
    Check that no human user accounts (UID >= 1000) have empty passwords.
    
    Returns:
        Dictionary containing check results.
    """
    shadow_path = "/etc/shadow"
    passwd_path = "/etc/passwd"
    
    try:
        # First, read /etc/passwd to get UIDs for each user
        user_uids = {}
        with open(passwd_path, "r") as f:
            for line in f:
                parts = line.strip().split(":")
                if len(parts) >= 3:
                    username = parts[0]
                    try:
                        uid = int(parts[2])
                        user_uids[username] = uid
                    except ValueError:
                        continue
        
        # Now read /etc/shadow to check password fields
        users_without_password = []
        with open(shadow_path, "r") as f:
            for line in f:
                parts = line.strip().split(":")
                if len(parts) >= 2:
                    username = parts[0]
                    password_hash = parts[1]
                    
                    # Only check human users (UID >= 1000)
                    uid = user_uids.get(username, 0)
                    if uid >= 1000:
                        # Empty password field or no valid hash
                        # Empty: "", "!", "!!", "*" are locked/no password states
                        # We specifically check for empty string which means no password required
                        if password_hash == "" or password_hash == "::"[0:0]:
                            users_without_password.append(username)
        
        if not users_without_password:
            return {
                "id": "SEC-013",
                "category": "Users & Passwords",
                "status": "PASS",
                "details": "No human user accounts (UID >= 1000) have empty passwords",
                "reference": "CIS-like: Password policy and account security"
            }
        else:
            return {
                "id": "SEC-013",
                "category": "Users & Passwords",
                "status": "FAIL",
                "details": f"Users with empty passwords: {', '.join(users_without_password)}",
                "reference": "CIS-like: Password policy and account security"
            }
            
    except FileNotFoundError as e:
        return {
            "id": "SEC-013",
            "category": "Users & Passwords",
            "status": "WARN",
            "details": f"Required file not found: {str(e)}",
            "reference": "CIS-like: Password policy and account security"
        }
    except PermissionError:
        return {
            "id": "SEC-013",
            "category": "Users & Passwords",
            "status": "WARN",
            "details": "Permission denied reading /etc/shadow - run as root for this check",
            "reference": "CIS-like: Password policy and account security"
        }
    except Exception as e:
        return {
            "id": "SEC-013",
            "category": "Users & Passwords",
            "status": "WARN",
            "details": f"Error checking for empty passwords: {str(e)}",
            "reference": "CIS-like: Password policy and account security"
        }


def check_root_path_integrity() -> Dict[str, str]:
    """
    Check that root's PATH doesn't contain dangerous entries.
    
    Returns:
        Dictionary containing check results.
    """
    try:
        # Get root's PATH by reading from profile or using current PATH if running as root
        path_value = None
        
        # Try to read root's default PATH from /etc/environment or profile
        try:
            with open("/etc/environment", "r") as f:
                for line in f:
                    if line.startswith("PATH="):
                        path_value = line.split("=", 1)[1].strip().strip('"')
                        break
        except FileNotFoundError:
            pass
        
        # Fallback to current PATH if we're root or couldn't read the file
        if path_value is None:
            path_value = os.environ.get("PATH", "")
        
        if not path_value:
            return {
                "id": "SEC-014",
                "category": "System",
                "status": "WARN",
                "details": "Could not determine PATH value",
                "reference": "CIS-like: Ensure root PATH integrity"
            }
        
        # Check for dangerous entries
        path_entries = path_value.split(":")
        dangerous_entries = []
        
        for entry in path_entries:
            # Check for current directory
            if entry == "." or entry == "" or entry == "./":
                dangerous_entries.append(f"'{entry}' (current directory)")
            # Check for relative paths
            elif not entry.startswith("/"):
                dangerous_entries.append(f"'{entry}' (relative path)")
            # Check for world-writable directories
            elif os.path.isdir(entry):
                try:
                    mode = os.stat(entry).st_mode
                    if mode & stat.S_IWOTH:
                        dangerous_entries.append(f"'{entry}' (world-writable)")
                except (OSError, PermissionError):
                    pass
        
        if not dangerous_entries:
            return {
                "id": "SEC-014",
                "category": "System",
                "status": "PASS",
                "details": "PATH contains no dangerous entries",
                "reference": "CIS-like: Ensure root PATH integrity"
            }
        else:
            return {
                "id": "SEC-014",
                "category": "System",
                "status": "FAIL",
                "details": f"Dangerous PATH entries found: {', '.join(dangerous_entries[:3])}",
                "reference": "CIS-like: Ensure root PATH integrity"
            }
            
    except Exception as e:
        return {
            "id": "SEC-014",
            "category": "System",
            "status": "WARN",
            "details": f"Error checking PATH integrity: {str(e)}",
            "reference": "CIS-like: Ensure root PATH integrity"
        }


def check_world_writable_files() -> Dict[str, str]:
    """
    Check for world-writable files in critical directories.
    
    Returns:
        Dictionary containing check results.
    """
    critical_dirs = ["/etc", "/usr/bin", "/usr/sbin", "/bin", "/sbin"]
    world_writable_files = []
    max_files_to_report = 5
    
    try:
        for directory in critical_dirs:
            if not os.path.isdir(directory):
                continue
            
            try:
                # Use find command for efficiency
                result = subprocess.run(
                    ["find", directory, "-maxdepth", "2", "-type", "f", "-perm", "-0002", "-not", "-type", "l"],
                    capture_output=True,
                    text=True,
                    timeout=30
                )
                
                if result.stdout.strip():
                    files = result.stdout.strip().split("\n")
                    world_writable_files.extend(files[:max_files_to_report - len(world_writable_files)])
                    
                if len(world_writable_files) >= max_files_to_report:
                    break
                    
            except subprocess.TimeoutExpired:
                continue
            except Exception:
                continue
        
        if not world_writable_files:
            return {
                "id": "SEC-015",
                "category": "Filesystem",
                "status": "PASS",
                "details": "No world-writable files found in critical system directories",
                "reference": "CIS-like: Ensure no world-writable files exist"
            }
        else:
            file_list = ", ".join(world_writable_files[:3])
            extra = f" (+{len(world_writable_files) - 3} more)" if len(world_writable_files) > 3 else ""
            return {
                "id": "SEC-015",
                "category": "Filesystem",
                "status": "WARN",
                "details": f"World-writable files found: {file_list}{extra}",
                "reference": "CIS-like: Ensure no world-writable files exist"
            }
            
    except Exception as e:
        return {
            "id": "SEC-015",
            "category": "Filesystem",
            "status": "WARN",
            "details": f"Error checking for world-writable files: {str(e)}",
            "reference": "CIS-like: Ensure no world-writable files exist"
        }


def check_no_unowned_files() -> Dict[str, str]:
    """
    Check for files without valid owner/group.
    
    Returns:
        Dictionary containing check results.
    """
    unowned_files = []
    ungrouped_files = []
    max_files_to_report = 5
    
    try:
        # Check for files without a valid user
        try:
            result = subprocess.run(
                ["find", "/", "-maxdepth", "3", "-nouser", "-type", "f"],
                capture_output=True,
                text=True,
                timeout=60
            )
            if result.stdout.strip():
                unowned_files = result.stdout.strip().split("\n")[:max_files_to_report]
        except subprocess.TimeoutExpired:
            pass
        except Exception:
            pass
        
        # Check for files without a valid group
        try:
            result = subprocess.run(
                ["find", "/", "-maxdepth", "3", "-nogroup", "-type", "f"],
                capture_output=True,
                text=True,
                timeout=60
            )
            if result.stdout.strip():
                ungrouped_files = result.stdout.strip().split("\n")[:max_files_to_report]
        except subprocess.TimeoutExpired:
            pass
        except Exception:
            pass
        
        total_issues = len(unowned_files) + len(ungrouped_files)
        
        if total_issues == 0:
            return {
                "id": "SEC-016",
                "category": "Filesystem",
                "status": "PASS",
                "details": "No unowned or ungrouped files found",
                "reference": "CIS-like: Ensure no unowned files or directories exist"
            }
        else:
            details_parts = []
            if unowned_files:
                details_parts.append(f"{len(unowned_files)} unowned")
            if ungrouped_files:
                details_parts.append(f"{len(ungrouped_files)} ungrouped")
            
            return {
                "id": "SEC-016",
                "category": "Filesystem",
                "status": "WARN",
                "details": f"Files without valid ownership found: {', '.join(details_parts)}",
                "reference": "CIS-like: Ensure no unowned files or directories exist"
            }
            
    except Exception as e:
        return {
            "id": "SEC-016",
            "category": "Filesystem",
            "status": "WARN",
            "details": f"Error checking for unowned files: {str(e)}",
            "reference": "CIS-like: Ensure no unowned files or directories exist"
        }


def check_shadow_file_permissions() -> Dict[str, str]:
    """
    Check that /etc/shadow has restrictive permissions.
    
    The shadow file should not be world-readable or group-readable.
    Acceptable modes are 0o640 or stricter (e.g., 0o600, 0o000).
    
    Returns:
        Dictionary containing check results.
    """
    shadow_path = "/etc/shadow"
    
    try:
        file_stat = os.stat(shadow_path)
        mode = file_stat.st_mode
        
        # Extract permission bits (last 9 bits)
        perm_bits = stat.S_IMODE(mode)
        
        # Check for world-readable (o+r) or world-writable (o+w)
        world_readable = perm_bits & stat.S_IROTH
        world_writable = perm_bits & stat.S_IWOTH
        
        # Check for group-writable (g+w)
        group_writable = perm_bits & stat.S_IWGRP
        
        # Acceptable: 0o640 (rw-r-----) or stricter like 0o600, 0o400, 0o000
        # This means: no world permissions, no group write
        if world_readable or world_writable:
            return {
                "id": "SEC-017",
                "category": "File Permissions",
                "status": "FAIL",
                "details": f"/etc/shadow has world permissions (mode: {oct(perm_bits)}) - should be 0o640 or stricter",
                "reference": "CIS-like: Protect sensitive system files"
            }
        elif group_writable:
            return {
                "id": "SEC-017",
                "category": "File Permissions",
                "status": "FAIL",
                "details": f"/etc/shadow is group-writable (mode: {oct(perm_bits)}) - should be 0o640 or stricter",
                "reference": "CIS-like: Protect sensitive system files"
            }
        elif perm_bits <= 0o640:
            return {
                "id": "SEC-017",
                "category": "File Permissions",
                "status": "PASS",
                "details": f"/etc/shadow has secure permissions (mode: {oct(perm_bits)})",
                "reference": "CIS-like: Protect sensitive system files"
            }
        else:
            return {
                "id": "SEC-017",
                "category": "File Permissions",
                "status": "FAIL",
                "details": f"/etc/shadow has overly permissive mode: {oct(perm_bits)} - should be 0o640 or stricter",
                "reference": "CIS-like: Protect sensitive system files"
            }
            
    except FileNotFoundError:
        return {
            "id": "SEC-017",
            "category": "File Permissions",
            "status": "WARN",
            "details": f"{shadow_path} not found",
            "reference": "CIS-like: Protect sensitive system files"
        }
    except PermissionError:
        return {
            "id": "SEC-017",
            "category": "File Permissions",
            "status": "WARN",
            "details": f"Permission denied accessing {shadow_path}",
            "reference": "CIS-like: Protect sensitive system files"
        }
    except Exception as e:
        return {
            "id": "SEC-017",
            "category": "File Permissions",
            "status": "WARN",
            "details": f"Error checking {shadow_path}: {str(e)}",
            "reference": "CIS-like: Protect sensitive system files"
        }


def check_passwd_file_permissions() -> Dict[str, str]:
    """
    Check that /etc/passwd is not world-writable.
    
    The passwd file can be world-readable (needed for user lookups),
    but should never be world-writable.
    
    Returns:
        Dictionary containing check results.
    """
    passwd_path = "/etc/passwd"
    
    try:
        file_stat = os.stat(passwd_path)
        mode = file_stat.st_mode
        
        # Extract permission bits (last 9 bits)
        perm_bits = stat.S_IMODE(mode)
        
        # Check for world-writable (o+w)
        world_writable = perm_bits & stat.S_IWOTH
        
        if world_writable:
            return {
                "id": "SEC-018",
                "category": "File Permissions",
                "status": "FAIL",
                "details": f"/etc/passwd is world-writable (mode: {oct(perm_bits)}) - critical security risk",
                "reference": "CIS-like: Protect sensitive system files"
            }
        else:
            return {
                "id": "SEC-018",
                "category": "File Permissions",
                "status": "PASS",
                "details": f"/etc/passwd is not world-writable (mode: {oct(perm_bits)})",
                "reference": "CIS-like: Protect sensitive system files"
            }
            
    except FileNotFoundError:
        return {
            "id": "SEC-018",
            "category": "File Permissions",
            "status": "WARN",
            "details": f"{passwd_path} not found",
            "reference": "CIS-like: Protect sensitive system files"
        }
    except PermissionError:
        return {
            "id": "SEC-018",
            "category": "File Permissions",
            "status": "WARN",
            "details": f"Permission denied accessing {passwd_path}",
            "reference": "CIS-like: Protect sensitive system files"
        }
    except Exception as e:
        return {
            "id": "SEC-018",
            "category": "File Permissions",
            "status": "WARN",
            "details": f"Error checking {passwd_path}: {str(e)}",
            "reference": "CIS-like: Protect sensitive system files"
        }


def run_all_checks() -> List[Dict[str, str]]:
    """
    Run all security checks and return the results.
    
    Returns:
        List of dictionaries containing all check results.
    """
    checks = [
        check_firewall_enabled,
        check_firewall_default_policy,
        check_ssh_root_login_disabled,
        check_ssh_password_auth,
        check_ssh_protocol_version,
        check_password_max_age,
        check_password_min_length,
        check_unattended_upgrades,
        check_tmp_partition_noexec,
        check_core_dumps_disabled,
        check_syslog_configured,
        check_audit_daemon,
        check_no_empty_passwords,
        check_root_path_integrity,
        check_world_writable_files,
        check_no_unowned_files,
        check_shadow_file_permissions,
        check_passwd_file_permissions,
    ]
    
    results = []
    for check_func in checks:
        try:
            result = check_func()
            results.append(result)
        except Exception as e:
            # If a check fails to run, record it as a FAIL
            results.append({
                "id": "ERROR",
                "category": "Error",
                "status": "FAIL",
                "details": f"Check {check_func.__name__} failed: {str(e)}",
                "reference": "N/A"
            })
    
    return results


def supports_utf8() -> bool:
    """
    Check if the terminal supports UTF-8 encoding.
    
    Returns:
        True if UTF-8 is supported, False otherwise.
    """
    try:
        # Check if stdout encoding supports UTF-8
        if sys.stdout.encoding and 'utf' in sys.stdout.encoding.lower():
            return True
        # Try to encode a UTF-8 character
        '✔'.encode(sys.stdout.encoding or 'ascii')
        return True
    except (UnicodeEncodeError, LookupError, AttributeError):
        return False


def print_report(results: List[Dict[str, str]]) -> None:
    """
    Print a human-readable report to the console.
    
    Args:
        results: List of check result dictionaries.
    """
    # Check for UTF-8 support
    use_utf8 = supports_utf8()
    
    # Symbols based on terminal support
    if use_utf8:
        symbols = {
            "PASS": "✔",
            "WARN": "!",
            "FAIL": "✖",
        }
    else:
        symbols = {
            "PASS": "[PASS]",
            "WARN": "[WARN]",
            "FAIL": "[FAIL]",
        }
    
    # ANSI color codes for terminal output
    colors = {
        "PASS": "\033[92m",  # Green
        "WARN": "\033[93m",  # Yellow
        "FAIL": "\033[91m",  # Red
        "RESET": "\033[0m",  # Reset
        "BOLD": "\033[1m",   # Bold
    }
    
    print()
    print(f"{colors['BOLD']}{'=' * 70}{colors['RESET']}")
    print(f"{colors['BOLD']}  Linux Security Configuration Checker - Report{colors['RESET']}")
    print(f"{colors['BOLD']}{'=' * 70}{colors['RESET']}")
    print()
    
    # Print each result in format: [STATUS] Category - Check ID: details
    for result in results:
        status = result.get("status", "UNKNOWN")
        category = result.get("category", "Unknown")
        check_id = result.get("id", "N/A")
        details = result.get("details", "No details")
        
        color = colors.get(status, colors["RESET"])
        symbol = symbols.get(status, f"[{status}]")
        
        # Format: [SYMBOL] Category - Check ID: details
        if use_utf8:
            print(f"  [{color}{symbol}{colors['RESET']}] {category} - {check_id}: {details}")
        else:
            print(f"  {color}{symbol}{colors['RESET']} {category} - {check_id}: {details}")
    
    print()


def print_summary(results: List[Dict[str, str]]) -> None:
    """
    Print a summary of the check results.
    
    Args:
        results: List of check result dictionaries.
    """
    pass_count = sum(1 for r in results if r.get("status") == "PASS")
    warn_count = sum(1 for r in results if r.get("status") == "WARN")
    fail_count = sum(1 for r in results if r.get("status") == "FAIL")
    
    # ANSI colors
    green = "\033[92m"
    yellow = "\033[93m"
    red = "\033[91m"
    reset = "\033[0m"
    bold = "\033[1m"
    
    print(f"{bold}Summary:{reset}")
    print(f"  {green}PASS: {pass_count}{reset}")
    print(f"  {yellow}WARN: {warn_count}{reset}")
    print(f"  {red}FAIL: {fail_count}{reset}")
    print()


def write_json_report(results: List[Dict[str, str]], output_file: str) -> None:
    """
    Write the results to a JSON file.
    
    Args:
        results: List of check result dictionaries.
        output_file: Path to the output JSON file.
    """
    # Create a structured report
    report = {
        "report_name": "Linux Security Configuration Check",
        "version": "1.0.0",
        "checks": results,
        "summary": {
            "total": len(results),
            "pass": sum(1 for r in results if r.get("status") == "PASS"),
            "warn": sum(1 for r in results if r.get("status") == "WARN"),
            "fail": sum(1 for r in results if r.get("status") == "FAIL"),
        }
    }
    
    try:
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        print(f"JSON report written to: {output_file}")
    except IOError as e:
        print(f"Error writing JSON report: {e}", file=sys.stderr)
        sys.exit(1)


def parse_arguments() -> argparse.Namespace:
    """
    Parse command-line arguments.
    
    Returns:
        Parsed arguments namespace.
    """
    parser = argparse.ArgumentParser(
        description="Linux Security Configuration Checker - "
                    "Check common security configurations on Ubuntu/Debian systems.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
    python3 security_checker.py
    python3 security_checker.py --output report.json
    
Note: Some checks may require root privileges for full functionality.
        """
    )
    
    parser.add_argument(
        "--output", "-o",
        metavar="FILE",
        help="Write results to a JSON file"
    )
    
    parser.add_argument(
        "--version", "-v",
        action="version",
        version="Linux Security Config Checker v1.0.0"
    )
    
    return parser.parse_args()


def main() -> int:
    """
    Main entry point for the security checker.
    
    Returns:
        Exit code: 0 if no FAILs, 1 if at least one FAIL.
    """
    args = parse_arguments()
    
    # Run all security checks
    results = run_all_checks()
    
    # Print human-readable report to console
    print_report(results)
    print_summary(results)
    
    # Write JSON output if requested
    if args.output:
        write_json_report(results, args.output)
    
    # Determine exit code based on FAIL count
    fail_count = sum(1 for r in results if r.get("status") == "FAIL")
    return 1 if fail_count > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
