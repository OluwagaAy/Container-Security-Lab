#!/usr/bin/env python3
"""
Dockerfile Security Checker
Scans Dockerfiles for security misconfigurations and best practices
Part of MAPELEAD Container Security Lab

Usage:
    python dockerfile-security-check.py --dockerfile Dockerfile
    python dockerfile-security-check.py --dir .
"""

import os
import re
import argparse
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

# Security rules for Dockerfile analysis
RULES = [
    {
        'id': 'DKR-001',
        'name': 'Latest Tag Usage',
        'severity': 'HIGH',
        'pattern': r'FROM\s+\S+:latest',
        'description': 'Using :latest tag can lead to unexpected base image changes',
        'remediation': 'Pin to a specific version tag (e.g., ubuntu:22.04)'
    },
    {
        'id': 'DKR-002',
        'name': 'Running as Root',
        'severity': 'HIGH',
        'pattern': None,  # Special check
        'description': 'Container runs as root user by default',
        'remediation': 'Add USER instruction to run as non-root'
    },
    {
        'id': 'DKR-003',
        'name': 'Secrets in Environment Variables',
        'severity': 'CRITICAL',
        'pattern': r'ENV\s+.*(PASSWORD|SECRET|KEY|TOKEN|PWD)\s*=\s*\S+',
        'description': 'Hardcoded secrets in ENV instructions',
        'remediation': 'Use Docker secrets or runtime environment injection'
    },
    {
        'id': 'DKR-004',
        'name': 'No HEALTHCHECK',
        'severity': 'MEDIUM',
        'pattern': None,  # Special check
        'description': 'No health check defined for the container',
        'remediation': 'Add HEALTHCHECK instruction'
    },
    {
        'id': 'DKR-005',
        'name': 'Using ADD instead of COPY',
        'severity': 'LOW',
        'pattern': r'^ADD\s+',
        'description': 'ADD can extract archives and fetch remote URLs unexpectedly',
        'remediation': 'Use COPY unless you specifically need ADD features'
    },
    {
        'id': 'DKR-006',
        'name': 'No .dockerignore',
        'severity': 'MEDIUM',
        'pattern': None,  # File existence check
        'description': '.dockerignore file not found',
        'remediation': 'Create .dockerignore to exclude sensitive files'
    },
    {
        'id': 'DKR-007',
        'name': 'Sensitive Files Copied',
        'severity': 'CRITICAL',
        'pattern': r'COPY\s+.*\.(env|pem|key|secret|config)',
        'description': 'Potentially sensitive files being copied into image',
        'remediation': 'Use Docker BuildKit secrets or multi-stage builds'
    },
    {
        'id': 'DKR-008',
        'name': 'No Image Update',
        'severity': 'MEDIUM',
        'pattern': r'^(?![\s\S]*RUN\s+(apt-get\s+update|apk\s+update|yum\s+update))',
        'description': 'Package lists not updated before installation',
        'remediation': 'Run package manager update before installing packages'
    },
    {
        'id': 'DKR-009',
        'name': 'Privileged Container',
        'severity': 'HIGH',
        'pattern': r'--privileged',
        'description': 'Container running in privileged mode',
        'remediation': 'Remove --privileged, use capabilities instead'
    },
    {
        'id': 'DKR-010',
        'name': 'No Resource Limits',
        'severity': 'MEDIUM',
        'pattern': None,  # Special check
        'description': 'No CPU or memory limits set',
        'remediation': 'Set --memory and --cpus limits'
    }
]


class DockerfileChecker:
    def __init__(self, dockerfile_path):
        self.dockerfile_path = Path(dockerfile_path)
        self.findings = []
        self.content = ""
        self.lines = []

    def load(self):
        """Load Dockerfile content."""
        if not self.dockerfile_path.exists():
            console.print(f"[red]File not found: {self.dockerfile_path}[/red]")
            return False
        
        with open(self.dockerfile_path, 'r') as f:
            self.content = f.read()
            self.lines = self.content.split('\n')
        
        return True

    def check_rules(self):
        """Run all security checks."""
        for rule in RULES:
            # Pattern-based checks
            if rule['pattern']:
                for i, line in enumerate(self.lines, 1):
                    if re.search(rule['pattern'], line, re.IGNORECASE):
                        self.findings.append({
                            'rule_id': rule['id'],
                            'rule_name': rule['name'],
                            'severity': rule['severity'],
                            'line': i,
                            'content': line.strip(),
                            'description': rule['description'],
                            'remediation': rule['remediation']
                        })
            
            # Special checks
            if rule['id'] == 'DKR-002':  # USER check
                has_user = any(line.strip().startswith('USER') for line in self.lines)
                if not has_user:
                    self.findings.append({
                        'rule_id': rule['id'],
                        'rule_name': rule['name'],
                        'severity': rule['severity'],
                        'line': 0,
                        'content': 'N/A',
                        'description': rule['description'],
                        'remediation': rule['remediation']
                    })
            
            if rule['id'] == 'DKR-004':  # HEALTHCHECK
                has_health = any('HEALTHCHECK' in line for line in self.lines)
                if not has_health:
                    self.findings.append({
                        'rule_id': rule['id'],
                        'rule_name': rule['name'],
                        'severity': rule['severity'],
                        'line': 0,
                        'content': 'N/A',
                        'description': rule['description'],
                        'remediation': rule['remediation']
                    })

    def check_dockerignore(self):
        """Check if .dockerignore exists."""
        dockerignore = self.dockerfile_path.parent / '.dockerignore'
        if not dockerignore.exists():
            rule = next(r for r in RULES if r['id'] == 'DKR-006')
            self.findings.append({
                'rule_id': rule['id'],
                'rule_name': rule['name'],
                'severity': rule['severity'],
                'line': 0,
                'content': '.dockerignore not found',
                'description': rule['description'],
                'remediation': rule['remediation']
            })

    def generate_report(self):
        """Generate security report."""
        console.print(Panel.fit(
            f"[bold cyan]Dockerfile Security Audit[/bold cyan]\n"
            f"File: {self.dockerfile_path}\n"
            f"Lines: {len(self.lines)}\n"
            f"Findings: {len(self.findings)}"
        ))

        if not self.findings:
            console.print("[green]No security issues found! Great job![/green]")
            return

        # Severity summary
        severity_counts = {}
        for f in self.findings:
            severity_counts[f['severity']] = severity_counts.get(f['severity'], 0) + 1

        console.print("\n[bold]Severity Summary:[/bold]")
        for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            count = severity_counts.get(sev, 0)
            color = {'CRITICAL': 'red', 'HIGH': 'orange3', 'MEDIUM': 'yellow', 'LOW': 'blue'}[sev]
            if count > 0:
                console.print(f"  [{color}]{sev}: {count}[/{color}]")

        # Detailed findings
        console.print("\n[bold]Detailed Findings:[/bold]")
        table = Table()
        table.add_column("ID", style="cyan", width=10)
        table.add_column("Severity", style="bold", width=10)
        table.add_column("Rule", style="white", width=30)
        table.add_column("Line", style="yellow", width=6)
        table.add_column("Description", style="green")

        for finding in self.findings:
            sev_color = {'CRITICAL': 'red', 'HIGH': 'orange3', 'MEDIUM': 'yellow', 'LOW': 'blue'}[finding['severity']]
            table.add_row(
                finding['rule_id'],
                f"[{sev_color}]{finding['severity']}[/{sev_color}]",
                finding['rule_name'],
                str(finding['line']),
                finding['description']
            )

        console.print(table)

        # Remediation advice
        console.print("\n[bold cyan]Remediation Steps:[/bold cyan]")
        for finding in self.findings:
            console.print(f"  [{finding['rule_id']}] {finding['remediation']}")

        # Security score
        score = max(0, 100 - len(self.findings) * 5)
        score_color = "green" if score >= 80 else "yellow" if score >= 60 else "red"
        console.print(f"\n[bold]Security Score: [{score_color}]{score}/100[/{score_color}][/bold]")


def main():
    parser = argparse.ArgumentParser(description='Dockerfile Security Checker')
    parser.add_argument('--dockerfile', default='Dockerfile', help='Path to Dockerfile')
    parser.add_argument('--dir', help='Directory to scan for Dockerfiles')
    args = parser.parse_args()

    console.print("[bold]MAPELEAD Container Security Lab[/bold]")
    console.print("Dockerfile Security Checker\n")

    if args.dir:
        dockerfiles = list(Path(args.dir).rglob('Dockerfile*'))
        for df in dockerfiles:
            console.print(f"\n[bold]Scanning: {df}[/bold]")
            checker = DockerfileChecker(df)
            if checker.load():
                checker.check_rules()
                checker.check_dockerignore()
                checker.generate_report()
    else:
        checker = DockerfileChecker(args.dockerfile)
        if checker.load():
            checker.check_rules()
            checker.check_dockerignore()
            checker.generate_report()


if __name__ == "__main__":
    main()
