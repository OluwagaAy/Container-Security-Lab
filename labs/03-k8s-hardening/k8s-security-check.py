#!/usr/bin/env python3
"""
Kubernetes Security Checker
Audits Kubernetes manifests and cluster configurations for security issues
Part of MAPELEAD Container Security Lab

Usage:
    python k8s-security-check.py --manifest deployment.yaml
    python k8s-security-check.py --dir ./manifests/
"""

import yaml
import argparse
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

console = Console()

K8S_RULES = [
    {
        'id': 'K8S-001',
        'name': 'Container Running as Root',
        'severity': 'HIGH',
        'check': lambda spec: not spec.get('securityContext', {}).get('runAsNonRoot', False),
        'remediation': 'Set securityContext.runAsNonRoot: true'
    },
    {
        'id': 'K8S-002',
        'name': 'No Resource Limits',
        'severity': 'MEDIUM',
        'check': lambda spec: 'resources' not in spec or not spec['resources'].get('limits'),
        'remediation': 'Set resources.limits.cpu and resources.limits.memory'
    },
    {
        'id': 'K8S-003',
        'name': 'Privileged Container',
        'severity': 'CRITICAL',
        'check': lambda spec: spec.get('securityContext', {}).get('privileged', False),
        'remediation': 'Remove privileged: true, use capabilities instead'
    },
    {
        'id': 'K8S-004',
        'name': 'Host PID Namespace',
        'severity': 'HIGH',
        'check': lambda spec, pod_spec=False: pod_spec and spec.get('hostPID', False),
        'remediation': 'Remove hostPID: true or set to false'
    },
    {
        'id': 'K8S-005',
        'name': 'Host Network Namespace',
        'severity': 'HIGH',
        'check': lambda spec, pod_spec=False: pod_spec and spec.get('hostNetwork', False),
        'remediation': 'Remove hostNetwork: true or set to false'
    },
    {
        'id': 'K8S-006',
        'name': 'Writable Root Filesystem',
        'severity': 'MEDIUM',
        'check': lambda spec: not spec.get('securityContext', {}).get('readOnlyRootFilesystem', False),
        'remediation': 'Set securityContext.readOnlyRootFilesystem: true'
    },
    {
        'id': 'K8S-007',
        'name': 'No Security Context',
        'severity': 'MEDIUM',
        'check': lambda spec: 'securityContext' not in spec,
        'remediation': 'Add securityContext to container spec'
    },
    {
        'id': 'K8S-008',
        'name': 'Using Latest Tag',
        'severity': 'MEDIUM',
        'check': lambda spec: ':latest' in spec.get('image', ''),
        'remediation': 'Pin image to specific version tag'
    },
    {
        'id': 'K8S-009',
        'name': 'Secrets in Environment Variables',
        'severity': 'CRITICAL',
        'check': lambda spec: any(
            any(kw in env.get('name', '').upper() for kw in ['PASSWORD', 'SECRET', 'KEY', 'TOKEN'])
            for env in spec.get('env', [])
        ),
        'remediation': 'Use Kubernetes Secrets instead of env vars'
    },
    {
        'id': 'K8S-010',
        'name': 'Missing Liveness Probe',
        'severity': 'LOW',
        'check': lambda spec: 'livenessProbe' not in spec,
        'remediation': 'Add livenessProbe for health checking'
    }
]


class K8SSecurityChecker:
    def __init__(self):
        self.findings = []

    def check_manifest(self, filepath):
        """Check a Kubernetes manifest file."""
        try:
            with open(filepath, 'r') as f:
                docs = list(yaml.safe_load_all(f))
            
            for doc in docs:
                if not doc or not isinstance(doc, dict):
                    continue
                
                kind = doc.get('kind', '')
                spec = doc.get('spec', {})
                
                if kind in ['Deployment', 'Pod', 'StatefulSet', 'DaemonSet', 'ReplicaSet']:
                    self._check_workload(doc, filepath)
                elif kind == 'Service':
                    self._check_service(doc, filepath)
                    
        except Exception as e:
            console.print(f"[red]Error parsing {filepath}: {e}[/red]")

    def _check_workload(self, doc, filepath):
        """Check workload resources."""
        kind = doc.get('kind', '')
        metadata = doc.get('metadata', {})
        spec = doc.get('spec', {})
        
        # Get template spec
        template_spec = spec.get('template', {}).get('spec', spec)
        containers = template_spec.get('containers', [])
        
        # Check pod-level security
        for rule in K8S_RULES:
            if rule['id'] in ['K8S-004', 'K8S-005']:
                if rule['check'](template_spec, pod_spec=True):
                    self.findings.append({
                        'rule_id': rule['id'],
                        'rule_name': rule['name'],
                        'severity': rule['severity'],
                        'resource': f"{kind}/{metadata.get('name', 'unknown')}",
                        'file': filepath,
                        'remediation': rule['remediation']
                    })
        
        # Check container-level security
        for container in containers:
            for rule in K8S_RULES:
                if rule['id'] not in ['K8S-004', 'K8S-005']:
                    try:
                        if rule['check'](container):
                            self.findings.append({
                                'rule_id': rule['id'],
                                'rule_name': rule['name'],
                                'severity': rule['severity'],
                                'resource': f"{kind}/{metadata.get('name', 'unknown')}/{container.get('name', 'unknown')}",
                                'file': filepath,
                                'remediation': rule['remediation']
                            })
                    except:
                        pass

    def _check_service(self, doc, filepath):
        """Check service resources."""
        spec = doc.get('spec', {})
        service_type = spec.get('type', 'ClusterIP')
        
        if service_type == 'NodePort':
            self.findings.append({
                'rule_id': 'K8S-011',
                'rule_name': 'NodePort Service Exposed',
                'severity': 'MEDIUM',
                'resource': f"Service/{doc.get('metadata', {}).get('name', 'unknown')}",
                'file': filepath,
                'remediation': 'Use ClusterIP with Ingress or LoadBalancer instead'
            })

    def generate_report(self):
        """Generate security report."""
        console.print(Panel.fit(
            f"[bold cyan]Kubernetes Security Audit[/bold cyan]\n"
            f"Total Findings: {len(self.findings)}"
        ))

        if not self.findings:
            console.print("[green]No security issues found![/green]")
            return

        table = Table()
        table.add_column("ID", style="cyan", width=10)
        table.add_column("Severity", style="bold", width=10)
        table.add_column("Rule", style="white", width=35)
        table.add_column("Resource", style="yellow")

        for finding in self.findings:
            sev_color = {'CRITICAL': 'red', 'HIGH': 'orange3', 'MEDIUM': 'yellow', 'LOW': 'blue'}[finding['severity']]
            table.add_row(
                finding['rule_id'],
                f"[{sev_color}]{finding['severity']}[/{sev_color}]",
                finding['rule_name'],
                finding['resource']
            )

        console.print(table)
        
        console.print("\n[bold cyan]Remediation:[/bold cyan]")
        for finding in self.findings:
            console.print(f"  [{finding['rule_id']}] {finding['remediation']}")


def main():
    parser = argparse.ArgumentParser(description='Kubernetes Security Checker')
    parser.add_argument('--manifest', help='Path to Kubernetes manifest')
    parser.add_argument('--dir', help='Directory containing manifests')
    args = parser.parse_args()

    console.print("[bold]MAPELEAD Container Security Lab[/bold]")
    console.print("Kubernetes Security Checker\n")

    checker = K8SSecurityChecker()

    if args.dir:
        for manifest in Path(args.dir).rglob('*.yaml'):
            checker.check_manifest(manifest)
    elif args.manifest:
        checker.check_manifest(args.manifest)

    checker.generate_report()


if __name__ == "__main__":
    main()
