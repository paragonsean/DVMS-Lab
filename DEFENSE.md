# DEFENSE.md — Hardening the DVMS Cluster

## Overview

This document details how the Damn Vulnerable Microservices (DVMS) lab was hardened from an insecure flat-network deployment to a defense-in-depth Kubernetes configuration. Each section maps vulnerabilities to specific mitigations.

---

## 1. Vulnerabilities Implemented

| Service | OWASP API Category | Key Vulnerability |
|---------|-------------------|-------------------|
| user-service | API2: Broken Authentication | Weak JWT secret, no expiry, plaintext passwords, no lockout |
| order-service | API1: Broken Object Level Authorization (BOLA) | Any user can access/modify any order, no ownership checks |
| admin-service | API8: Injection | SQL injection in log search, command injection in diagnostics |

---

## 2. Infrastructure Vulnerabilities (Before Hardening)

### Container Level
- **Running as root**: All containers run as UID 0
- **Privileged mode**: admin-service runs with `privileged: true`
- **No resource limits**: Containers can consume unbounded CPU/memory (DoS risk)
- **Writable filesystem**: Attackers can drop tools/backdoors into containers
- **Unnecessary packages**: admin-service includes `ping`, `curl`, `netcat` (useful for lateral movement)

### Network Level
- **Flat network**: All services can communicate freely with each other
- **No egress controls**: Compromised pods can reach the internet (data exfiltration)
- **No ingress filtering**: Any pod can initiate connections to any other pod

### Kubernetes Level
- **No Pod Security Admission**: Namespace allows privileged pods
- **Service account token mounted**: Pods can query the Kubernetes API
- **No security context**: Default allows privilege escalation
- **No Seccomp profile**: Full syscall access available

---

## 3. Hardening Applied

### 3.1 Pod Security Admissions (PSA)

**File**: `k8s/hardened/namespace.yaml`

Applied the `restricted` Pod Security Standard at the namespace level:

```yaml
labels:
  pod-security.kubernetes.io/enforce: restricted
  pod-security.kubernetes.io/audit: restricted
  pod-security.kubernetes.io/warn: restricted
```

**What this prevents**:
- Privileged containers
- Host namespace sharing
- Privilege escalation
- Running as root
- Containers without Seccomp profiles

**CompTIA Relevance**: Maps to *Principle of Least Privilege* and *Defense in Depth*.

### 3.2 Network Policies (Microsegmentation)

**File**: `k8s/hardened/network-policies.yaml`

Implemented a **default-deny** posture with explicit allow rules:

| Source | Destination | Port | Justification |
|--------|------------|------|---------------|
| order-service | user-service | 5001 | Token verification |
| admin-service | user-service | 5001 | User management |
| admin-service | order-service | 5002 | Order oversight |
| All pods | kube-dns | 53/UDP | DNS resolution |

**What this prevents**:
- Lateral movement from a compromised pod
- SSRF attacks reaching internal services
- Data exfiltration to external hosts
- admin-service command injection calling out to attacker infrastructure

**CompTIA Relevance**: Maps to *Network Segmentation*, *Zero Trust Architecture*, *Microsegmentation*.

### 3.3 Container Hardening

**File**: `k8s/hardened/hardened-deployments.yaml`

Applied per-container security controls:

```yaml
securityContext:
  runAsNonRoot: true
  runAsUser: 1000
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities:
    drop: ["ALL"]
  seccompProfile:
    type: RuntimeDefault
```

**What this prevents**:
- Container breakout via privilege escalation
- Persistence through filesystem modification
- Kernel exploitation via unnecessary syscalls
- Capability-based attacks (CAP_NET_RAW, CAP_SYS_ADMIN, etc.)

### 3.4 Resource Limits

```yaml
resources:
  requests:
    memory: "64Mi"
    cpu: "50m"
  limits:
    memory: "128Mi"
    cpu: "200m"
```

**What this prevents**:
- Denial of Service via resource exhaustion
- Crypto-mining in compromised containers
- Noisy neighbor problems

### 3.5 Service Account Restrictions

```yaml
automountServiceAccountToken: false
```

**What this prevents**:
- Kubernetes API enumeration from compromised pods
- RBAC escalation attacks
- Cluster-level lateral movement

---

## 4. Attack Scenarios: Before vs After

### Scenario A: SQL Injection → Lateral Movement

**Before hardening**:
1. Attacker exploits SQLi in admin-service `/api/admin/logs?action=' UNION SELECT...`
2. Dumps credentials from config table
3. Uses command injection to install `kubectl`
4. Queries Kubernetes API using mounted service account
5. Pivots to other pods

**After hardening**:
1. SQLi still works (application-layer vuln) — but...
2. Read-only filesystem prevents tool installation
3. No service account token available
4. Network policy blocks egress to K8s API
5. Seccomp profile limits syscalls available

### Scenario B: BOLA → Data Exfiltration

**Before hardening**:
1. Attacker accesses `/api/orders/1` through `/api/orders/999`
2. Dumps all order data including credit card info
3. Exfiltrates via outbound HTTP to attacker server

**After hardening**:
1. BOLA still works (application-layer vuln) — but...
2. Network policy blocks all egress except to user-service
3. No internet-bound traffic allowed
4. Resource limits prevent large-scale automated scraping

---

## 5. What's NOT Fixed (Application Layer)

Infrastructure hardening **does not fix** the application vulnerabilities. These require code changes:

| Vulnerability | Required Fix |
|--------------|-------------|
| Weak JWT | Use RS256 with key rotation, add expiry, validate aud/iss |
| Plaintext passwords | Use bcrypt/argon2 with salt |
| BOLA | Middleware that checks `token.user_id == resource.owner_id` |
| SQL Injection | Parameterized queries / ORM |
| Command Injection | Remove shell=True, use allowlist for inputs |
| SSRF | URL validation, deny private IP ranges |

**Key takeaway**: Defense in depth means infrastructure controls **limit blast radius** even when application code is vulnerable.

---

## 6. CompTIA Security+ Mapping

| Hardening Control | CompTIA Objective |
|-------------------|------------------|
| Network Policies | 3.3 - Network segmentation |
| Pod Security Admission | 2.1 - Security concepts (least privilege) |
| Resource Limits | 1.4 - Availability controls |
| Read-only FS | 3.4 - Hardening techniques |
| Seccomp Profiles | 3.4 - Endpoint security |
| Default-deny | 4.5 - Zero trust |
| Service account restriction | 2.4 - Authentication & authorization |

---

## How to Run

```bash
# Vulnerable version (flat network, no controls)
kubectl apply -f k8s/base/

# Hardened version (network policies, PSA, security contexts)
kubectl apply -f k8s/hardened/
```

Compare behavior by running the exploit scripts in `scripts/` against each deployment.
