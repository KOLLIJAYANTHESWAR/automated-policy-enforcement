# Automated Policy Enforcement Framework for Secure Infrastructure-as-Code

A Terraform-based **DevSecOps policy-enforcement framework** that automatically evaluates infrastructure before deployment against security, compliance, and cost/governance policies, blocks unsafe deployments, and generates actionable violation evidence.

---

## 📌 Overview

Infrastructure-as-Code (IaC) allows cloud infrastructure to be defined and deployed using code. While this improves consistency and automation, an incorrectly configured Terraform resource can introduce security, compliance, or governance risks.

This project provides a **pre-deployment policy-enforcement layer** for Terraform.

The framework takes Terraform infrastructure, evaluates the resulting Terraform execution plan against predefined policies using **Open Policy Agent (OPA), Rego, and Conftest**, and produces a deployment decision.

```text
Terraform Configuration
        ↓
Terraform Validate
        ↓
Terraform Plan
        ↓
Terraform Plan JSON
        ↓
OPA + Rego + Conftest
        ↓
Policy Evaluation
        ↓
   ┌────┴────┐
   ↓         ↓
 PASS       FAIL
   ↓         ↓
Continue   Block
Deployment Deployment
             +
          Violation
           Report
```

The core idea is:

> **Policy → Resource → Decision → Evidence**

---

## 🎯 Problem Statement

Terraform makes cloud infrastructure deployment fast and repeatable. However, the same automation can make it easy to deploy infrastructure containing insecure or non-compliant configurations.

Examples include:

* Publicly accessible storage
* Security groups allowing unrestricted network access
* SSH exposed to `0.0.0.0/0`
* Unencrypted storage
* Missing mandatory resource tags
* Resources deployed in unauthorized regions
* Unapproved resource configurations
* Infrastructure that violates organizational governance policies

Detecting these problems only after deployment can introduce unnecessary security and operational risk.

### Proposed approach

The framework shifts these checks to the **pre-deployment stage**.

Instead of:

```text
Terraform
    ↓
AWS
    ↓
Insecure infrastructure
    ↓
Detection
    ↓
Remediation
```

the framework implements:

```text
Terraform
    ↓
Policy Enforcement
    ↓
❌ Violation
    ↓
Deployment Blocked
    ↓
Remediation
```

This follows the **shift-left DevSecOps** approach by introducing security and governance checks earlier in the infrastructure lifecycle.

---

# 🏗️ System Architecture

```text
                         DEVELOPER
                             │
                             ▼
                  Terraform Configuration
                         (.tf files)
                             │
                             ▼
                       Git Repository
                             │
                             ▼
                      GitHub Actions
                             │
                             ▼
                    Terraform Validate
                             │
                             ▼
                     Terraform Plan
                             │
                             ▼
                   Terraform Plan JSON
                             │
                             ▼
              ┌──────────────────────────┐
              │   POLICY ENFORCEMENT     │
              │          LAYER           │
              │                          │
              │       OPA + Rego         │
              │       + Conftest         │
              └────────────┬─────────────┘
                           │
              ┌────────────┼────────────┐
              ▼            ▼            ▼
          Security     Compliance    Cost /
           Policies      Policies    Governance
              │            │            │
              └────────────┼────────────┘
                           ▼
                    POLICY DECISION
                       │       │
                     PASS     FAIL
                       │       │
                       ▼       ▼
                  Continue   Block
                  Pipeline   Deployment
                       │       │
                       │       ▼
                       │   Violation
                       │     Report
                       │
                       ▼
                 AWS / LocalStack
```

---

# 🔄 How the Framework Works

## 1. Terraform Configuration

A developer defines cloud infrastructure using Terraform.

Example:

```hcl
resource "aws_security_group" "web" {
  name = "web-security-group"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
```

The configuration contains unrestricted SSH access.

---

## 2. Terraform Validation

The configuration is first validated to identify Terraform configuration errors.

```bash
terraform validate
```

---

## 3. Terraform Plan

Terraform generates an execution plan describing the infrastructure that is going to be created, modified, or destroyed.

```bash
terraform plan -out=tfplan
```

---

## 4. Terraform Plan JSON

The execution plan is converted into structured JSON.

```bash
terraform show -json tfplan > terraform-plan.json
```

The framework evaluates the **planned infrastructure state** rather than relying only on raw Terraform source-code syntax.

```text
Terraform Code
      ↓
Terraform Plan
      ↓
Terraform Plan JSON
      ↓
Policy Evaluation
```

This provides structured information about the resources Terraform is planning to provision.

---

# 🛡️ Policy Enforcement Layer

The policy enforcement layer uses:

* **Open Policy Agent (OPA)**
* **Rego**
* **Conftest**

Policies are represented as code and evaluated against the Terraform plan.

```text
Terraform Plan JSON
        ↓
     Conftest
        ↓
      OPA
        ↓
      Rego
        ↓
 Policy Evaluation
        ↓
   PASS / FAIL
```

The final decision is deterministic:

```text
Same Input + Same Policy = Same Decision
```

The framework does not depend on an AI/LLM to make the core security decision.

---

# 🔐 Policy Categories

The framework organizes policies into three major categories.

## Security Policies

Security policies identify potentially insecure infrastructure configurations.

Examples:

* Prevent public S3 access
* Prevent unrestricted SSH access
* Require storage encryption
* Restrict security-group ingress
* Enforce required security configurations

Example:

```text
Policy ID: NET-SEC-002
Category: Security
Severity: CRITICAL

Resource:
aws_security_group.web

Violation:
SSH exposed to 0.0.0.0/0

Result:
FAIL
```

---

## Compliance Policies

Compliance policies enforce organizational infrastructure requirements.

Examples:

* Mandatory resource tags
* Approved deployment regions
* Required metadata
* Required security configurations
* Organizational infrastructure requirements

Example:

```text
Policy ID: CMP-001
Category: Compliance

Resource:
aws_instance.web

Violation:
Required tag "Environment" is missing

Result:
FAIL
```

---

## Cost / Governance Policies

Governance policies enforce organizational and operational constraints.

Examples:

* Restrict disallowed resource types
* Restrict unapproved configurations
* Require cost-management tags
* Enforce resource restrictions

These policies are intended to control infrastructure usage and organizational standards.

---

# 🚦 Policy Decision

After evaluating the policies, the framework produces one of two primary outcomes.

## ✅ PASS

When the infrastructure satisfies the required policies:

```text
================================
SECURE-IAC POLICY CHECK
================================

Status: PASSED

All required policies satisfied.

Decision:
DEPLOYMENT ALLOWED
```

The pipeline can continue toward deployment.

---

## ❌ FAIL

When one or more policies are violated:

```text
================================
SECURE-IAC POLICY CHECK
================================

Status: BLOCKED

Policy:
NET-SEC-002

Category:
Security

Severity:
CRITICAL

Resource:
aws_security_group.web

Violation:
SSH exposed to 0.0.0.0/0

Decision:
DEPLOYMENT BLOCKED
```

The developer can then correct the Terraform configuration and run the validation again.

---

# 📋 Violation Evidence

The framework is designed to provide actionable evidence rather than simply returning a failure status.

A violation can contain:

```text
Policy ID
Category
Severity
Affected Resource
Violation
Recommended Remediation
Decision
```

Example:

```text
Policy
   ↓
Resource
   ↓
Violation
   ↓
Severity
   ↓
Remediation
   ↓
Decision
```

This allows developers to understand:

> **What failed → Where it failed → How serious it is → How to fix it**

---

# 🔁 FAIL → FIX → PASS

One of the primary demonstrations of the framework is the complete remediation cycle.

### Step 1 — Insecure Infrastructure

```text
Public S3
+
Open SSH
+
Missing Encryption
```

### Step 2 — Policy Evaluation

```text
Terraform
    ↓
Plan
    ↓
Policy Evaluation
    ↓
❌ FAIL
```

### Step 3 — Deployment Blocked

```text
❌ Deployment BLOCKED

Violation Report Generated
```

### Step 4 — Developer Fixes Configuration

```text
Public S3 → Private
SSH → Restricted
Encryption → Enabled
```

### Step 5 — Policy Evaluation Again

```text
Terraform
    ↓
Plan
    ↓
Policy Evaluation
    ↓
✅ PASS
    ↓
Deployment Allowed
```

---

# ⚙️ CI/CD Integration

The framework is designed to integrate with **GitHub Actions**.

```text
Developer
    ↓
Git Push / Pull Request
    ↓
GitHub Actions
    ↓
Terraform Validate
    ↓
Terraform Plan
    ↓
Terraform Plan JSON
    ↓
OPA / Rego / Conftest
    ↓
Policy Decision
   /        \
 PASS       FAIL
  ↓           ↓
Continue    Block
Pipeline    Deployment
```

This allows policy enforcement to become part of the development workflow.

The CI/CD pipeline can prevent infrastructure changes that violate defined policies from progressing toward deployment.

---

# 🧪 Testing Strategy

The framework uses controlled Terraform configurations to validate policy behavior.

Both compliant and non-compliant configurations are required.

| Scenario              | Expected Result |
| --------------------- | --------------- |
| Private S3            | PASS            |
| Public S3             | FAIL            |
| Restricted SSH        | PASS            |
| Open SSH              | FAIL            |
| Encryption enabled    | PASS            |
| Encryption missing    | FAIL            |
| Required tags present | PASS            |
| Required tags missing | FAIL            |
| Approved region       | PASS            |
| Unauthorized region   | FAIL            |

Each policy should have corresponding positive and negative test cases.

```text
Positive Test
    ↓
Expected PASS
    ↓
Actual PASS
```

```text
Negative Test
    ↓
Expected FAIL
    ↓
Actual FAIL
```

---

# 📊 Evaluation

The framework will be evaluated using controlled experiments rather than relying only on demonstrations.

Planned evaluation metrics include:

### Detection Rate

Measures how many known policy violations are correctly detected.

```text
Detection Rate =
Correctly Detected Violations
──────────────────────────── × 100
Total Violations
```

### False Positive Rate

Measures how frequently compliant infrastructure is incorrectly identified as violating a policy.

### Block Rate

Measures how effectively policy-violating deployment attempts are blocked.

### Policy Coverage

Measures the extent to which defined infrastructure requirements are covered by implemented policies.

### Pipeline Overhead

Measures the additional execution time introduced by policy evaluation.

> **Evaluation results will be based on actual experiments and will not be fabricated or predetermined.**

---

# 🌐 Execution Environment

The framework can use:

### LocalStack

LocalStack provides a controlled AWS-like environment for development and testing.

This allows infrastructure experiments to be performed without requiring every test to deploy resources to a live AWS environment.

### AWS

AWS can be used for selected real-cloud deployment and demonstration scenarios where required.

---

# 🛠️ Technology Stack

| Technology              | Role                             |
| ----------------------- | -------------------------------- |
| **Terraform**           | Infrastructure-as-Code           |
| **Terraform Plan**      | Infrastructure execution plan    |
| **Terraform Plan JSON** | Structured policy input          |
| **OPA**                 | Policy evaluation engine         |
| **Rego**                | Policy-as-Code language          |
| **Conftest**            | Policy testing and validation    |
| **GitHub Actions**      | CI/CD automation                 |
| **LocalStack**          | Local AWS-like environment       |
| **AWS**                 | Cloud environment                |
| **Git / GitHub**        | Source control and collaboration |

---

# 📂 Repository Structure

```text
automated-policy-enforcement/
│
├── terraform/
│   ├── modules/
│   └── scenarios/
│       ├── compliant/
│       └── non-compliant/
│
├── policies/
│   ├── security/
│   ├── compliance/
│   └── governance/
│
├── tests/
│   ├── unit/
│   ├── integration/
│   └── evaluation/
│
├── scripts/
│
├── reports/
│
├── docs/
│   ├── requirements/
│   ├── architecture/
│   ├── tradeoffs/
│   └── testing/
│
├── .github/
│   ├── workflows/
│   │   └── policy-check.yml
│   └── CODEOWNERS
│
├── README.md
├── CONTRIBUTING.md
└── .gitignore
```

---

# 🎯 Project Objectives

The project focuses on the following objectives:

### Objective 1 — Policy-as-Code Library

Develop and validate a reusable policy library covering:

* Security
* Compliance
* Governance / cost controls

### Objective 2 — Automated Infrastructure Validation

Automatically evaluate Terraform infrastructure before deployment.

### Objective 3 — CI/CD Enforcement

Integrate policy validation into a CI/CD workflow so that policy violations can prevent deployment.

### Objective 4 — Violation Evidence

Generate structured evidence identifying:

* Policy
* Resource
* Violation
* Severity
* Remediation
* Decision

### Objective 5 — Experimental Evaluation

Evaluate the framework using controlled test cases and measurable metrics.

---

# 🧭 Development Roadmap

## Phase 1 — Policy Foundation

* [ ] Define functional requirements
* [ ] Define non-functional requirements
* [ ] Define policy categories
* [ ] Design policy IDs and severity levels
* [ ] Implement security policies
* [ ] Implement compliance policies
* [ ] Implement governance policies
* [ ] Create compliant Terraform scenarios
* [ ] Create non-compliant Terraform scenarios
* [ ] Write unit tests

## Phase 2 — Core Enforcement

* [ ] Terraform validation
* [ ] Terraform plan generation
* [ ] Plan JSON generation
* [ ] OPA integration
* [ ] Rego policies
* [ ] Conftest integration
* [ ] PASS/FAIL enforcement
* [ ] Violation reporting

## Phase 3 — CI/CD

* [ ] GitHub Actions workflow
* [ ] Automated pull-request validation
* [ ] Policy-based pipeline failure
* [ ] Evidence collection
* [ ] Reproducible execution environment

## Phase 4 — Evaluation

* [ ] Create evaluation scenarios
* [ ] Measure detection rate
* [ ] Measure false positive rate
* [ ] Measure block rate
* [ ] Measure policy coverage
* [ ] Measure pipeline overhead
* [ ] Analyze experimental results

## Phase 5 — Future Extensions

Potential future extensions may include:

* AI-assisted violation explanation
* Automated remediation suggestions
* Additional Terraform resources
* Extended policy libraries
* Advanced reporting

These are **extensions**, not requirements of the core framework.

---

# 🔒 Security Practices

The project follows secure development practices.

### Do not commit:

```text
❌ AWS credentials
❌ API keys
❌ Passwords
❌ Terraform state files
❌ Sensitive Terraform variables
❌ Sensitive plan artifacts
```

### Recommended practices:

```text
✓ Use environment variables or secure secrets
✓ Review policy changes through Pull Requests
✓ Keep Terraform state out of Git
✓ Validate infrastructure before deployment
✓ Maintain tests for policy changes
```

---

# 🔬 Research Positioning

The project is based on established concepts in:

* Infrastructure-as-Code
* DevSecOps
* Policy-as-Code
* Cloud security
* Infrastructure governance
* Automated compliance

The project does **not** claim to invent Terraform, OPA, Rego, or Policy-as-Code.

Its contribution is the implementation and evaluation of a focused enforcement workflow that combines:

```text
Terraform Plan
      +
Policy-as-Code
      +
Security
      +
Compliance
      +
Governance
      +
CI/CD Enforcement
      +
Resource-Level Evidence
      +
Reproducible Evaluation
```

The intended contribution can be summarized as:

> **A lightweight, deterministic and evidence-driven Terraform pre-deployment enforcement framework that unifies security, compliance and governance policies and converts policy decisions into CI/CD deployment gates with resource-level violation evidence and remediation guidance.**

---

# 👥 Team

| Member                  | Primary Responsibility                                                  |
| ----------------------- | ----------------------------------------------------------------------- |
| **Kolli Jayanth Eswar** | Core framework, architecture, Terraform workflow, CI/CD and integration |
| **Sujith Bikkina**      | Compliance and governance policy module                                 |
| **CHEKURI RUSHITHA**    | Testing, evaluation, metrics and reporting                              |
| **AMRUTHAM MANIDEEP**   | Security policy module                                                  |

**Project Guide:** J V N Ramesh Sir

---

# 🎓 Project Classification

| Category                | Description                                                         |
| ----------------------- | ------------------------------------------------------------------- |
| **Project Type**        | DevSecOps Framework                                                 |
| **Domain**              | Infrastructure-as-Code Security                                     |
| **Primary Platform**    | Terraform                                                           |
| **Policy Engine**       | OPA                                                                 |
| **Policy Language**     | Rego                                                                |
| **Policy Testing**      | Conftest                                                            |
| **Automation**          | GitHub Actions                                                      |
| **Testing Environment** | LocalStack / AWS                                                    |
| **Input**               | Terraform Configuration / Plan                                      |
| **Output**              | PASS / BLOCK + Violation Evidence                                   |
| **Primary Goal**        | Prevent insecure and non-compliant infrastructure before deployment |

---

# 🚀 Core Concept

The framework can ultimately be summarized as:

```text
                 TERRAFORM
                     │
                     ▼
              TERRAFORM PLAN
                     │
                     ▼
             PLAN JSON
                     │
                     ▼
        ┌──────────────────────┐
        │ POLICY ENFORCEMENT   │
        │                      │
        │ OPA + Rego           │
        │ + Conftest           │
        └──────────┬───────────┘
                   │
       ┌───────────┼───────────┐
       ▼           ▼           ▼
    Security   Compliance   Governance
       │           │           │
       └───────────┼───────────┘
                   ▼
              DECISION
             /        \
          PASS         FAIL
           │             │
           ▼             ▼
        DEPLOY         BLOCK
                         │
                         ▼
                  EVIDENCE + FIX
```

## **Policy → Resource → Decision → Evidence**

---

## 📌 Academic Project

**Automated Policy Enforcement Framework for Secure Infrastructure-as-Code**

Developed as an academic capstone project focused on **DevSecOps, Infrastructure-as-Code security, policy automation, and cloud infrastructure governance**.
