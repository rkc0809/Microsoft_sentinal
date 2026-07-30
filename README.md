# Microsoft Sentinel SOC Monitoring & Incident Detection Lab

## Overview

This project demonstrates hands-on experience with **Microsoft Sentinel**, Microsoft's cloud-native SIEM and SOAR platform, through the deployment of a SOC monitoring lab in Azure.

The objective of this lab was to understand the complete SOC workflow, including log ingestion, threat detection, alert creation, automation, and incident response using Microsoft Sentinel.

---

## Architecture

```
Windows Endpoint
        │
Azure Arc
        │
Azure Monitor Agent
        │
Log Analytics Workspace
        │
Microsoft Sentinel
        │
Analytics Rules
        │
Action Groups
        │
Logic App Playbook
        │
Email Notifications
```

---

# Lab Environment

| Component | Technology |
|------------|------------|
| SIEM | Microsoft Sentinel |
| Cloud Platform | Microsoft Azure |
| Log Storage | Log Analytics Workspace |
| Endpoint | Windows 10 |
| Endpoint Onboarding | Azure Arc |
| Monitoring Agent | Azure Monitor Agent (AMA) |
| Automation | Logic Apps |
| Notification | Action Groups |
| Testing | Postman |

---

# Project Objectives

- Deploy Microsoft Sentinel in Azure
- Onboard Windows endpoint using Azure Arc
- Collect Windows security telemetry
- Analyze logs using Kusto Query Language (KQL)
- Simulate security events
- Create analytics rules
- Configure automated alert notifications
- Understand the SOC monitoring workflow

---

# Environment Setup

Successfully onboarded a Windows machine into Azure using **Azure Arc**.

Configured:

- Azure Arc
- Azure Monitor Agent
- Log Analytics Workspace
- Microsoft Sentinel

This enabled centralized collection of Windows security logs for monitoring and investigation.

---

# Log Collection

Collected the following Windows logs:

- Security Logs
- System Logs
- Application Logs

These logs were ingested into Microsoft Sentinel through Azure Monitor Agent.

---

# Threat Simulation

To generate realistic security events, the following activities were performed:

- Failed Windows login attempts
- DNS resolution failures
- Windows service creation
- Custom application log generation
- Test HTTP requests using Postman

These events were successfully ingested into Sentinel for analysis.

---

# Analytics & Detection

Created Analytics Rules to detect suspicious activities including:

- Repeated DNS failures
- Authentication failures
- Service creation events
- Custom application errors

Alerts were automatically generated when predefined thresholds were exceeded.

---

# Automation

Configured Microsoft Sentinel SOAR capabilities.

Implemented:

- Action Groups
- Email Notifications
- Logic App Playbook
- Webhook Integration

Verified the complete workflow:

```
Threat Activity

↓

Log Ingestion

↓

Analytics Rule

↓

Alert Generated

↓

Action Group

↓

Logic App

↓

Email Notification
```

---

# Testing & Validation

Validated the deployment by:

- Triggering alerts using Postman
- Generating Windows Event Logs
- Simulating failed authentication
- Creating DNS lookup failures
- Monitoring alert generation inside Sentinel
- Confirming automated email notifications

---

# KQL Queries

## Log Volume Overview

```kql
Syslog_CL
| extend CleanMessage = replace_regex(Message, @"#033\[[0-9;]*m", "")
| extend LogType =
    case(
        CleanMessage contains "Calculated price", "Price Calculation",
        CleanMessage contains "keepalive", "Keepalive",
        CleanMessage contains "error" or CleanMessage contains "failed", "System Error",
        "Other"
    )
| summarize Count=count() by bin(TimeGenerated,1m), LogType
| render timechart
```

---

## Keepalive Monitoring

```kql
Syslog_CL
| extend CleanMessage = replace_regex(Message, @"#033\[[0-9;]*m", "")
| where CleanMessage contains "keepalive"
| project TimeGenerated, Computer, CleanMessage
| order by TimeGenerated desc
```

---

## System Errors

```kql
Syslog_CL
| extend CleanMessage = replace_regex(Message, @"#033\[[0-9;]*m", "")
| where CleanMessage contains "error"
    or CleanMessage contains "failed"
| project TimeGenerated, Computer, CleanMessage
| order by TimeGenerated desc
```

---

## Failed Logon Detection

```kql
SecurityEvent
| where EventID == 4625
| summarize FailedAttempts=count() by Account, Computer, IpAddress
| where FailedAttempts >= 5
| order by FailedAttempts desc
```

---

## Successful Logons

```kql
SecurityEvent
| where EventID == 4624
| project TimeGenerated, Account, Computer, IpAddress, LogonTypeName
| order by TimeGenerated desc
```

---

## Privileged Group Membership Changes

```kql
SecurityEvent
| where EventID in (4728,4732,4756)
| project TimeGenerated,
          SubjectAccount,
          MemberName,
          TargetUserName,
          Computer
```

---

## PowerShell Execution Monitoring

```kql
SecurityEvent
| where EventID == 4688
| where Process has "powershell.exe"
| project TimeGenerated,
          Account,
          Process,
          CommandLine,
          Computer
```

---

## Suspicious Encoded PowerShell Commands

```kql
SecurityEvent
| where EventID == 4688
| where CommandLine contains "-enc"
    or CommandLine contains "-EncodedCommand"
| project TimeGenerated,
          Account,
          Computer,
          CommandLine
```

---

## Service Creation Detection

```kql
SecurityEvent
| where EventID == 4697
| project TimeGenerated,
          ServiceName,
          Account,
          Computer
```

---

## Account Lockout Monitoring

```kql
SecurityEvent
| where EventID == 4740
| project TimeGenerated,
          TargetUserName,
          CallerComputerName
```

---

## RDP Logon Detection

```kql
SecurityEvent
| where EventID == 4624
| where LogonType == 10
| project TimeGenerated,
          Account,
          Computer,
          IpAddress
```

---

## MITRE ATT&CK Mapping

| Detection | ATT&CK Technique |
|------------|------------------|
| Failed Logon | T1110 - Brute Force |
| PowerShell | T1059.001 |
| Service Creation | T1543.003 |
| RDP Login | T1021.001 |
| Account Discovery | T1087 |
| Account Lockout | T1110 |

---

# Skills Demonstrated

- Microsoft Sentinel
- Azure Arc
- Azure Monitor Agent
- Log Analytics Workspace
- Kusto Query Language (KQL)
- Microsoft Logic Apps
- Action Groups
- Threat Detection
- SOC Monitoring
- Incident Investigation
- Windows Event Analysis
- SIEM Operations
- Security Analytics
- Cloud Security Monitoring

---

# Learning Outcomes

This project provided hands-on experience with the complete Microsoft Sentinel SOC workflow, including endpoint onboarding, centralized log collection, KQL-based threat hunting, analytics rule creation, automated alerting, and SOAR playbooks. It strengthened practical skills in SIEM operations, cloud security monitoring, and incident investigation using Microsoft Azure.
