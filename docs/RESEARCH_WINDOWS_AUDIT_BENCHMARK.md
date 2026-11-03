# Comprehensive Research & Reverse Engineering: Automated Windows Security Benchmarks & Auditing Engine

## 1. Overview & Core Objective
Adding an **Automated PC Audit & Security Benchmark Checklist** module to ReconSpace (`Archive Win - PC Cleaner`).
The goal is to allow users to audit and evaluate their Windows PC posture against recognized industry baselines (CIS Benchmarks, Microsoft Security Compliance Toolkit Baselines, DISA STIGs) as well as custom desktop privacy & debloat checklists.

---

## 2. Critical Findings & Flaw Analysis of Prior Attempts

### 2.1 The "7.4% Compliance Disaster" on Standalone Windows 11
* In an experiment running Wazuh's 396 CIS Windows 11 rules (`cis_win11_enterprise.yml`) against a clean, fully patched Windows 11 workstation, the compliance score was **7.4% (Passed: 26, Failed: 323)**.
* **Why this happened**: In Windows, system security defaults (SMBv1 disabled, NTLMv2, telemetry levels, memory protections) are compiled into kernel and service binaries.
* The registry keys under `HKLM\SOFTWARE\Policies\...` are **ONLY** written when an Active Directory GPO or Intune MDM profile explicitly writes them.
* Naive benchmark parsers (like Wazuh SCA) treat a missing policy key as a compliance failure (`FAIL`).
* **Essential Solution**: The audit engine must implement a **3-state evaluation model**:
  1. `Explicit Policy` (Registry override)
  2. `Inherent OS Default` (Windows 11 factory baseline when key is absent)
  3. `Misconfigured` (Insecure explicit setting or non-compliant OS default)

### 2.2 Privilege Feasibility Matrix (Tested Live on Windows 11)
* **Non-Elevated Checks (~64% of controls)**:
  * SecureBoot state (`HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State -> UEFISecureBootEnabled`)
  * HVCI / Memory Integrity (`DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity`)
  * LSA Protection / RunAsPPL (`Control\Lsa\RunAsPPL`)
  * User Account Control (UAC) configuration (`Policies\System\EnableLUA`, `ConsentPromptBehaviorAdmin`)
  * Windows Defender status, Real-Time Protection, Signature Age, PUA (`root\Microsoft\Windows\Defender` -> `MSFT_MpComputerStatus`, `Get-MpPreference`)
  * Windows Firewall profiles (`StandardProfile\EnableFirewall`, `PublicProfile`, etc.)
  * SMBv1 protocol state
  * Password & Account Lockout policy (`net.exe accounts`)
  * VBS state (`root\Microsoft\Windows\DeviceGuard`)
  * RDP Network Level Authentication (NLA)
  * Explorer & Shell Security (Hidden file extensions `HideFileExt`, etc.)
  * Privacy & Telemetry (`AllowTelemetry`, Advertising ID, Start Menu Web Search)
* **Elevated-Only Checks (~36% of controls)**:
  * Advanced Audit Policies (`auditpol.exe /get /category:*` fails with `0x00000522` un-elevated)
  * BitLocker Volume Encryption (`Get-BitLockerVolume` / `Win32_EncryptableVolume` fails with `0x80041003`)
  * Hardware TPM details (`Win32_Tpm` fails with `0x80041003`)
  * User Rights Assignment (`secedit` or LSA privilege enumeration)
* **Engine Requirement**:
  * Rules must declare `requires_elevation: true | false`.
  * Un-elevated checks must return `REQUIRES_ELEVATION` (neutral/skip, not counted against user compliance percentage) with an upgrade badge in the UI.

### 2.3 Standalone vs. Domain Detection
* Many CIS checks execute Active Directory queries (e.g. `Get-ADDefaultDomainPasswordPolicy`).
* On standalone/home workstations, these cmdlets fail with `CommandNotFoundException`.
* The engine must check `(Get-CimInstance Win32_ComputerSystem).PartOfDomain` and dynamically branch or skip AD-specific rules.

### 2.4 Third-Party Antivirus Coexistence
* If a third-party AV is active (CrowdStrike, Bitdefender, SentinelOne), Windows Defender enters passive mode and `RealTimeProtectionEnabled` reports false.
* The engine must query `root\SecurityCenter2` (`AntiVirusProduct`) before penalizing Defender.

---

## 3. Reverse Engineering Breakdown of Existing Tools

1. **Wazuh SCA Engine**:
   - 859 statements in Windows 11 rulebook: 815 registry (`r:`), 44 commands (`c:`).
   - Multi-step validation: Key exists -> Value exists -> Value matches expected.
   - Limitation: Hard-coded for enterprise GPO pushed fleets; lacks default-state fallback.
2. **HotCakeX / Harden-Windows-Security**:
   - C# WinUI 3 architecture with `MUnit` verification strategies (`IVerifyGroupPolicy`, `IVerifyRegistry`, `WmiJsonVerificationStrategy`).
   - Uses Windows MDM WMI Bridge (`root\cimv2\mdm\dmmap`) to query Intune/MDM policies without relying purely on GPO registry keys.
   - Catalogs default OS baselines in `DefaultValues.json`.
3. **Microsoft Security Compliance Toolkit (SCT) & Policy Analyzer**:
   - Compares local Group Policy (`Registry.pol` binary PReg format) against official Microsoft baselines.
   - Direct XML format (`.PolicyRules`).
4. **GhostPack Seatbelt & Hardentools**:
   - Seatbelt uses P/Invoke (`LsaQueryInformationPolicy`, `LsaEnumerateAccountRights`) for non-CLI privilege checks.
   - Hardentools focuses on non-elevated attack surface reduction (disabling WSH, Office macros, Acrobat JS).

---

## 4. Benchmark Sources Available for Free
1. **CIS Workstation Benchmark (Windows 11 v3.0.0)** - Level 1 (Workstation), Level 2 (Enterprise), BitLocker.
2. **Microsoft Security Baselines (SCT 24H2 / 23H2)** - Official GPOs & `.PolicyRules`.
3. **DISA STIG (U.S. DoD)** - CAT I, CAT II, CAT III classifications.
4. **ReconSpace Privacy & Debloat Baseline** - Consumer privacy, telemetry, advertising ID, telemetry services, Cortana/Copilot, Bing search in shell.

---

## 5. Architectural Proposal for ReconSpace

### Curated Rule Schema (JSON)
```json
{
  "id": "cis-11-smbv1-disabled",
  "title": "Ensure 'Configure SMB v1 client driver' is set to 'Disabled'",
  "profile": "Level 1 - Workstation",
  "category": "Network & Protocols",
  "severity": "high",
  "requires_elevation": false,
  "rule": {
    "type": "registry",
    "hive": "HKLM",
    "key": "SYSTEM\\CurrentControlSet\\Services\\mrxsmb10",
    "value": "Start",
    "operator": "equals",
    "expected": 4,
    "default_if_missing": 4
  },
  "rationale": "SMBv1 is vulnerable to remote code execution (WannaCry/EternalBlue).",
  "remediation": "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\mrxsmb10' -Name 'Start' -Value 4 -Type DWord",
  "compliance": { "cis": "2.3.11.1", "cisa_cpg": "1.B" }
}
```

### Performance & Engine Design
* **Direct in-memory `winreg` evaluation**: Evaluates 350+ registry keys in <15ms.
* **Batched CIM Collector**: Pulls Defender, VBS, DeviceGuard properties in <400ms.
* **Total scan duration**: < 0.5s.
* **Output**: `BenchmarkResult` with compliance score percentage, categorized findings, and copyable remediation PowerShell/.reg scripts.
