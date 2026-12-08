#!/bin/bash
echo "Generating Sigma rules and Atomic tests..."

# 1. PowerShell (T1059.001)
cat > sigma-rules/powershell_suspicious.yml << 'EOF'
title: Suspicious PowerShell Execution
id: b2c3d4e5-f6a7-8901-bcde-f12345678901
status: experimental
description: Detects suspicious PowerShell command lines often used by attackers
author: MiracleDvm
date: 2026/12/08
logsource:
    product: windows
    service: powershell
detection:
    selection:
        CommandLine|contains|all:
            - '-enc'
            - 'hidden'
    condition: selection
tags:
    - attack.execution
    - attack.t1059.001
level: high
EOF

cat > atomic-tests/T1059.001_powershell.yml << 'EOF'
attack_technique: T1059.001
display_name: PowerShell
executor:
  command: |
    powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -Command "Write-Host 'Atomic Test'"
EOF

# 2. PsExec / SMB (T1021.002)
cat > sigma-rules/psexec_execution.yml << 'EOF'
title: PsExec Execution
id: c3d4e5f6-a7b8-9012-cdef-123456789012
status: experimental
description: Detects the execution of PsExec, a common lateral movement tool
author: MiracleDvm
date: 2026/12/08
logsource:
    product: windows
    service: sysmon
detection:
    selection:
        Image|endswith: '\PSEXESVC.exe'
    condition: selection
tags:
    - attack.lateral_movement
    - attack.t1021.002
level: high
EOF

cat > atomic-tests/T1021.002_psexec.yml << 'EOF'
attack_technique: T1021.002
display_name: SMB/Windows Admin Shares
executor:
  command: |
    echo "Simulating PsExec execution"
EOF

# 3. File Deletion (T1070.004)
cat > sigma-rules/file_deletion.yml << 'EOF'
title: File Deletion using cipher or sdelete
id: d4e5f6a7-b8c9-0123-def1-234567890123
status: experimental
description: Detects file deletion tools used to clear tracks
author: MiracleDvm
date: 2026/12/08
logsource:
    product: windows
    service: sysmon
detection:
    selection:
        CommandLine|contains:
            - 'cipher /w'
            - 'sdelete'
    condition: selection
tags:
    - attack.defense_evasion
    - attack.t1070.004
level: medium
EOF

cat > atomic-tests/T1070.004_file_deletion.yml << 'EOF'
attack_technique: T1070.004
display_name: File Deletion
executor:
  command: |
    echo "Simulating file deletion"
EOF

# 4. LSASS Dump (T1003.001)
cat > sigma-rules/lsass_dump.yml << 'EOF'
title: LSASS Memory Dumping
id: e5f6a7b8-c9d0-1234-ef12-345678901234
status: experimental
description: Detects attempts to dump LSASS memory to steal credentials
author: MiracleDvm
date: 2026/12/08
logsource:
    product: windows
    service: sysmon
detection:
    selection:
        TargetImage|endswith: '\lsass.exe'
        GrantedAccess: '0x1010'
    condition: selection
tags:
    - attack.credential_access
    - attack.t1003.001
level: critical
EOF

cat > atomic-tests/T1003.001_lsass_dump.yml << 'EOF'
attack_technique: T1003.001
display_name: LSASS Memory
executor:
  command: |
    echo "Simulating LSASS dump"
EOF

# 5. Scheduled Task (T1053.005)
cat > sigma-rules/scheduled_task.yml << 'EOF'
title: Scheduled Task Creation
id: f6a7b8c9-d0e1-2345-f123-456789012345
status: experimental
description: Detects creation of scheduled tasks for persistence
author: MiracleDvm
date: 2026/12/08
logsource:
    product: windows
    service: sysmon
detection:
    selection:
        Image|endswith: '\schtasks.exe'
    condition: selection
tags:
    - attack.persistence
    - attack.t1053.005
level: medium
EOF

cat > atomic-tests/T1053.005_scheduled_task.yml << 'EOF'
attack_technique: T1053.005
display_name: Scheduled Task
executor:
  command: |
    echo "Simulating scheduled task creation"
EOF

# 6. Valid Accounts (T1078)
cat > sigma-rules/valid_accounts.yml << 'EOF'
title: Use of Built-in Administrator Account
id: a7b8c9d0-e1f2-3456-1234-567890123456
status: experimental
description: Detects login using the built-in administrator account
author: MiracleDvm
date: 2026/12/08
logsource:
    product: windows
    service: security
detection:
    selection:
        TargetUserName: 'Administrator'
        EventID: 4624
    condition: selection
tags:
    - attack.defense_evasion
    - attack.t1078
level: medium
EOF

cat > atomic-tests/T1078_valid_accounts.yml << 'EOF'
attack_technique: T1078
display_name: Valid Accounts
executor:
  command: |
    echo "Simulating valid account usage"
EOF

# 7. Process Injection (T1055)
cat > sigma-rules/process_injection.yml << 'EOF'
title: Process Injection
id: b8c9d0e1-f2a3-4567-2345-678901234567
status: experimental
description: Detects process injection attempts
author: MiracleDvm
date: 2026/12/08
logsource:
    product: windows
    service: sysmon
detection:
    selection:
        EventID: 8
    condition: selection
tags:
    - attack.defense_evasion
    - attack.t1055
level: high
EOF

cat > atomic-tests/T1055_process_injection.yml << 'EOF'
attack_technique: T1055
display_name: Process Injection
executor:
  command: |
    echo "Simulating process injection"
EOF

# 8. WMI (T1047)
cat > sigma-rules/wmi_execution.yml << 'EOF'
title: WMI Execution
id: c9d0e1f2-a3b4-5678-3456-789012345678
status: experimental
description: Detects Windows Management Instrumentation execution
author: MiracleDvm
date: 2026/12/08
logsource:
    product: windows
    service: sysmon
detection:
    selection:
        Image|endswith: '\wmic.exe'
    condition: selection
tags:
    - attack.execution
    - attack.t1047
level: medium
EOF

cat > atomic-tests/T1047_wmi.yml << 'EOF'
attack_technique: T1047
display_name: Windows Management Instrumentation
executor:
  command: |
    echo "Simulating WMI execution"
EOF

# 9. Web Protocol (T1071.001)
cat > sigma-rules/web_protocol.yml << 'EOF'
title: Suspicious Web Protocol Usage
id: d0e1f2a3-b4c5-6789-4567-890123456789
status: experimental
description: Detects suspicious usage of web protocols for C2
author: MiracleDvm
date: 2026/12/08
logsource:
    category: proxy
detection:
    selection:
        cs-method: 'POST'
        cs-uri-stem|contains: '/upload'
    condition: selection
tags:
    - attack.command_and_control
    - attack.t1071.001
level: medium
EOF

cat > atomic-tests/T1071.001_web_protocol.yml << 'EOF'
attack_technique: T1071.001
display_name: Web Protocols
executor:
  command: |
    echo "Simulating web protocol usage"
EOF

echo "Done! 9 rules and 9 atomic tests created."
