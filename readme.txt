================================================================================
  NEXORA SHIELD — WINDOWS ENDPOINT SECURITY v1.0 
================================================================================

Nexora Shield is a lightweight, multi-layered Windows endpoint scanner,
real-time directory guard, and quarantine vault built in Python with a modern
dark cybersecurity desktop interface.

DISCLAIMER:
Nexora Shield is an open-source, supplemental security scanner and educational
project. It is not a replacement for full kernel-level antivirus software such
as Microsoft Defender.

--------------------------------------------------------------------------------
1. KEY FEATURES
--------------------------------------------------------------------------------
* Multi-Layer Detection Engine:
  - SHA-256 & MD5 Signature Database: Local SQLite database (signatures.db)
    supporting custom threat hashes and live threat intelligence updates via
    abuse.ch MalwareBazaar.
  - Byte-Pattern & API Heuristics: Inspects binary files for encoded PowerShell
    commands, Mimikatz strings, process injection (VirtualAllocEx), and
    keylogger hooks (SetWindowsHookExA).
  - Shannon Entropy Analysis: Detects high-entropy packed or obfuscated
    executables (.exe, .dll, .scr).

* Real-Time Shield:
  - Continuously monitors your Downloads and Desktop folders in the background
    to intercept and neutralize dropped threats automatically.

* Encrypted Quarantine Vault (.nxq):
  - Neutralizes isolated files using XOR encoding (0x5A), removes them from
    disk, and tracks metadata so trusted files can be restored or threats
    permanently purged.

* Modern Desktop UI:
  - Built with CustomTkinter featuring live telemetry logs, scan progress
    tracking, and one-click Quick Scans.

--------------------------------------------------------------------------------
2. REQUIREMENTS
--------------------------------------------------------------------------------
- Operating System: Windows 10 or Windows 11
- Python Version:   Python 3.10 or newer
- Libraries:        customtkinter, requests, watchdog

--------------------------------------------------------------------------------
3. INSTALLATION & USAGE
--------------------------------------------------------------------------------
Step 1: Open Command Prompt (CMD) or PowerShell inside the NexoraShield folder.

Step 2: Install the required dependencies:
        pip install -r requirements.txt

Step 3: Launch Nexora Shield:
        python nexora_shield.py

--------------------------------------------------------------------------------
4. SAFE TESTING (EICAR TEST FILE)
--------------------------------------------------------------------------------
To verify real-time detection and quarantine without using real malware:

1. Ensure "Real-Time Shield" is enabled in the app.
2. Create a new text file named "eicar_test.txt" inside your Downloads folder.
3. Paste the official EICAR antivirus test string inside it and save:
   X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*
4. Nexora Shield will immediately detect the signature, alert you, and isolate
   the neutralized file into the Quarantine Vault.

--------------------------------------------------------------------------------
5. ROADMAP
--------------------------------------------------------------------------------
- Active process memory scanning (psutil)
- Windows Startup & Registry persistence auditor
- System tray background minimization (pystray)
- Standalone Windows .exe release via Nuitka

--------------------------------------------------------------------------------
6. LICENSE
--------------------------------------------------------------------------------
Distributed under the MIT License. Free to inspect, fork, and modify.
================================================================================