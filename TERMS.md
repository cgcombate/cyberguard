# Terms of Use & Disclaimer

**CyberGuard SME** is a local-first ransomware-resilience companion for Windows. These terms apply to the application, the installer, and the demo tooling in this repository. By installing or using CyberGuard SME you agree to them.

## Supplementary Security Scope

CyberGuard SME provides local canary detection, network adapter containment, and vault backup recovery **alongside** Microsoft Defender or another antivirus/EDR product. It is **not** a standalone antivirus. It does not terminate malware processes from user mode, does not remove malware binaries, and does not guarantee prevention of every ransomware infection or data loss. Keep your existing antivirus/EDR enabled.

## No Warranty & Limitation of Liability

CyberGuard SME is provided **"AS IS"**, without warranty of any kind, under the [MIT License](./LICENSE). To the maximum extent permitted by law, the authors and contributors are not liable for any data loss, business interruption, false positives, downtime, or other damages resulting from the use, misuse, or misconfiguration of the software. You are responsible for testing and validating it in your own environment before relying on it.

## Live Network Isolation Risk

Automatic or manual containment disables active Windows network interfaces via `netsh`. This **intentionally** drops active internet, LAN, VPN, RDP, and video-conferencing connections until you manually reconnect them. Users accept responsibility for testing network isolation before production use and for planning how to restore connectivity during a real incident.

## Post-Incident Remediation

Network isolation is a **containment step only**. It does not clean an infected machine. Before reconnecting a compromised host to the network, users are responsible for scanning, cleaning, or reimaging it using appropriate tools and procedures.

## Authorized Demo & Simulator Use Only

`demo/simulate_all.ps1` modifies and renames files using a reversible XOR-`0x5A` transform and a `.locked` suffix. It exists strictly for testing inside dedicated sandbox folders on machines you own or are explicitly authorized to test. Running it against production, personal, or unauthorized systems is strictly prohibited. You are solely responsible for any data affected by the simulator.

## Not Legal Advice

These terms govern the use of the software only. They are not formal legal, regulatory, or compliance advice, and they do not create a lawyer-client relationship. Consult qualified counsel for legal or compliance questions.
