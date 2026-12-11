# Honeypot Trap

A simple Python honeypot for two Linux VMs.

| File | Runs on | Purpose |
|---|---|---|
| `honeypot.py` | Victim VM | Fake SSH (port 2222), fake website (port 8080), decoy ports 21/23/25/3306/5900 |
| `attacker_sim.py` | Attacker VM | Simulated port scan, SSH guessing, web login guessing |

Logs: `honeypot_log.txt` (victim VM) and `attacker_log.txt` (attacker VM).

## Setup (both VMs)
Put both VMs on the same network (host-only or internal network in VirtualBox/VMware).
Find the victim's IP with `ip a`.

```
sudo apt update
sudo apt install python3-paramiko
```
(`python3-paramiko` is installed system-wide so it also works under `sudo`.)

## Run
Victim VM:
```
sudo python3 honeypot.py
```
`sudo` is only needed for ports 21, 23 and 25. Without it, those decoys print a
warning and the rest still works.

Attacker VM:
```
python3 attacker_sim.py <victim_ip>
```

You can also test by hand:
```
ssh anyuser@<victim_ip> -p 2222        (any password works)
nmap -p 21,23,25,2222,3306,5900,8080 <victim_ip>
Browser: http://<victim_ip>:8080
```

## Wireshark (on the victim VM)
Useful display filters: `tcp.port == 2222`, `http`, `tcp.flags.syn == 1 && tcp.flags.ack == 0`
(the last one shows port-scan SYN packets).

## Safety
Only run this inside your own VM network. Nothing here contains real users or data.
