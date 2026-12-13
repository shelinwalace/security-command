# Security Command 12.0.1: install and set-up guide

Every block starts with the machine it runs on. Do the parts in order. Parts 1–3 are needed; parts 4–9 switch on optional features one at a time, whenever you like.

---

## Part 1: Install the update (about 2 minutes, ~1 minute of page downtime)

**Mac (Terminal, in the folder where you downloaded the two files):**
```bash
scp security-command-12.0.1.tar.gz security-command-12.0.1.tar.gz.sha256 root@192.168.1.100:/root/
```

**Proxmox host (SSH as root):**
```bash
cd /root && strawhats-sc update security-command-12.0.1.tar.gz
```
It checks the checksum, backs up 11.0.1, installs the page on VM 100 and the runner on the host, and checks both come up as 12.0.1. If any step fails it puts 11.0.1 back by itself.

Expected at the end:
```
✓ page 12.0.1 is up
✓ all 9 page files served
✓ runner 12.0.1 active (your modes unchanged; playbooks start in Ask first)
✓ strawhats-sc installed (status · rollback · update · logs · decoy)
Security Command 12.0.1 is installed.
```

**Proxmox host: check (separate paste):**
```bash
strawhats-sc status
```
Expected: `installed : 12.0.1`, `runner : active · 12.0.1`, `page : {"ok":true,"version":"12.0.1"}`.

**If anything looks wrong (Proxmox host):** `strawhats-sc rollback` puts 11.0.1 back (history is kept).

**Mac browser:** open security.lab and press **Cmd+Shift+R**. You'll see the new lock screen: everything blurred, nothing loaded. Click **Unlock → Enter code** and type your code from "STRAWHATS control". That unlocks for 60 minutes as before.

---

## Part 2: Add your passkeys (iPhone Face ID + MacBook Touch ID)

Passkeys only work on the real address (https://security.lab.example.com), not on the IP.

**Mac browser (Safari or Chrome) on security.lab:**
1. Unlock with your code, open **Settings → Passkeys → Add a passkey**.
2. Name it `MacBook`, type your code once, then touch Touch ID.
3. You should see "Passkey "MacBook" added ✓". The host checks the passkey itself; the page never holds it.

**iPhone (Safari) on security.lab:** unlock with your code, then do the same with the name `iPhone` and Face ID.

From now on, **Unlock** shows **Unlock with passkey** first. Under it are two small links:
- **Use code instead**: the code boxes appear only after you click this.
- **Approve on my phone**: shows a QR. Scan it with the iPhone camera, check the computer it names, and press **Approve** (Face ID). The computer unlocks by itself. Each QR works once and expires after 2 minutes.

**Windows (your PC):** Chrome shows its own QR code for a passkey. Scan it with the iPhone. This needs Bluetooth on your PC. If Bluetooth is off, use **Approve on my phone** or the code instead.

Good to know:
- Reboot, power, quarantine, passkey changes and lockdown-off always ask for a fresh passkey or code, even when unlocked.
- At threat level HIGH, any change asks for a fresh passkey or code. If you have a passkey, a code alone can't unlock at HIGH. **Approve on my phone** still works.
- **5 wrong codes within 15 minutes** lock the code route for 30 minutes. The passkey and phone routes keep working. Nothing restarts or reboots.
- If a passkey prompt gets stuck, press Esc and click Unlock again. Nothing is half-done: the host only acts on a fully checked answer.

---

## Part 3: Packages the new pages use

**Proxmox host:**
```bash
apt-get update && apt-get install -y conntrack nmap
```
- `conntrack` powers **Network flows** (who is talking to whom right now).
- `nmap` powers **Attack simulation**. It looks only: it never tries passwords or exploits.

**Each guest you want in Compliance (VM 100, VM 102, LXC 103, LXC 104, VM 105, LXC 106): inside the guest as root:**
```bash
apt-get install -y lynis
```
Then press **Compliance → Check now** on the page. Machines without lynis show "lynis not installed" and nothing else breaks.

---

## Part 4: Compliance fixes and SSH with auto-revert

**Compliance** lists findings per machine. Fixes come in two kinds:
- **Kernel settings (sysctl), VMs only:** applied, written to `/etc/sysctl.d/90-strawhats.conf`, read back.
- **SSH settings, guests only, never the host:**
  1. The setting goes into `/etc/ssh/sshd_config.d/90-strawhats.conf`. `sshd -t` must pass, or nothing changes.
  2. SSH reloads. If sshd isn't listening on 22 two seconds later, it is reverted straight away.
  3. The page shows a **2-minute countdown**. Open a **new** SSH session to that guest. If it works, press **Keep**. If you do nothing (lost connection, phone died, anything), the change undoes itself when the timer ends.

If you ever can't get into a guest over SSH, you have three other ways in, with no SSH needed:
- **Proxmox web UI → the guest → Console**
- **Proxmox host:** `qm terminal <id>` for VMs, `pct enter <id>` for containers
- **The machine's own screen and keyboard**

The host's own SSH is never touched by Security Command.

---

## Part 5: Self-healing, playbooks, lockdown

- **Self-healing** (on by default for Authelia and Traefik gate; off for ntfy, Grafana and Loki). If a health check fails twice in a row, it restarts that service, at most 2 times an hour, then stops and alerts you. Switch each one on or off on the Self-healing page.
- **Playbooks** start in **Ask first**. When a tripwire, the decoy or a burst of attacks fires, you get a proposal (snapshot → quarantine → block IP) with one-click **Run**. Switching a playbook to **Automatic** means it runs by itself after a 60-second **Undo** window. It is limited to 3 runs an hour, and never on VM 100 or LXC 106.
- **Lockdown** (Threat level page): one click, no code needed, because it only makes things safer. It blocks every change until you turn it off with a passkey or code.

---

## Part 6: Quarantine and the decoy need the Proxmox firewall switched on (one time, at home)

Quarantine cuts a machine off using the Proxmox firewall. The decoy uses the same firewall to stop itself calling out. For both, the **datacenter firewall** must be on, and the guest's network card must have **Firewall ☑**.

⚠ **Do this at home, with the Proxmox web console open in a second tab.** The commands below put things back by themselves after 5 minutes unless you confirm. Your VM firewalls (vm100-firewall and the others) are not affected: they live inside the guests.

**Proxmox host: block 1 (backup + automatic undo in 5 minutes):**
```bash
cp -a /etc/pve/firewall/cluster.fw /root/cluster.fw.bak 2>/dev/null || touch /root/cluster.fw.none
H=/etc/pve/nodes/$(hostname)/host.fw; cp -a $H /root/host.fw.bak 2>/dev/null || touch /root/host.fw.none
rm -f /root/fw-keep
nohup sh -c 'sleep 300; [ -f /root/fw-keep ] && exit 0; if [ -f /root/cluster.fw.none ]; then rm -f /etc/pve/firewall/cluster.fw; else cp -a /root/cluster.fw.bak /etc/pve/firewall/cluster.fw; fi; H=/etc/pve/nodes/$(hostname)/host.fw; if [ -f /root/host.fw.none ]; then rm -f $H; else cp -a /root/host.fw.bak $H; fi; pve-firewall restart' >/root/fw-undo.log 2>&1 &
echo "undo armed"
```

**Proxmox host: block 2 (datacenter firewall on, but it accepts everything; the host firewall stays off):**
```bash
grep -q '^\[OPTIONS\]' /etc/pve/firewall/cluster.fw 2>/dev/null && echo "cluster.fw already has options: STOP and send me its [OPTIONS] lines" || printf '[OPTIONS]\nenable: 1\npolicy_in: ACCEPT\npolicy_out: ACCEPT\n' > /etc/pve/firewall/cluster.fw
H=/etc/pve/nodes/$(hostname)/host.fw; [ -f $H ] || printf '[OPTIONS]\nenable: 0\n' > $H
pve-firewall restart; pve-firewall status
```
Expected: `Status: enabled/running`.

**Mac: check (separate paste).** Both must still work:
```bash
ssh -o ConnectTimeout=5 root@192.168.1.100 'echo SSH OK'; curl -sk -o /dev/null -w "8006: %{http_code}\n" https://192.168.1.100:8006
```
Expected: `SSH OK` and `8006: 200`. Also open security.lab, the wiki and Immich once.

**Proxmox host: only if all of that worked, keep it:**
```bash
touch /root/fw-keep && echo kept
```
If anything didn't work, do nothing: it reverts by itself at the 5-minute mark.

Then, for each guest you want to be able to quarantine: **Proxmox UI → guest → Hardware → Network Device → Firewall ☑** (on). This alone changes nothing, because the guest has no Proxmox rules until a quarantine. VM 100 and LXC 106 can never be quarantined.

How quarantine works:
- **Quarantine** takes a snapshot, then sets that guest's Proxmox firewall to drop everything in and out. The guest keeps running, so you can look inside from the Proxmox console.
- **Release** puts its previous firewall settings back.

---

## Part 7: The TV wall (Samsung 65")

**Edge, LXC 106:** let the TV open `/wall` without the Authelia login, from the home network only. Add this rule to Authelia's `access_control.rules` **above** the existing rule for `security.lab.example.com`:
```yaml
    - domain: 'security.lab.example.com'
      resources:
        - '^/wall([?].*)?$'
        - '^/api/wall([?].*)?$'
        - '^/static/(wall\.js|wall\.css|favicon\.svg)$'
      networks:
        - '192.168.1.0/24'
      policy: bypass
```

**Edge, LXC 106: check the config, then restart Authelia (separate paste):**
```bash
authelia validate-config --config /etc/authelia/configuration.yml && systemctl restart authelia && systemctl is-active authelia
```
(Use your real config path if it's different.) Expected: `active`.

The wall is safe without a login because:
- the link carries a long random key (revocable)
- the page also refuses anything that isn't from your home network
- the page shows numbers only: it has no buttons and can't change anything

**Mac browser:**
1. On security.lab, open **Wall display → New wall link**. Name it `Living room TV`.
2. The link and a QR show **once**.

**Samsung TV:**
1. Open the **Internet** app and type the link. Or scan the QR with the iPhone and use Smart View/cast.
2. Then **⋮ → Add to Home**.
3. It scales itself to the full 4K screen and shifts by 2 pixels every 10 minutes so nothing burns in.

What's on the wall:
- **Centre:** the arc reactor, with your security score, CIS compliance and patched % as the rings.
  - Light packets run along a line to each machine. Their speed follows that machine's live traffic, and they turn red if it's unhealthy.
  - The core glows red at HIGH or LOCKDOWN.
- **Left:** machines (CPU, RAM, 1-hour traffic, security updates, firewall, last backup), temperatures, and attacks per hour.
- **Right:** security checks, backups with a live countdown, storage, and the Europe map. The map shows attacks coming in and your **Cloudflare tunnel connections** (which Cloudflare sites you're connected to).
- **Bottom:**
  - the defence funnel (Cloudflare → firewall → Authelia → got in)
  - certificate, updates, sign-ins, Trivy, honeypot hits, Tailscale
  - a live typed event log
- If the page can't reach the server, it keeps the last picture and shows **OFFLINE · last data N min ago** in red.

Live numbers come from Prometheus. Anything it doesn't collect shows a dash. To fill them in:
- **Cloudflare sites:** scrape cloudflared's metrics. It exposes `cloudflared_tunnel_server_locations`. Without that, it uses `cf_tunnel` from `/opt/security-command/config.json` on VM 100.
- **Which storages to show:** `"wall_storage": ["local-zfs","pbs","local"]` in the same file. Leave it empty to show the 4 fullest.

Side panel on your PC: open the same link in the panel's browser window.

To turn a TV off: **Wall display → Revoke**. It stops at its next refresh (within 20 seconds).

---

## Part 8: Canary tokens (2 minutes each)

Canary tokens are fake secrets that email you the moment someone opens or uses them.

**Mac browser: canarytokens.org:**
1. Make an **AWS API key** token, and a **Microsoft Word document** token. Put your email address in.
2. Download them.

**Mac (Terminal):**
```bash
scp credentials root@192.168.1.100:/root/.aws-old-credentials
scp Backup-passwords.docx root@192.168.1.100:/root/Backup-passwords.docx
```

**Proxmox host:** add them to the runner's list, so the page warns you if one goes missing:
```bash
python3 - <<'PY'
import json; p="/etc/strawhats-runner/config.json"; c=json.load(open(p))
c["canaries"]=[{"name":"AWS key (old)","where":"host","path":"/root/.aws-old-credentials"},
               {"name":"Backup passwords doc","where":"host","path":"/root/Backup-passwords.docx"}]
json.dump(c,open(p,"w"),indent=2)
PY
systemctl restart strawhats-runner && sleep 5 && systemctl is-active strawhats-runner
```
For a file inside a guest, use `"where":"103"` (the guest ID) instead of `"host"`. They show on **Deception** as *armed*.

---

## Part 9: The decoy machine (optional)

It's a tiny container that looks like an old backup server. Nothing real lives on it, so any touch is an intruder (or a scanner) on your network:
- port 22 is a tarpit: it drips junk forever and never gives a real login
- the web ports show a fake backup login and record the username tried

**Proxmox host:**
```bash
strawhats-sc decoy create
```
It picks the storage your other containers already use. Before creating anything, it shows:
- ID 120, `backup-server-old`, 128 MB, 2 GB, 192.168.1.120
- the storage it picked
- the ports

It refuses if ID 120 or that address is already in use. Change them with `DECOY_ID=121 DECOY_IP=192.168.1.121 strawhats-sc decoy create`. Answer `y` to go ahead.

Needs Part 6 first (Proxmox firewall on), so its "no calls out" rule works.

After it's made:
1. **Machines → LXC 120 → Review** (mark it expected).
2. Optional: take it out of the nightly backup job.

**Proxmox host: check:**
```bash
strawhats-sc decoy status
```
Remove it any time with `strawhats-sc decoy remove`. That only ever deletes a container marked as the decoy.

---

## Defaults I chose for you (change any time)

- Playbooks: **Ask first** (nothing runs by itself until you switch it to Automatic).
- Self-healing: on for Authelia and Traefik gate, off for the rest.
- Quarantine: never VM 100 (the console) or LXC 106 (the front door).
- SSH auto-revert: 120 seconds (`ssh_revert_seconds` in `/etc/strawhats-runner/config.json`).
- Decoy: **not** created automatically.
- The host's own SSH and firewall: never changed from the page.

## Undo everything

**Proxmox host:** `strawhats-sc rollback` puts 11.0.1 back. Passkeys stay stored on the host, so they work again if you reinstall 12.
