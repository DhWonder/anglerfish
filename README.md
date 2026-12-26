# Anglerfish

A multi-service deception sensor. It looks like a small clinic's misconfigured
Apache/PHP host (plus the usual SSH/FTP/SMTP/telnet facades); anyone who digs
in finds planted credentials and canary files. Taking the bait *is* the
detection.

Built by **DhWonder** with red-team and blue-team AI assistants.

> Named for the deep-sea fish that lures prey with a lit appendage — the payoff
> is the trap.

## What it emulates

| Facade | Looks like |
|---|---|
| SSH | OpenSSH 8.9p1 on Ubuntu (real handshake, HASSH fingerprint, fake shell) |
| HTTPS / HTTP | Apache/2.4.58 + PHP 8.x clinic site, staff portal, PHP2Shell-shaped upload surface |
| FTP | vsftpd 3.0.5 |
| SMTP | Postfix on Ubuntu |
| Telnet | Busybox-ish banner (Mirai food) |

One coherent persona per install: hostname, company, domain, banners, planted
logins, bait tree. Identity comes from a YAML file **you** own; host keys, TLS
cert and planted passwords are minted at first run.

Earlier builds used a Synology DSM / File Station cover. The live cover is a
**clinic site on a misconfigured Apache/PHP host** that fits a public cloud IP
story; DSM remains available only behind `ANGLERFISH_ALLOW_DSM=1`.

## Live lures (bait only)

| Lure | What an attacker sees |
|---|---|
| PHP2Shell chain | Multipart upload surface with FULLCHAIN / FAKE_LEAK / FAKE_PERSIST shapes — payload URLs logged, **never fetched** |
| Public → privesc (3-beat) | Public leak → weak staff login (`mjones`) → escalate `lfield-backup` on `/staff/admin/term.php` |
| Recon stubs | Clinic/portal paths that survive mid-recon without bouncing scanners |
| Gotcha loot | Juicy filenames served with image-magic Content-Type (base64 text for `cat`/`base64`) |
| Sticky term UI | After escalate, user/pass fields hide; banner shows `escalated as lfield-backup · session sticky` |

**Hard line:** no real RCE, no outbound fetch of attacker payloads, bait only.
There is no path from the honeypot to anything real.

## Architecture

```mermaid
flowchart LR
  Attacker((Internet)) -->|world-open ports| Sensor[Anglerfish sensor]
  Admin[[Admin /32]] -->|real sshd| Host[EC2 host]
  Sensor -->|clinic Apache/PHP + SSH/FTP/SMTP/telnet| Facades[Facades]
  Sensor -->|events.jsonl| Agent[CW agent]
  Agent --> Logs["/anglerfish/sessions"]
  Logs --> MF[Metric filters]
  MF --> Crit[AnglerfishCritical]
  MF --> High[AnglerfishHighSignal]
  Crit --> Alert[Alert email]
  High --> Alert
  Sensor -.->|Deny| Real[(Anything real)]
```

Detection still ships CloudWatch Logs + metric filters/alarms. Prefer a plain
operator alert mail (readable subject/body) over cryptic SNS default templates
when you wire notifications.

## Quick start (local)

```bash
# 1. Pick a persona (do this before any public deploy)
cp config/persona.example.yaml config/persona.yaml
$EDITOR config/persona.yaml          # change EVERY value

# 2. High ports, loopback — no root needed
python3 anglerfish_cli.py sensor \
  --bind 127.0.0.1 \
  --ports 2222 8080 8443 2121 2525 2323 \
  --persona config/persona.yaml \
  --state-dir ~/.anglerfish-dev

# 3. In another terminal
curl -s http://127.0.0.1:8080/ | head          # clinic Apache cover
nc -v 127.0.0.1 2222                           # SSH banner
```

Optional PHP2Shell research shapes (lab only):

```bash
export ANGLERFISH_PHP2SHELL_FULLCHAIN=1
export ANGLERFISH_PHP2SHELL_FAKE_LEAK=1
export ANGLERFISH_PHP2SHELL_FAKE_PERSIST=1
```

Planted passwords for File Station / shell logins are printed once at first
mint (saved under the state dir). The public→privesc example passwords shipped
in `anglerfish/public_privesc/creds.py` are **placeholders** — change them
before any network exposure so clones cannot fingerprint a live sensor.

```bash
python3 -m unittest discover -s tests -v
# or: for t in tests/test_*.py; do python3 "$t"; done
```

## Detection (Blue Team half)

Structured JSON events (`docs/log-schema.md`) ship off-host via the CloudWatch
agent. Two roll-up metrics keep you inside the always-free tier:

| Metric | Fires on | Default alarm |
|---|---|---|
| `AnglerfishCritical` | planted/`auth_ok`, bait `path_read` / gotcha, org-themed cred guess | alert mail, 5-min, threshold 1 |
| `AnglerfishHighSignal` | PHP2Shell tags, FTP dialogue past USER/PASS, forged sid/token | alert mail, 1h, threshold 5 |

Full rule table: [`docs/detection-rules.md`](docs/detection-rules.md) (R1–R11).
Clinic cover notes: [`docs/clinic/OVERVIEW.md`](docs/clinic/OVERVIEW.md).

## SIEM pipeline

[`siem/`](siem) is a small Grafana + Loki + Promtail pipeline for Anglerfish logs:
a Python enricher tags every event (actor class, intent, network, known campaigns)
before Promtail ships it to Loki, and Grafana loads two dashboards and three alert
rules. It can also take alerts from
[traffic-analyzer](https://github.com/DhWonder/plaintext-suite/tree/main/tools/traffic-analyzer),
whose SIEM connector correlates the same logs. [`siem/CASE-STUDY-CONTABO-ARTEX.md`](siem/CASE-STUDY-CONTABO-ARTEX.md)
is a worked example: two hands-on sessions on the honeypot and the passive research
that linked them to shared infrastructure.

## Containment model

| Control | How |
|---|---|
| No real secrets on the box | Planted passwords minted per install; canaries are fake AWS keys / URLs |
| No real RCE / no payload fetch | Upload bodies size-capped and logged; attacker URLs never retrieved |
| No lateral movement | Sensor UID egress-guarded from IMDS, admin port, VPC (optional script) |
| No IMDS creds via SSRF | IMDSv2 required, hop limit **1** |
| No useful IAM | Instance role Deny for SSM/S3 outside `/anglerfish/*` |
| Admin SSH locked | Non-22 port, `AdminCidr` /32 only; honeypot ports stay world-open |
| Sandboxed payoff | Clinic portal + fake shell serve bait only; never exec attacker input |

## Cost

Roughly **~$1/mo** on a small EC2 (t3.micro/nano) with CloudWatch Logs
(30-day retention) and two alarms. Metric filters are free. No managed
WAF/CDN — those would hide the TLS/SSH fingerprints the sensor is built to
collect.

## Results (public deploy, 18 Oct → 5 Nov 2026 · ~18.3 days)

Wild traffic only (own / lab / course-peer IPs excluded):

- **162,024** sessions from **10,898** unique IPs across **147** countries
- ~**114.5k** password guesses (telnet ~103.2k · SSH ~10.3k · FTP ~0.9k)
- Mirai-class telnet ~**57%** of sessions; top countries by volume: Brazil, USA, China
- Named noise besides Mirai: SSH brute force, `.env`/`.git`/`.aws` harvest (Androxgh0st),
  React2Shell probes, WordPress sprays, PHP2Shell kits, RedTail, Mozi
- Bait: leaked config `.bak` downloaded **3×**; planted `clinic_app` password reused **8×**
  (FTP/SSH/Adminer) by one IP — all failed
- Hard stops held: **0** `auth_ok` · **0** shells · **0** commands · **0** file reads —
  PHP2Shell kits reached the trigger step and soft-failed; **no real RCE**, **no outbound fetch**

Independent red/blue ratings after the deception rework: **8/10 each**, with
honest remaining tells. See [`docs/red-blue-evaluation.md`](docs/red-blue-evaluation.md).

## Operational security

A public repo that matches a live honeypot lets attackers fingerprint it.
Anglerfish is built so the **public tree and any live sensor diverge**:

1. **Persona is configuration.** `config/persona.example.yaml` ships with a
   fictional *Example Clinic* on `example.net`. Copy it to
   `config/persona.yaml` (gitignored) and change every value before exposing
   a sensor.
2. **Secrets are minted, not shipped.** Host keys, TLS cert, planted
   passwords and the canary seed are generated on first run under
   `~/.anglerfish/` (or `--state-dir`). Delete that directory to re-mint.
3. **Public→privesc example passwords are placeholders.** Change
   `anglerfish/public_privesc/creds.py` (and the matching bait store files)
   before deploy — do not reuse the example strings on a live sensor.
4. **Bait filenames are configurable.** Default image names in the example
   persona should be changed; images themselves are generated per install
   unless you point `bait.assets_dir` at your own (also gitignored) files.
5. **Never commit** `config/persona.yaml`, `*.pem`, `*.key`, state dirs, raw
   session logs, CloudWatch exports, or deploy evidence.

## Layout

```
anglerfish/                 sensor package (stdlib + optional PyYAML)
  phpapp.py                 clinic Apache/PHP cover
  php2shell_chain.py        PHP2Shell lure state machine (bait only)
  public_privesc/           3-beat public→privesc lure + sticky term UI
  vhosts.py                 clinic / portal / billing / mail Host roles
anglerfish_cli.py           sensor / console / report / audit / notify
config/persona.example.yaml
deploy/aws/                 CloudFormation + CW agent config + helpers
docs/                       detection rules, log schema, threat model, clinic
siem/                       Grafana + Loki + Promtail pipeline and case study
tests/
scripts/                    cwagent rollout, egress guard, admin-ip updater
```

## Deploy (AWS)

See [`deploy/aws/README.md`](deploy/aws/README.md). Short version:

```bash
aws cloudformation deploy \
  --template-file deploy/aws/anglerfish.yaml \
  --stack-name anglerfish \
  --parameter-overrides \
      AlertEmail=you@example.net \
      AdminCidr=203.0.113.10/32 \
      AmiId=ami-...                 # pin; do not leave empty
  --capabilities CAPABILITY_NAMED_IAM
```

Pin the AMI. Leaving it as a moving SSM parameter alias can replace the
instance on the next update and cost you the Elastic IP.

## License

MIT — see [`LICENSE`](LICENSE).
