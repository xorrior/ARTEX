---
name: tailscale-ssh-tunnel
description: "Invoke this skill when a task needs to reach targets behind a hop: a tailnet host (100.64.0.0/10), a private network or service reachable only from an SSH endpoint in the tailnet, or any target the task's direct egress path cannot serve. Stands up an SSH SOCKS5 tunnel from the worker whose control connection transits the task's scope-enforcing, audited egress proxy (artex-egress-<id>:1080), exits through the Tailscale sidecar into the tailnet, and serves targets behind the endpoint via a local SOCKS5 (:1081) consumed with curl --socks5-hostname, nc -X connect, proxychains4 or artex-nmap. Use when direct in-scope egress is not enough — e.g. the target has no public address, lives on a network behind the endpoint, or you need the endpoint's vantage point."
---

# tailscale-ssh-tunnel: reach behind the hop, audited at the door

The worker has no default route: its only way out is the task's egress proxy
(`artex-egress-<id>`), which enforces the operator-approved scope per
connection and audits every decision. That proxy reaches the tailnet only when
the deployment runs the Tailscale sidecar (`docker-compose.tailscale.yml`:
the Docker VM joins the tailnet, so every container can route to `100.64.0.0/10`).

Two paths exist; pick deliberately:

- **Direct (default):** an in-scope tailnet target reachable from the worker
  uses the egress proxy directly — `curl --socks5-hostname` via `ALL_PROXY`,
  or plain `curl`/`nmap` which already honor the proxy env. Every connection
  is scope-checked and audited. Prefer this whenever it works.
- **Tunneled (this skill):** when the target lives *behind* a hop — a private
  network, a lab VLAN, a service bound to localhost on another host — tunnel
  through an SSH endpoint in the tailnet. The SSH control connection still
  transits the egress proxy (one audited, scope-checked CONNECT), but
  everything inside the tunnel is **no longer per-connection enforced** (see
  Boundaries). The tunnel is for the endpoint's vantage point, not a bypass.

## Hard gates (read before running anything)

1. **Scope first.** The SSH endpoint's address must be inside the task scope.
   Tailscale addresses are CGNAT (`100.64.0.0/10`), which the egress policy
   denies *by default* — an operator-approved scope CIDR covering the endpoint
   (e.g. `100.64.0.0/10` or the specific `/32`) is required, or even a
   scope-approved domain is refused when it resolves to CGNAT. If the direct
   check (recipe 1) comes back `egress denied`, stop and report the scope gap;
   do not tunnel around it.
2. **The endpoint is authorized infrastructure, not a target.** SSH to the
   endpoint itself is task plumbing. The *targets behind it* must still be
   inside the engagement scope; the tunnel does not widen scope.
3. **State the trade-off in your findings.** Traffic inside the tunnel is not
   per-connection audited (Boundaries §1). When you report results obtained
   through the tunnel, say so.
4. **One tunnel, one port, tracked.** Use a single local SOCKS5 port
   (`127.0.0.1:1081`), record its PID, and tear it down when done. Do not
   leave tunnels running between unrelated subtasks.

## Topology (what actually happens)

```
worker (no route) ──► artex-egress-<id>:1080 (SOCKS5, scope + audit)
        │                      │
        │ ProxyCommand:        └─ resolves+dials the SSH endpoint, pins the IP
        │ nc -X connect                │
        └──────────────────────────────┘
                                       ▼
                        Docker VM ──► tailscale0 (sidecar) ──► tailnet SSH host
                                                               │ ssh -D 1081
                                                               ▼
                                                    targets behind the hop
```

Facts that matter:

- The worker resolves `artex-egress-<id>` by DNS on the task network; the
  proxy enforces scope at CONNECT time and pins DNS itself.
- `ssh` ignores `HTTP_PROXY`/`ALL_PROXY`, so the control connection must be
  wrapped with `ProxyCommand='nc -X connect -x ...'` (netcat-openbsd is in the
  image).
- The Tailscale sidecar runs in the Docker VM's network namespace
  (`network_mode: host`), so the VM's routing table carries the tunnel to the
  tailnet. The worker needs neither the `tailscale` nor the `docker` CLI.
- The worker's `HOME` is tmpfs: SSH keys and `known_hosts` must live under
  `/workspace` (the operator provisions the key there).

## Recipes

### 1. Derive the egress proxy and verify the endpoint is reachable

The task ID is in the environment; the egress container is named after it.
(Derive from `ARTEX_EXEC_TASK` rather than parsing `$ALL_PROXY`: with traffic
capture on, `HTTP_PROXY` points at the recording MITM, not the egress proxy.)

```bash
EGRESS="artex-egress-${ARTEX_EXEC_TASK}"
ENDPOINT=100.64.1.23   # tailnet IP of the SSH endpoint — must be in scope
nc -z -X connect -x "$EGRESS:1080" "$ENDPOINT" 22 && echo "endpoint reachable via egress"
```

If this fails with a connection refusal/timeout, check the proxy's decision
via the panel (`/api/tasks/<id>/egress`) — an out-of-scope CGNAT address is
the usual cause (Hard gate 1).

### 2. Stand up the tunnel

```bash
mkdir -p /workspace/.ssh
ssh -f -N -D 127.0.0.1:1081 \
    -i /workspace/.ssh/task_key \
    -o UserKnownHostsFile=/workspace/.ssh/known_hosts \
    -o StrictHostKeyChecking=accept-new \
    -o ExitOnForwardFailure=yes \
    -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
    -o ProxyCommand="nc -X connect -x ${EGRESS}:1080 %h %p" \
    exec@"$ENDPOINT"
echo $! > /workspace/.ssh/tunnel.pid   # -f backgrounds ssh; capture the PID another way if needed
```

Notes:

- `-D 127.0.0.1:1081` opens a local SOCKS5 that exits **at the endpoint**;
  `-N` keeps it to forwarding only. `ExitOnForwardFailure` makes a taken port
  fail loudly instead of silently sharing.
- With `-f`, `$!` is the foreground shell's PID, not ssh's. For reliable
  teardown prefer dropping `-f` and backgrounding yourself:
  `ssh ... -o ProxyCommand=... exec@"$ENDPOINT" & echo $! > /workspace/.ssh/tunnel.pid`.
- Key auth only: the worker image has `openssh-client` but no agent; the
  operator places the private key under `/workspace` before the task starts.

### 3. Verify the tunnel

```bash
curl -sS --max-time 10 --socks5-hostname 127.0.0.1:1081 http://100.64.1.23:8080/ -o /dev/null -w '%{http_code}\n'
```

`--socks5-hostname` sends the *name* to the endpoint for resolution (remote
DNS through the tunnel's vantage); without it, curl resolves locally first and
the worker has no route.

### 4. Drive traffic through the tunnel

Per-tool, explicit (preferred when you need control over one request):

```bash
curl --socks5-hostname 127.0.0.1:1081 http://behind-host:3000/api
nc -X connect -x 127.0.0.1:1081 behind-host 445          # raw TCP (SMB, WinRM, ...)
```

proxychains4 (in the image) for tools with no proxy support — write the config
under `/workspace` first:

```bash
cat > /workspace/proxychains-tunnel.conf <<'EOF'
strict_chain
proxy_dns

[ProxyList]
socks5 127.0.0.1 1081
EOF
proxychains4 -f /workspace/proxychains-tunnel.conf smbclient -L //behind-host -N
```

`proxy_dns` routes the tool's DNS through the tunnel too — needed when the
targets are names only the endpoint can resolve.

Scan through the tunnel with the image's `nmap` (the artex-nmap wrapper reads
`ALL_PROXY` and makes one SOCKS5 CONNECT per probe, so the tunnel carries the
scan):

```bash
ALL_PROXY=socks5h://127.0.0.1:1081 nmap -sT -p 22,80,443,445 behind-host
```

### 5. Teardown

```bash
kill "$(cat /workspace/.ssh/tunnel.pid)" 2>/dev/null; rm -f /workspace/.ssh/tunnel.pid
```

## Boundaries

1. **Enforcement ends at the SSH connection.** The egress proxy sees and
   audits exactly one CONNECT (the control connection to the endpoint).
   Every session multiplexed inside the tunnel — every curl, scan, SMB call —
   is invisible to scope enforcement and the audit log. This is a deliberate
   trade: the tunnel buys you the endpoint's vantage point, and the operator
   owns the judgment that what's behind the hop is in scope. Do not use the
   tunnel to reach targets the direct path would have denied.
2. **CGNAT is default-denied at the door.** No scope CIDR covering
   `100.64.0.0/10` (or the endpoint's address) means the control connection
   itself is refused — recipe 1 surfaces this before you build anything on it.
3. **The endpoint must run sshd and be credentialed.** The worker has no
   sshd, no docker CLI, no tailscale CLI: it can only be an SSH *client*. If
   the endpoint is down or the key is missing, there is no fallback path —
   report it, don't retry blindly.
4. **One control connection, multiplexed sessions.** Long scans through a
   stalled tunnel hang rather than fail fast; keep `ServerAliveInterval` set
   and prefer `ExitOnForwardFailure=yes` so a dead endpoint tears the tunnel
   down instead of leaving a half-open listener on :1081.
5. **Cleanup is part of the task.** Kill the tunnel (recipe 5) when the
   subtask that needed it is done; a stray `-D` listener on the worker is
   reachable by everything else running in the task.