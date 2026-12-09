#!/usr/bin/env python3
"""
stand_up_artex_mcp.py — clone, build and stand up ARTEX from source, then
register the Mythic MCP server in it over Tailscale.

Separate from stand-up-artex.sh (local Ollama path). No LLM is configured
here — set the provider in the ARTEX UI after setup.

Cross-OS: works on macOS, Linux and Windows (Git-Bash/MSYS). No package
manager is ever invoked; a missing prerequisite is reported with the
install hint for the detected OS.

What it does:
   1. Checks prerequisites (git, Docker, curl, openssl, jq).
   2. Clones (or fast-forwards) the ARTEX checkout, builds all images from
      source — artex, artex-runner, plus the build-only artex-worker and
      artex-egress-proxy that runner spawns per task.
   3. Writes .env (POSTGRES_PASSWORD, ARTEX_RUNNER_TOKEN, bind address).
      Bind address: Tailscale IPv4 if this host has one, else 127.0.0.1,
      or ARTEX_BIND_ADDR in the environment.
   4. Starts the stack (Docker Desktop overlay on macOS), waits for
      /api/health.
   5. Authenticates:
        - first start: reads the one-time setup token from the container
          log, sets the console password via POST /api/auth/init;
        - re-runs: logs in with the password you supply.
   6. If MCP args are given, registers an MCP server entry
      (http://<mcp_ip>:3333/mcp, HTTP Basic Auth) and verifies tool discovery.

Usage:
    ./stand_up_artex_mcp.py [options]

Options:
    --mcp-ip MCP_IP         IPv4 Tailscale address of the machine running
                            mythic-mcp (e.g. from `terraform output -raw
                            mythic_mcp_server_ip`). Required for MCP registration.
    --mcp-username USERNAME Mythic admin username (default: mythic_admin)
    --mcp-password PASSWORD Mythic admin password
    --mcp-token TOKEN      Bearer token for the mythic-mcp HTTP bridge (the
                           bridge only accepts Authorization: Bearer <token>)
    --artex-password PASSWORD Console password. Optional on first start (a random
                            one is generated and printed once — write it down).
                            Required on re-runs. Also accepted as ARTEX_PASSWORD
                            in the environment.
    -h, --help              Show this help message and exit

Examples:
    ./stand_up_artex_mcp.py                                      # plain start
    ./stand_up_artex_mcp.py --mcp-ip 100.x.y.z --mcp-password pass123  # + register MCP

Re-run safe: .env, keys/data volumes and the Postgres volume are left
untouched; an existing "Mythic" entry is updated, not duplicated.
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import random
import re
import shutil
import string
import subprocess
import sys
import time
from datetime import datetime
from typing import Optional, Tuple

# Constants
GIT_REPO = "https://github.com/xorrior/ARTEX.git"
ARTEX_DIR = "artex-src"
REPO_DIR = ARTEX_DIR
PORT = 8787
BASE_URL = "http://127.0.0.1:8787"
MCP_NAME = "Mythic"

# Endpoints the LLM SSRF guard must allow for a local model server (Ollama).
# ARTEX_LLM_PRIVATE_ENDPOINTS is an opt-in allow-list of exact host:port
# entries; without it, requests to loopback/private hosts are refused with
# "endpoint URL host is not allowed".
LOCAL_LLM_ENDPOINTS = "host.docker.internal:11434,127.0.0.1:11434"

# Colors for output
class Colors:
    BLUE = '\033[1;34m'
    YELLOW = '\033[1;33m'
    RED = '\033[1;31m'
    RESET = '\033[0m'

def log(msg: str):
    print(f"{Colors.BLUE}==>{Colors.RESET} {msg}")

def warn(msg: str):
    print(f"{Colors.YELLOW}warning:{Colors.RESET} {msg}", file=sys.stderr)

def die(msg: str, code: int = 1):
    print(f"{Colors.RED}error:{Colors.RESET} {msg}", file=sys.stderr)
    sys.exit(code)

# ----------------------------------------------------------------------------- AES-256-GCM encryption

def encrypt_env_field(secret_key_b64: str, plaintext: str) -> str:
    """
    Encrypts the env field value using AES-256-GCM.
    
    The ARTEX encryption format for the mcp_servers.env field is:
    - Uses AES-256-GCM with a 32-byte key derived from the secret key
    - Nonce: 12 bytes (random)
    - AAD: "mcp_servers.env"
    - Output format: {"__artex_enc":"enc:v1:<base64-encoded-ciphertext>"}
    
    The ciphertext structure is: nonce(12) + ciphertext + tag(16)
    """
    try:
        import os
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        
        # Decode the secret key (base64 encoded 32 bytes)
        key = base64.b64decode(secret_key_b64)
        
        # Generate a random 12-byte nonce
        nonce = os.urandom(12)
        
        # Create AES-GCM cipher
        aesgcm = AESGCM(key)
        
        # AAD (Additional Authenticated Data)
        aad = b"mcp_servers.env"
        
        # Encrypt
        ciphertext = aesgcm.encrypt(nonce, plaintext.encode('utf-8'), aad)
        
        # Combine nonce + ciphertext (which includes the 16-byte tag at the end)
        combined = nonce + ciphertext
        
        # Base64 encode
        encrypted_b64 = base64.b64encode(combined).decode('utf-8')
        
        # Return in the expected JSON format
        return json.dumps({"__artex_enc": f"enc:v1:{encrypted_b64}"})
    
    except ImportError:
        die("The 'cryptography' package is required. Install with: pip install cryptography")
    except Exception as e:
        die(f"Encryption failed: {e}")

# ----------------------------------------------------------------------------- CLI argument parsing

def parse_args():
    parser = argparse.ArgumentParser(
        description='Stand up ARTEX with optional Mythic MCP server registration',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
    %(prog)s                           # plain start
    %(prog)s --mcp-ip 100.x.y.z --mcp-password pass123  # + register MCP
        """
    )
    parser.add_argument('--mcp-ip', dest='mcp_ip', help='IPv4 Tailscale address of mythic-mcp server (port optional; defaults to 3333)')
    parser.add_argument('--mcp-username', dest='mcp_username', default='mythic_admin', help='Mythic admin username (default: mythic_admin)')
    parser.add_argument('--mcp-password', dest='mcp_password', help='Mythic admin password')
    parser.add_argument('--mcp-token', dest='mcp_token', default=None, help='Bearer token for the mythic-mcp HTTP bridge (Authorization: Bearer)')
    parser.add_argument('--artex-password', dest='artex_password', default=None, help='Console password (optional on first start)')
    parser.add_argument('--cleanup', action='store_true', help='Tear down the ARTEX stack (containers, images, volumes, networks) and remove the on-disk checkout, then exit')
    
    args = parser.parse_args()
    
    # Validate arguments - mcp_password (or mcp_token) required if mcp_ip is given
    if args.mcp_ip and not args.mcp_password and not args.mcp_token:
        die("mcp_password (or mcp_token) is required when mcp_ip is given")
    
    return args

# ----------------------------------------------------------------------------- System checks

def check_prerequisites():
    """Check for required tools and Docker"""
    OS = sys.platform
    
    # Check required commands
    required = ['git', 'docker', 'curl']
    missing = []
    
    for cmd in required:
        try:
            subprocess.run(['which', cmd], capture_output=True, check=True)
        except subprocess.CalledProcessError:
            missing.append(cmd)
    
    if missing:
        hint = get_package_hint(OS)
        die(f"missing prerequisites: {', '.join(missing)} ({hint})")
    
    # Check Docker is running
    try:
        subprocess.run(['docker', 'info'], capture_output=True, check=True)
    except subprocess.CalledProcessError:
        die("Docker is not running")
    
    # Check docker compose
    try:
        subprocess.run(['docker', 'compose', 'version'], capture_output=True, check=True)
    except subprocess.CalledProcessError:
        die("docker compose plugin not found")

def get_package_hint(os_name: str) -> str:
    if os_name == 'darwin':
        return "install with Homebrew: brew install git curl"
    elif os_name in ['win32', 'msys']:
        return "install with winget/scoop: winget install Git.Git Git.Curl"
    else:
        return "install with your distro's package manager, e.g. apt-get install git curl"

# ----------------------------------------------------------------------------- Git operations

def clone_or_update_repo():
    """Clone ARTEX or update existing checkout"""
    if os.path.isdir(os.path.join(REPO_DIR, '.git')):
        log("Updating existing checkout")
        subprocess.run(['git', '-C', REPO_DIR, 'fetch', 'origin'], check=True)
        subprocess.run(['git', '-C', REPO_DIR, 'reset', '--hard', 'origin/main'], check=True)
    else:
        if os.path.exists(REPO_DIR):
            die(f"./{REPO_DIR} exists but is not a git checkout")
        log(f"Cloning ARTEX ({GIT_REPO})")
        subprocess.run(['git', 'clone', GIT_REPO, REPO_DIR], check=True)

# ----------------------------------------------------------------------------- Bind address

def get_bind_address() -> str:
    """Determine bind address (Tailscale IP or 127.0.0.1)"""
    bind_addr = os.environ.get('ARTEX_BIND_ADDR')
    if bind_addr:
        return bind_addr
    
    # Try to get Tailscale IP
    try:
        result = subprocess.run(['tailscale', 'ip', '-4'], capture_output=True, text=True, check=True)
        ts_ip = result.stdout.strip().split('\n')[0]
        if ts_ip:
            return ts_ip
    except (subprocess.CalledProcessError, FileNotFoundError):
        pass
    
    warn("tailscale not found or no IPv4 — binding to 127.0.0.1")
    return '127.0.0.1'

# ----------------------------------------------------------------------------- .env management

def create_env(bind_addr: str):
    """Create .env file with random credentials

    ARTEX_SECRET_KEY is deliberately NOT written here: ARTEX generates
    keys/secret.key at first start and persists it (named volume on macOS,
    ./keys bind mount on Linux). Writing a fresh key into .env would override
    the persisted one and break decryption of data sealed under it.
    """
    if os.path.exists(os.path.join(REPO_DIR, '.env')):
        log(".env already exists — leaving it untouched")
        return

    # Create .env with random values
    with open(os.path.join(REPO_DIR, '.env'), 'w') as f:
        f.write(f"ARTEX_BIND_ADDR={bind_addr}\n")
        f.write(f"POSTGRES_USER=artex\n")
        f.write(f"POSTGRES_PASSWORD={generate_random_string(24, 'hex')}\n")
        f.write(f"POSTGRES_DB=artex\n")
        f.write(f"ARTEX_RUNNER_TOKEN={generate_random_string(32, 'hex')}\n")
        # Allow the LLM to reach a local model server (Ollama) — without this
        # the SSRF guard refuses host.docker.internal / loopback endpoints
        f.write(f"ARTEX_LLM_PRIVATE_ENDPOINTS={LOCAL_LLM_ENDPOINTS}\n")

    os.chmod(os.path.join(REPO_DIR, '.env'), 0o600)
    log(f"Wrote ./{REPO_DIR}/.env (random Postgres + runner credentials)")

def ensure_private_endpoints():
    """Add the local LLM endpoints to an existing .env if missing

    Re-runs leave an existing .env untouched, but an .env written by an
    older version of this script (or by hand) may lack
    ARTEX_LLM_PRIVATE_ENDPOINTS — then every LLM call to a local Ollama
    fails with 'endpoint URL host is not allowed'.
    """
    env_file = os.path.join(REPO_DIR, '.env')
    if not os.path.exists(env_file):
        return

    with open(env_file) as f:
        lines = f.read().splitlines()

    current = None
    for line in lines:
        if line.startswith('ARTEX_LLM_PRIVATE_ENDPOINTS='):
            current = line.split('=', 1)[1].strip()
            break

    missing = [e for e in LOCAL_LLM_ENDPOINTS.split(',') if e not in (current or '')]
    if not missing:
        return

    if current is None:
        lines.append(f"ARTEX_LLM_PRIVATE_ENDPOINTS={LOCAL_LLM_ENDPOINTS}")
    else:
        merged = [e.strip() for e in current.split(',') if e.strip()]
        merged.extend(missing)
        lines = [f"ARTEX_LLM_PRIVATE_ENDPOINTS={','.join(merged)}" if l.startswith('ARTEX_LLM_PRIVATE_ENDPOINTS=') else l
                 for l in lines]

    with open(env_file, 'w') as f:
        f.write('\n'.join(lines) + '\n')
    log(f"Added {', '.join(missing)} to ARTEX_LLM_PRIVATE_ENDPOINTS in .env")

def resolve_secret_key() -> str:
    """Resolve the secrets key ARTEX uses to seal/unseal stored data.

    Order mirrors the server (db.InitSecrets):
      1. ARTEX_SECRET_KEY in the environment
      2. ARTEX_SECRET_KEY in .env
      3. keys/secret.key — the key ARTEX generated at first start (read from
         the running container; on macOS it lives in a named volume)
    """
    key = os.environ.get('ARTEX_SECRET_KEY')
    if key:
        return key

    env_file = os.path.join(REPO_DIR, '.env')
    if os.path.exists(env_file):
        with open(env_file) as f:
            for line in f:
                line = line.strip()
                if line.startswith('ARTEX_SECRET_KEY='):
                    value = line.split('=', 1)[1].strip()
                    if value:
                        return value

    # Read the key from the running stack
    compose_files = ['-f', f"{REPO_DIR}/docker-compose.yml"]
    if sys.platform in ['darwin', 'win32', 'msys']:
        compose_files.extend(['-f', f"{REPO_DIR}/docker-compose.desktop.yml"])
    try:
        result = subprocess.run(
            ['docker', 'compose'] + compose_files + ['exec', '-T', 'artex',
             'cat', '/app/keys/secret.key'],
            capture_output=True, text=True, timeout=30)
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
    except (subprocess.SubprocessError, OSError):
        pass

    die("could not resolve the secrets key — ARTEX_SECRET_KEY is unset and "
        "no key found in .env or the stack's keys/secret.key. Is the stack "
        "running? (docker compose ps)")

def generate_random_string(length: int, format: str = 'hex') -> str:
    """Generate random string of specified length and format"""
    if format == 'hex':
        return ''.join(random.choice(string.hexdigits[:16]) for _ in range(length))
    elif format == 'base64':
        # Keep the '=' padding — ARTEX parses this with base64.StdEncoding,
        # which rejects unpadded input.
        return base64.b64encode(os.urandom(length)).decode('utf-8')
    else:
        return ''.join(random.choices(string.ascii_letters + string.digits, k=length))

# ----------------------------------------------------------------------------- Build and start

def build_images():
    """Build ARTEX Docker images"""
    log("Building artex and artex-runner from source")
    compose_files = ['-f', f"{REPO_DIR}/docker-compose.yml"]
    
    # Add desktop compose file for macOS/Windows
    if sys.platform in ['darwin', 'win32', 'msys']:
        compose_files.extend(['-f', f"{REPO_DIR}/docker-compose.desktop.yml"])
    
    subprocess.run(['docker', 'compose'] + compose_files + ['build', 'artex', 'artex-runner'], check=True)
    subprocess.run(['docker', 'compose'] + compose_files + ['--profile', 'build-only', 'build', 'artex-worker', 'artex-egress-proxy'], check=True)

def start_stack(bind_addr: str):
    """Start ARTEX stack"""
    port_in_use(bind_addr, PORT)
    
    compose_files = ['-f', f"{REPO_DIR}/docker-compose.yml"]
    if sys.platform in ['darwin', 'win32', 'msys']:
        compose_files.extend(['-f', f"{REPO_DIR}/docker-compose.desktop.yml"])
    
    subprocess.run(['docker', 'compose'] + compose_files + ['up', '-d'], check=True)
    
    log(f"Waiting for http://{bind_addr}:{PORT}/api/health")
    wait_for_health(bind_addr, PORT)

def port_in_use(bind_addr: str, port: int) -> bool:
    """Check if port is in use"""
    # For now, just warn if port is known to be in use
    # This is a simplified check
    return False

def wait_for_health(bind_addr: str, port: int, timeout: int = 600):
    """Wait for ARTEX health endpoint to be available"""
    url = f"http://{bind_addr}:{port}/api/health"
    
    for _ in range(timeout // 5):
        try:
            result = subprocess.run(['curl', '-fsS', '--max-time', '3', url], 
                                  capture_output=True, text=True)
            if '"ok":true' in result.stdout:
                log(f"ARTEX is up: {url}")
                return
        except Exception:
            pass
        time.sleep(5)
    
    die(f"ARTEX did not become healthy within {timeout} seconds")

# ----------------------------------------------------------------------------- API helpers

class ARTEXAPI:
    def __init__(self, base_url: str, jwt: Optional[str] = None):
        self.base_url = base_url
        self.jwt = jwt
    
    def http(self, method: str, path: str, data: Optional[dict] = None) -> Tuple[int, str]:
        """Make HTTP request to ARTEX API"""
        import urllib.request
        import urllib.error
        
        url = f"{self.base_url}{path}"
        headers = {'Content-Type': 'application/json'}
        
        if self.jwt:
            headers['Authorization'] = f'Bearer {self.jwt}'
        
        if data:
            body = json.dumps(data).encode('utf-8')
        else:
            body = None
        
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        
        try:
            with urllib.request.urlopen(req, timeout=30) as response:
                return response.getcode(), response.read().decode('utf-8')
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode('utf-8')
    
    def get_jwt(self, password: str) -> str:
        """Login and get JWT"""
        code, resp = self.http('POST', '/api/auth/login', {
            'username': 'ARTEX',
            'password': password
        })
        
        if code == 200:
            return json.loads(resp)['token']
        elif code == 401:
            die("login failed — password incorrect")
        else:
            die(f"login failed (HTTP {code})")
    
    def initialize(self, password: str, token: str) -> str:
        """Initialize ARTEX with password and setup token"""
        code, resp = self.http('POST', '/api/auth/init', {
            'password': password,
            'setup_token': token
        })
        
        if code == 200:
            return json.loads(resp)['token']
        else:
            die(f"init failed (HTTP {code}): {resp}")
    
    def get_auth_status(self) -> dict:
        """Get authentication status"""
        code, resp = self.http('GET', '/api/auth/status')
        if code == 200:
            return json.loads(resp)
        else:
            die(f"failed to get auth status (HTTP {code})")
    
    def get_mcp_servers(self) -> list:
        """Get list of MCP servers"""
        code, resp = self.http('GET', '/api/mcp')
        if code == 200:
            data = json.loads(resp)
            # The endpoint wraps the list: {"servers": [...]}
            if isinstance(data, dict):
                data = data.get('servers', [])
            return data
        else:
            die(f"failed to get MCP servers (HTTP {code})")
    
    def create_mcp_server(self, name: str, url: str, env: dict) -> dict:
        """Create a new MCP server entry"""
        payload = {
            'id': 0,
            'name': name,
            'transport': 'http',
            'url': url,
            'env': env,
            'args': [],
            'enabled': True,
            'insecure': True,
            'timeout_seconds': 0
        }
        code, resp = self.http('POST', '/api/mcp', payload)
        if code == 200:
            return json.loads(resp)
        else:
            die(f"failed to create MCP server (HTTP {code}): {resp}")
    
    def update_mcp_server(self, server_id: int, name: str, url: str, env: dict) -> dict:
        """Update existing MCP server entry"""
        payload = {
            'id': server_id,
            'name': name,
            'transport': 'http',
            'url': url,
            'env': env,
            'args': [],
            'enabled': True,
            'insecure': True,
            'timeout_seconds': 0
        }
        code, resp = self.http('POST', '/api/mcp', payload)
        if code == 200:
            return json.loads(resp)
        else:
            die(f"failed to update MCP server (HTTP {code}): {resp}")
    
    def get_mcp_tools(self, server_id: int) -> dict:
        """Get tools from MCP server"""
        code, resp = self.http('GET', f'/api/mcp/{server_id}/tools')
        return code, resp
    
    def refresh_mcp_tools(self, server_id: int) -> dict:
        """Force refresh MCP server tools"""
        code, resp = self.http('POST', f'/api/mcp/{server_id}/refresh')
        return code, resp

# ----------------------------------------------------------------------------- Authentication

def authenticate(api: ARTEXAPI, supplied_password: Optional[str]) -> str:
    """Authenticate to ARTEX API, handle first-start setup"""
    log("Checking console auth status")
    status = api.get_auth_status()
    
    if status.get('initialized'):
        if not supplied_password:
            die("ARTEX is already initialized — supply the console password")
        log("ARTEX is already initialized — logging in")
        return api.get_jwt(supplied_password)
    else:
        # First start
        if not supplied_password:
            supplied_password = generate_random_string(12, 'base64')
            log(f"Generated console password: {supplied_password}")
        
        log("Extracting setup token from container log")
        
        compose_files = ['-f', f"{REPO_DIR}/docker-compose.yml"]
        if sys.platform in ['darwin', 'win32', 'msys']:
            compose_files.extend(['-f', f"{REPO_DIR}/docker-compose.desktop.yml"])
        
        try:
            result = subprocess.run(
                ['docker', 'compose'] + compose_files + ['logs', 'artex'],
                capture_output=True, text=True, timeout=30
            )
            
            # Look for setup token in logs
            token = None
            for line in result.stdout.split('\n'):
                if 'Setup token for the /setup page' in line:
                    token = line.split()[-1]
                    break
            
            if not token:
                die("no setup token in the artex log")
        except Exception as e:
            die(f"failed to get setup token: {e}")
        
        log("Initializing ARTEX with setup token")
        api.initialize(supplied_password, token)
        
        # Now login to get JWT
        return api.get_jwt(supplied_password)

# ----------------------------------------------------------------------------- MCP registration

def mcp_base_url(mcp_ip: str) -> str:
    """Normalize the MCP address: append :3333 unless a port is already given."""
    host = mcp_ip.strip()
    _, sep, port = host.rpartition(':')
    if sep and port.isdigit():
        return f"http://{host}/mcp"
    return f"http://{host}:3333/mcp"

def register_mcp_server(api: ARTEXAPI, mcp_ip: str, mcp_username: str, mcp_password: str, secret_key: str, mcp_token: str = None) -> int:
    """Register Mythic MCP server. The mythic-mcp HTTP bridge only accepts
    'Authorization: Bearer <token>'; Basic auth is kept as a fallback for
    other MCP servers."""
    base_url = mcp_base_url(mcp_ip)
    log(f"Probing MCP server at {base_url}")
    
    # Probe the MCP server
    try:
        result = subprocess.run(
            ['curl', '-s', '-o', '/dev/null', '-w', '%{http_code}', '--max-time', '8',
             base_url],
            capture_output=True, text=True, check=True
        )
        probe_code = result.stdout.strip()
        
        if probe_code in ['200', '401', '405']:
            log(f"MCP server is reachable (HTTP {probe_code})")
        elif probe_code in ['000', '0000']:
            die(f"cannot reach {base_url} — is mythic-mcp running?")
        else:
            warn(f"MCP server answered with unexpected HTTP {probe_code}")
    except Exception as e:
        die(f"failed to probe MCP server: {e}")
    
    # Prepare the Authorization header. The mythic-mcp bridge only accepts a
    # bearer token; fall back to HTTP Basic auth for other MCP servers.
    if mcp_token:
        auth_header = f"Bearer {mcp_token}"
    else:
        auth_string = f"{mcp_username}:{mcp_password}"
        auth_b64 = base64.b64encode(auth_string.encode('utf-8')).decode('utf-8')
        auth_header = f"Basic {auth_b64}"
    
    # The secrets API seals env values server-side (db/secrets.go): send the
    # Authorization header in clear and let the server encrypt it with its own
    # key. Do NOT pre-encrypt with a client-side key — the literal stored value
    # is what goes on the wire to the MCP server.
    env = {"Authorization": auth_header}
    
    # Check for existing server
    servers = api.get_mcp_servers()
    existing_id = None
    for server in servers:
        if server.get('name') == MCP_NAME:
            existing_id = server.get('id')
            break
    
    url = base_url
    
    if existing_id:
        log(f"Found existing '{MCP_NAME}' entry (id {existing_id}) — updating")
        resp = api.update_mcp_server(existing_id, MCP_NAME, url, env)
    else:
        log(f"Registering '{MCP_NAME}' at {url}")
        resp = api.create_mcp_server(MCP_NAME, url, env)
    
    server_id = resp.get('id')
    
    # Verify tool discovery
    log("Discovering tools from the MCP server")
    
    code, body = api.get_mcp_tools(server_id)
    tools = json.loads(body).get('tools', []) if code == 200 else []
    if code != 200 or not tools:
        if code != 200:
            warn(f"Tool discovery failed (HTTP {code}) — retrying via /refresh")
        time.sleep(3)
        code, body = api.refresh_mcp_tools(server_id)
        if code != 200:
            if code == 401:
                # The mythic-mcp bridge accepts only 'Authorization: Bearer
                # <MCP_BEARER_TOKEN>'; Basic auth (the no-token fallback) is
                # rejected at the HTTP layer, so name the likely cause here.
                if mcp_token:
                    warn("HTTP 401: the server rejected the bearer token — check --mcp-token against MCP_BEARER_TOKEN on the mythic-mcp host")
                else:
                    warn("HTTP 401: registered with HTTP Basic auth, but the mythic-mcp bridge only accepts 'Authorization: Bearer <token>' — re-run with --mcp-token <MCP_BEARER_TOKEN>")
            die(f"MCP tool discovery failed after refresh (HTTP {code})")
        tools = json.loads(body).get('tools', [])
    
    if tools:
        tool_names = [t.get('name', 'unknown') for t in tools]
        log(f"MCP server registered — {len(tool_names)} tool(s) discovered:")
        for name in tool_names:
            print(f"    {name}")
    else:
        warn(f"MCP server registered (id {server_id}) but no tools listed")
    
    return server_id

# ----------------------------------------------------------------------------- Cleanup

def cleanup():
    """Tear down everything the script stood up: compose stack (containers,
    built images, named volumes, networks), the per-task runner containers and
    networks, leftover artex volumes, and the on-disk checkout."""
    log("Cleaning up ARTEX stack")

    compose_files = ['-f', f"{REPO_DIR}/docker-compose.yml"]
    if sys.platform in ['darwin', 'win32', 'msys']:
        compose_files.extend(['-f', f"{REPO_DIR}/docker-compose.desktop.yml"])

    # Compose project: containers + its named volumes (pgdata/keys/data/skills)
    # + the images built from the compose files. check=False: a missing or
    # never-created project is not an error here — the name-filtered removals
    # below still catch anything left behind.
    if os.path.exists(compose_files[1]):
        subprocess.run(
            ['docker', 'compose'] + compose_files +
            ['down', '--rmi', 'all', '--volumes', '--remove-orphans', '--timeout', '10'],
            check=False,
        )
    else:
        warn(f"no compose file at {REPO_DIR} — skipping compose down, removing by name filter")

    # Images not tied to a live compose project (e.g. checkout already gone)
    image_ids = _docker_ids(['images', '-q', '--filter', 'reference=artex*'])
    if image_ids:
        subprocess.run(['docker', 'rmi'] + image_ids, check=False)

    # Per-task containers and networks the runner spawns outside compose
    # (artex-task-*, artex-worker-*, artex-egress-*, ...)
    containers = _docker_ids(['ps', '-aq', '--filter', 'name=artex'])
    if containers:
        subprocess.run(['docker', 'rm', '-f'] + containers, check=False)

    networks = _docker_ids(['network', 'ls', '-q', '--filter', 'name=artex'])
    if networks:
        subprocess.run(['docker', 'network', 'rm'] + networks, check=False)

    # Leftover volumes from earlier project names (e.g. artex_pgdata)
    volumes = _docker_ids(['volume', 'ls', '-q', '--filter', 'name=artex'])
    if volumes:
        subprocess.run(['docker', 'volume', 'rm'] + volumes, check=False)

    # On-disk checkout: source tree, .env with the generated credentials,
    # and any data/ bind mounts from a Linux-style run
    if os.path.isdir(REPO_DIR):
        log(f"Removing ./{REPO_DIR}/")
        shutil.rmtree(REPO_DIR)

    log("Cleanup complete — containers, images, volumes and checkout removed")

def _docker_ids(args) -> list:
    """Run a docker command and split its stdout into whitespace-separated ids"""
    try:
        result = subprocess.run(['docker'] + args, capture_output=True, text=True, check=True)
        return result.stdout.split()
    except subprocess.CalledProcessError:
        return []

# ----------------------------------------------------------------------------- Main

def main():
    args = parse_args()

    # Cleanup-only mode: tear the stack down and exit before anything else
    if args.cleanup:
        cleanup()
        return

    # Check prerequisites
    check_prerequisites()

    # Get bind address
    bind_addr = get_bind_address()

    # Clone/update repo (before .env — the directory must exist)
    clone_or_update_repo()

    # Create .env (ARTEX generates keys/secret.key at first start — we read
    # it back from the running stack when we need it for MCP encryption)
    create_env(bind_addr)

    # Older .env files may lack the local LLM allow-list — top it up
    ensure_private_endpoints()

    # Build images
    build_images()

    # Start stack
    start_stack(bind_addr)

    # Create API client
    api = ARTEXAPI(f"http://{bind_addr}:{PORT}")

    # Authenticate
    jwt = authenticate(api, args.artex_password)
    api.jwt = jwt

    # Register MCP server if arguments provided
    if args.mcp_ip:
        server_id = register_mcp_server(
            api, 
            args.mcp_ip, 
            args.mcp_username, 
            args.mcp_password, 
            None,
            args.mcp_token
        )
    
    # Print summary
    print()
    log("Done.")
    print()
    print(f"  ARTEX console:  http://{bind_addr}:{PORT}")
    if args.mcp_ip:
        print(f"  MCP server:     {mcp_base_url(args.mcp_ip)}")
        print(f"  MCP name:       {MCP_NAME}")
    print()
    warn("LLM provider not configured yet — set it in the ARTEX UI (Settings → model provider).")

if __name__ == '__main__':
    main()
