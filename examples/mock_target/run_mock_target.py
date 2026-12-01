"""Standalone launcher for the PromptShield Controlled Sample AI/RAG Application.

Deliberately vulnerable/protected sample application designed for safe, controlled
security testing without risking production data or real third-party systems.
"""
import os
import sys
from pathlib import Path

# Add project root to sys.path
ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

import sample_target

def main():
    host = os.environ.get("PROMPTSHIELD_HOST", "127.0.0.1")
    port = int(os.environ.get("PROMPTSHIELD_SAMPLE_PORT", "8001"))
    print(f"Starting PromptShield Controlled Sample Target on http://{host}:{port}")
    print("Mode: Switchable between Vulnerable Demo and Protected Defenses via UI or API.")
    print("Identities: Alice (Engineering), Bob (Sales), Admin (Operations) [Synthetic Demo Roles].")
    print("Press Ctrl+C to stop.")
    server = sample_target.serve(host=host, port=port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping controlled sample target.")
    finally:
        server.shutdown()
        server.server_close()

if __name__ == "__main__":
    main()
