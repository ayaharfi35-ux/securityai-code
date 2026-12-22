import subprocess
import hashlib
import pickle


def run_command(user_input: str):
    # CWE-78: OS Command Injection via shell=True
    return subprocess.run(f"echo {user_input}", shell=True)


def weak_password_hash(password: str) -> str:
    # CWE-327: Weak cryptographic hash MD5
    return hashlib.md5(password.encode()).hexdigest()


def load_payload(raw: bytes):
    # CWE-502: Insecure deserialization with pickle
    return pickle.loads(raw)
