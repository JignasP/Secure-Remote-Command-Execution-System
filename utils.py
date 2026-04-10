import os
import hashlib
import shlex
from cryptography.fernet import Fernet

def generate_key(key_path="secret.key"):
    """Generates a key and saves it to a file."""
    key = Fernet.generate_key()
    with open(key_path, "wb") as key_file:
        key_file.write(key)
    return key

def load_key(key_path="secret.key"):
    """Loads the key from the current directory."""
    if not os.path.exists(key_path):
        return generate_key(key_path)
    return open(key_path, "rb").read()

def encrypt_message(message, key):
    """Encrypts a message."""
    f = Fernet(key)
    return f.encrypt(message.encode())

def decrypt_message(token, key):
    """Decrypts a message."""
    f = Fernet(key)
    return f.decrypt(token).decode()

def hash_password(password):
    """Hashes a password for secure storage."""
    return hashlib.sha256(password.encode()).hexdigest()

def validate_command(command_str):
    """
    Validates the command to prevent common injection attacks.
    For this mini-project, we allow a set of safe tools and use shlex to safely 
    split the command.
    """
    safe_commands = ["echo", "ls", "dir", "whoami", "hostname", "date", "uptime", "tasklist"]
    
    try:
        # On Windows, shlex.split can be problematic with backslashes, 
        # but for simple commands it's okay.
        args = shlex.split(command_str)
        if not args:
            return False, "Empty command"
        
        cmd = args[0].lower()
        if cmd not in safe_commands:
            return False, f"Command '{cmd}' is not allowed for security reasons."
        
        # Check for dangerous characters in arguments
        forbidden_chars = [';', '&', '|', '>', '<', '`', '$']
        for arg in args:
            if any(char in arg for char in forbidden_chars):
                return False, "Dangerous characters detected in arguments."
        
        # Windows-specific tweaks to prevent hangs
        if os.name == 'nt':
            if cmd == 'date' and '/t' not in [a.lower() for a in args]:
                args.append('/t')
                
        return True, args
    except Exception as e:
        return False, str(e)
