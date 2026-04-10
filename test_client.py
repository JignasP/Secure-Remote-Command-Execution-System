import socket
import os
import sys
from utils import load_key, encrypt_message, decrypt_message

# Configuration
HOST = '10.1.18.171'
PORT = 65432

def test_run():
    key = load_key()
    print("[*] Test client starting...")
    
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.connect((HOST, PORT))
            print("[*] Connected to server.")
        except ConnectionRefusedError:
            print("[!] Fail: Server not running.")
            return

        # 1. Authentication
        password = "admin123"
        s.sendall(encrypt_message(password, key))
        
        auth_resp_data = s.recv(1024)
        auth_resp = decrypt_message(auth_resp_data, key)
        
        if auth_resp != "AUTH_SUCCESS":
            print(f"[!] Fail: Authentication failed ({auth_resp}).")
            return
        print("[*] Authentication success.")

        # 2. Test Commands
        commands = ["whoami", "date", "dir", "exit"]
        for cmd in commands:
            print(f"\n[*] Sending command: {cmd}")
            s.sendall(encrypt_message(cmd, key))
            
            if cmd == "exit":
                print("[*] Test complete.")
                break
                
            data = s.recv(4096)
            if not data:
                print("[!] Fail: Connection closed.")
                break
            
            response = decrypt_message(data, key)
            print(f"--- Response ---\n{response}\n----------------")

if __name__ == "__main__":
    test_run()
