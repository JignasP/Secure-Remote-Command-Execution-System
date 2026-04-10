import socket
import getpass
from utils import load_key, encrypt_message, decrypt_message

# Configuration
HOST = '10.1.18.171'  # The server's hostname or IP address
PORT = 65432        # The port used by the server

def start_client():
    key = load_key()
    print("[*] Client started. Connecting to server...")
    
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.connect((HOST, PORT))
            print(f"[*] Connected to {HOST}:{PORT}")
        except ConnectionRefusedError:
            print("[!] Error: Server is not running or connection refused.")
            return
            
        # 1. Authentication Phase
        # password = getpass.getpass("Enter administrator password: ")
        password = input("Enter administrator password: ")
        s.sendall(encrypt_message(password, key))
        
        # Receive auth response
        auth_resp_data = s.recv(1024)
        auth_resp = decrypt_message(auth_resp_data, key)
        
        if auth_resp == "AUTH_FAILED":
            print("[!] Authentication failed. Incorrect password.")
            return
        elif auth_resp == "AUTH_SUCCESS":
            print("[*] Authentication successful!")
        else:
            print(f"[!] Unexpected response from server: {auth_resp}")
            return
            
        # 2. Command Execution Phase
        print("\nWelcome to the Secure Remote Shell.")
        print("Type 'exit' to quit. Available commands: echo, ls, dir, whoami, hostname, date, uptime, tasklist")
        
        while True:
            command_str = input("Shell> ")
            if not command_str.strip():
                continue
            
            # Send command
            s.sendall(encrypt_message(command_str, key))
            
            if command_str.lower() == 'exit':
                print("[*] Closing connection...")
                break
                
            # Receive response
            try:
                data = s.recv(4096)
                if not data:
                    print("[!] Connection closed by server.")
                    break
                
                response = decrypt_message(data, key)
                print(f"\n--- Server Response ---\n{response}\n-----------------------")
            except Exception as e:
                print(f"[!] Error receiving response: {e}")
                break

if __name__ == "__main__":
    start_client()
