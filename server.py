import socket
import subprocess
import os
from utils import load_key, decrypt_message, encrypt_message, hash_password, validate_command

# Configuration
HOST = '0.0.0.0'    # Listen on all available network interfaces
PORT = 65432        # Port to listen on (non-privileged ports are > 1023)
# For demo purposes, we have a hardcoded hashed password (e.g., 'admin123')
PASSWORD_HASH = hash_password("admin123")

import threading
import logging

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler("server.log")
    ]
)

def handle_client(conn, addr, key):
    logging.info(f"Connected by {addr}")
    try:
        # 1. Authentication Phase
        auth_data = conn.recv(1024)
        if not auth_data:
            return
        
        try:
            received_password = decrypt_message(auth_data, key)
        except Exception:
            logging.warning(f"Failed to decrypt auth data from {addr}")
            conn.sendall(encrypt_message("AUTH_FAILED", key))
            return

        if hash_password(received_password) != PASSWORD_HASH:
            logging.warning(f"Authentication failed for {addr}")
            conn.sendall(encrypt_message("AUTH_FAILED", key))
            return
        
        logging.info(f"User at {addr} authenticated successfully.")
        conn.sendall(encrypt_message("AUTH_SUCCESS", key))
        
        # 2. Command Execution Phase
        while True:
            data = conn.recv(4096)
            if not data:
                break
            
            try:
                command_str = decrypt_message(data, key)
            except Exception:
                logging.warning(f"Failed to decrypt command from {addr}")
                break

            logging.info(f"Received command from {addr}: {command_str}")
            
            if command_str.lower() == 'exit':
                logging.info(f"Client {addr} requested to close connection.")
                break
                
            # Security: Validate the command
            is_valid, result = validate_command(command_str)
            if not is_valid:
                logging.warning(f"Invalid or blocked command from {addr}: {result}")
                conn.sendall(encrypt_message(f"SECURITY ALERT: {result}", key))
                continue
                
            # Execute the command
            try:
                exec_args = result
                # On Windows, many commands are cmd built-ins or need shell execution.
                builtins = ['dir', 'ls', 'date', 'echo', 'time']
                if os.name == 'nt' and result[0].lower() in builtins:
                    exec_args = ['cmd', '/c'] + result
                    
                proc_result = subprocess.run(exec_args, capture_output=True, text=True, timeout=10)
                output = proc_result.stdout if proc_result.stdout else proc_result.stderr
                if not output:
                    output = "Command executed with no output."
            except subprocess.TimeoutExpired:
                output = "Error: Command timed out."
            except Exception as e:
                output = f"Error during execution: {str(e)}"
                
            # Send back the results
            conn.sendall(encrypt_message(output, key))
            
    except Exception as e:
        logging.error(f"Error handling client {addr}: {e}")
    finally:
        conn.close()
        logging.info(f"Connection closed for {addr}")

def start_server():
    key = load_key()
    logging.info(f"Server started on {HOST}:{PORT}")
    logging.info(f"Encryption key loaded.")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, PORT))
        s.listen(5)
        
        while True:
            conn, addr = s.accept()
            client_thread = threading.Thread(target=handle_client, args=(conn, addr, key))
            client_thread.daemon = True
            client_thread.start()

if __name__ == "__main__":
    start_server()
