import os
import re
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
        backend=default_backend()
    )
    return kdf.derive(password.encode())

def encrypt_file(password: str, data: bytes) -> bytes:
    salt = os.urandom(16)
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    encrypted = aesgcm.encrypt(nonce, data, None)
    return salt + nonce + encrypted

def decrypt_file(password: str, encrypted_data: bytes) -> bytes:
    salt = encrypted_data[:16]
    nonce = encrypted_data[16:28]
    ciphertext = encrypted_data[28:]
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None)

def browse_file():
    filename = filedialog.askopenfilename(
        title="Select file to encrypt/decrypt",
        filetypes=[("All files", "*.*")]
    )
    if filename:
        file_path.set(filename)

def toggle_password():
    if show_password_var.get():
        password_entry.config(show="")
    else:
        password_entry.config(show="*")

def encrypt_action():
    filepath = file_path.get()
    password = password_entry.get()
    
    if not filepath:
        update_status("Please select a file.", "red")
        return
    if not password:
        update_status("Please enter a password.", "red")
        return
    
    try:
        progress_bar.start()
        encrypt_btn.config(state="disabled")
        decrypt_btn.config(state="disabled")
        root.update()
        
        with open(filepath, "rb") as f:
            file_data = f.read()
        
        encrypted_data = encrypt_file(password, file_data)
        
        out_file = filepath + ".enc"
        with open(out_file, "wb") as f:
            f.write(encrypted_data)
        
        update_status(f"File encrypted successfully: {os.path.basename(out_file)}", "green")
        
    except Exception as e:
        update_status(f"Encryption failed: {str(e)}", "red")
    
    finally:
        progress_bar.stop()
        encrypt_btn.config(state="normal")
        decrypt_btn.config(state="normal")

def decrypt_action():
    filepath = file_path.get()
    password = password_entry.get()
    
    if not filepath:
        update_status("Please select a file.", "red")
        return
    if not password:
        update_status("Please enter a password.", "red")
        return
    
    try:
        progress_bar.start()
        encrypt_btn.config(state="disabled")
        decrypt_btn.config(state="disabled")
        root.update()
        
        with open(filepath, "rb") as f:
            encrypted_data = f.read()
        
        decrypted_data = decrypt_file(password, encrypted_data)
        
        if filepath.endswith(".enc"):
            out_file = filepath[:-4]
        else:
            out_file = filepath + ".dec"
        
        with open(out_file, "wb") as f:
            f.write(decrypted_data)
        
        update_status(f"File decrypted successfully: {os.path.basename(out_file)}", "green")
        
    except Exception as e:
        update_status(f"Decryption failed: {str(e)}", "red")
    
    finally:
        progress_bar.stop()
        encrypt_btn.config(state="normal")
        decrypt_btn.config(state="normal")

def update_status(message, color):
    status_label.config(text=message, fg=color)

def check_password_strength(event=None):
    password = password_entry.get()
    
    if not password:
        strength_label.config(text="", fg="white")
        return
    
    score = 0
    feedback = []
    
    if len(password) >= 8:
        score += 1
    else:
        feedback.append("at least 8 characters")
    
    if re.search(r"[a-z]", password):
        score += 1
    else:
        feedback.append("lowercase letters")
    
    if re.search(r"[A-Z]", password):
        score += 1
    else:
        feedback.append("uppercase letters")
    
    if re.search(r"[0-9]", password):
        score += 1
    else:
        feedback.append("numbers")
    
    if re.search(r"[@$!%*?&#+\-_=]", password):
        score += 1
    else:
        feedback.append("special characters")
    
    if score <= 2:
        strength = "Weak"
        color = "#ff4444"
    elif score == 3:
        strength = "Medium"
        color = "#ffaa00"
    elif score == 4:
        strength = "Good"
        color = "#88cc00"
    else:
        strength = "Strong"
        color = "#00cc44"
    
    strength_text = f"Password Strength: {strength}"
    if feedback and score < 5:
        strength_text += f" (Add: {', '.join(feedback[:2])})"
    
    strength_label.config(text=strength_text, fg=color)

def clear_fields():
    file_path.set("")
    password_entry.delete(0, tk.END)
    update_status("Fields cleared", "#888888")

def on_enter_key(event):
    encrypt_action()


root = tk.Tk()
root.title("Secure File Encryption Tool")
root.geometry("600x400")
root.configure(bg="#2b2b2b")
root.resizable(False, False)

style = ttk.Style()
style.theme_use('clam')

file_path = tk.StringVar()
show_password_var = tk.BooleanVar()

main_frame = tk.Frame(root, bg="#2b2b2b", padx=20, pady=20)
main_frame.pack(fill="both", expand=True)

title_label = tk.Label(main_frame, text="Secure File Encryption Tool", 
                    font=("Arial", 16, "bold"), fg="#ffffff", bg="#2b2b2b")
title_label.grid(row=0, column=0, columnspan=3, pady=(0, 20))

file_frame = tk.Frame(main_frame, bg="#2b2b2b")
file_frame.grid(row=1, column=0, columnspan=3, sticky="ew", pady=(0, 15))
file_frame.columnconfigure(1, weight=1)

tk.Label(file_frame, text="Select File:", font=("Arial", 11, "bold"), 
        fg="#ffffff", bg="#2b2b2b").grid(row=0, column=0, sticky="w", padx=(0, 10))

file_entry = tk.Entry(file_frame, textvariable=file_path, font=("Arial", 10), 
                    bg="#404040", fg="#ffffff", insertbackground="#ffffff")
file_entry.grid(row=0, column=1, sticky="ew", padx=(0, 10))

browse_btn = tk.Button(file_frame, text="Browse", command=browse_file,
                    bg="#4a4a4a", fg="#ffffff", font=("Arial", 10),
                    relief="flat", padx=15, cursor="hand2")
browse_btn.grid(row=0, column=2)

password_frame = tk.Frame(main_frame, bg="#2b2b2b")
password_frame.grid(row=2, column=0, columnspan=3, sticky="ew", pady=(0, 10))
password_frame.columnconfigure(1, weight=1)

tk.Label(password_frame, text="Password:", font=("Arial", 11, "bold"), 
        fg="#ffffff", bg="#2b2b2b").grid(row=0, column=0, sticky="w", padx=(0, 10))

password_entry = tk.Entry(password_frame, show="*", font=("Arial", 10), 
                        bg="#404040", fg="#ffffff", insertbackground="#ffffff")
password_entry.grid(row=0, column=1, sticky="ew", padx=(0, 10))
password_entry.bind("<KeyRelease>", check_password_strength)
password_entry.bind("<Return>", on_enter_key)

show_password_check = tk.Checkbutton(password_frame, text="Show", variable=show_password_var,
                                command=toggle_password, bg="#2b2b2b", fg="#ffffff",
                                selectcolor="#404040", font=("Arial", 9))
show_password_check.grid(row=0, column=2)

strength_label = tk.Label(main_frame, text="", font=("Arial", 9, "italic"), 
                        bg="#2b2b2b", fg="#ffffff")
strength_label.grid(row=3, column=0, columnspan=3, sticky="w", pady=(0, 15))

button_frame = tk.Frame(main_frame, bg="#2b2b2b")
button_frame.grid(row=4, column=0, columnspan=3, pady=(0, 15))

encrypt_btn = tk.Button(button_frame, text="🔒 Encrypt", command=encrypt_action,
                    bg="#2e7d32", fg="#ffffff", font=("Arial", 11, "bold"),
                    relief="flat", padx=20, pady=8, cursor="hand2")
encrypt_btn.pack(side="left", padx=(0, 10))

decrypt_btn = tk.Button(button_frame, text="🔓 Decrypt", command=decrypt_action,
                    bg="#1976d2", fg="#ffffff", font=("Arial", 11, "bold"),
                    relief="flat", padx=20, pady=8, cursor="hand2")
decrypt_btn.pack(side="left", padx=(0, 10))

clear_btn = tk.Button(button_frame, text="🗑️ Clear", command=clear_fields,
                    bg="#d32f2f", fg="#ffffff", font=("Arial", 11, "bold"),
                    relief="flat", padx=20, pady=8, cursor="hand2")
clear_btn.pack(side="left")

progress_bar = ttk.Progressbar(main_frame, mode='indeterminate')
progress_bar.grid(row=5, column=0, columnspan=3, sticky="ew", pady=(0, 15))

status_label = tk.Label(main_frame, text="Ready to encrypt or decrypt files", 
                    font=("Arial", 10, "italic"), fg="#bbbbbb", bg="#2b2b2b")
status_label.grid(row=6, column=0, columnspan=3, pady=(0, 10))

footer_label = tk.Label(main_frame, text="Enter password and press Enter or click Encrypt/Decrypt", 
                    font=("Arial", 8), fg="#888888", bg="#2b2b2b")
footer_label.grid(row=7, column=0, columnspan=3)

main_frame.columnconfigure(0, weight=1)

password_entry.focus_set()

root.mainloop()
