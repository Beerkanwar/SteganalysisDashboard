import streamlit as st
import numpy as np
from PIL import Image
import os
import io
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag

# --- Cryptography Module ---

def derive_key(password: str, salt: bytes) -> bytes:
    """Derives a 256-bit key from the given password and salt using PBKDF2HMAC."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
    )
    return kdf.derive(password.encode('utf-8'))

def encrypt_message(message: str, password: str) -> bytes:
    """
    Encrypts a message using AES-256-GCM. 
    Returns tightly packed bytes: [Salt (16)] + [Nonce (12)] + [Ciphertext] + [Auth Tag (16)]
    """
    salt = os.urandom(16)
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    
    message_bytes = message.encode('utf-8')
    # encrypt returns ciphertext + tag appended
    ciphertext_and_tag = aesgcm.encrypt(nonce, message_bytes, None)
    
    # Separate ciphertext and auth tag as explicitly required
    ciphertext = ciphertext_and_tag[:-16]
    auth_tag = ciphertext_and_tag[-16:]
    
    # Form the final byte payload
    payload = salt + nonce + ciphertext + auth_tag
    return payload

def decrypt_message(payload: bytes, password: str) -> str:
    """
    Decrypts a packed payload using AES-256-GCM.
    Handles separating the nonce, ciphertext, and auth tag.
    """
    # Minimum length checks: 16 (salt) + 12 (nonce) + 16 (tag) = 44 bytes
    if len(payload) < 44:
        raise ValueError("Payload is too short or corrupted.")
        
    # Separate the extracted bytes
    salt = payload[:16]
    nonce = payload[16:28]
    # Ciphertext starts at 28 and ends before the last 16 bytes (auth tag)
    ciphertext = payload[28:-16]
    auth_tag = payload[-16:]
    
    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    
    # Reassemble for the cryptography library which expects ciphertext + tag
    ciphertext_and_tag = ciphertext + auth_tag
    
    try:
        plaintext_bytes = aesgcm.decrypt(nonce, ciphertext_and_tag, None)
        return plaintext_bytes.decode('utf-8')
    except InvalidTag:
        raise ValueError("Decryption failed. Incorrect password or tampered data.")

# --- Steganography Module ---

def bytes_to_bits(data: bytes) -> str:
    """Converts a bytes object to a binary string."""
    return ''.join([f"{byte:08b}" for byte in data])

def bits_to_bytes(bits: str) -> bytes:
    """Converts a binary string back to a bytes object."""
    byte_array = bytearray()
    for i in range(0, len(bits), 8):
        byte_segment = bits[i:i+8]
        byte_array.append(int(byte_segment, 2))
    return bytes(byte_array)

def hide_payload_in_image(image: Image.Image, payload_bytes: bytes) -> Image.Image:
    """Hides payload bytes within the image using LSB steganography on RGB channels."""
    if image.mode != 'RGB':
        image = image.convert('RGB')
        
    # Copy to avoid mutating original and get a flat view
    img_arr = np.array(image, copy=True)
    flat_arr = img_arr.reshape(-1)
    
    # Generate binary strings
    payload_bits = bytes_to_bits(payload_bytes)
    payload_len = len(payload_bits)
    
    # Prepend 32-bit header
    header_bits = f"{payload_len:032b}"
    total_bits = header_bits + payload_bits
    
    # Check capacity: Width * Height * 3
    max_capacity = img_arr.size
    if len(total_bits) > max_capacity:
        raise ValueError(f"Image is too small to hold the payload. Required bits: {len(total_bits)}, Image capacity: {max_capacity} bits.")
    
    # Use numpy integer arrays for fast bitwise operations
    bits_array = np.array(list(total_bits), dtype=np.uint8)
    
    # 1. Zero out the LSB in target pixels
    flat_arr[:len(total_bits)] &= ~1
    # 2. Add the bits from the binary string
    flat_arr[:len(total_bits)] |= bits_array
    
    return Image.fromarray(img_arr, mode='RGB')

def extract_payload_from_image(image: Image.Image) -> bytes:
    """Extracts the hidden payload bytes from a stego-image's LSBs."""
    if image.mode != 'RGB':
        image = image.convert('RGB')
        
    img_arr = np.array(image)
    flat_arr = img_arr.reshape(-1)
    
    # Extract the first 32 bits for the length header
    header_bits_arr = flat_arr[:32] & 1
    header_bits = ''.join(header_bits_arr.astype(str))
    payload_len = int(header_bits, 2)
    
    total_len = 32 + payload_len
    
    if total_len > img_arr.size:
        raise ValueError("Metadata length exceeds image capacity. Image might be corrupted or not contain a valid payload.")
        
    # Extract the exact number of remaining bits
    payload_bits_arr = flat_arr[32:total_len] & 1
    payload_bits = ''.join(payload_bits_arr.astype(str))
    
    # Convert them back to bytes
    return bits_to_bytes(payload_bits)

# --- Streamlit User Interface ---

def main():
    st.set_page_config(page_title="Steganography & Crypto Engine", page_icon="🔐", layout="centered")
    st.title("🔐 Steganography & Crypto Engine")
    st.markdown("Hide secret messages securely within images using **AES-256-GCM** encryption and **LSB Steganography**.")
    
    tab1, tab2 = st.tabs(["🔒 Hide Data", "🔓 Extract Data"])
    
    with tab1:
        st.header("Hide Secret Data")
        
        # Accept .tif and .png
        cover_image_file = st.file_uploader("Upload Cover Image (.png, .tif)", type=["png", "tif"], key="hide_img")
        secret_message = st.text_area("Secret Message", placeholder="Enter your highly confidential message here...")
        password = st.text_input("Password", type="password", help="Strong password for AES-256-GCM encryption", key="hide_pass")
        
        if st.button("Generate Stego Image"):
            if not cover_image_file:
                st.error("Please upload a cover image.")
            elif not secret_message:
                st.error("Please enter a secret message.")
            elif not password:
                st.error("Please enter a password.")
            else:
                try:
                    with st.spinner("Encrypting and hiding data..."):
                        cover_image = Image.open(cover_image_file)
                        
                        # Apply encryption
                        payload_bytes = encrypt_message(secret_message, password)
                        
                        # Apply steganography
                        stego_image = hide_payload_in_image(cover_image, payload_bytes)
                        
                        # Standardize to PNG to preserve LSBs without loss
                        buf = io.BytesIO()
                        stego_image.save(buf, format="PNG")
                        byte_im = buf.getvalue()
                        
                        st.success("Message successfully encrypted and hidden!")
                        st.download_button(
                            label="Download Stego Image (.png)",
                            data=byte_im,
                            file_name="stego_image.png",
                            mime="image/png"
                        )
                except ValueError as ve:
                    st.error(f"Error: {ve}")
                except Exception as e:
                    st.error(f"An unexpected error occurred: {e}")

    with tab2:
        st.header("Extract & Decrypt Data")
        
        # Same formats as hide tab
        stego_image_file = st.file_uploader("Upload Stego Image (.png, .tif)", type=["png", "tif"], key="extract_img")
        extract_password = st.text_input("Password", type="password", help="Password used for encryption", key="extract_pass")
        
        if st.button("Extract & Decrypt"):
            if not stego_image_file:
                st.error("Please upload a stego image.")
            elif not extract_password:
                st.error("Please enter the password.")
            else:
                try:
                    with st.spinner("Extracting and decrypting..."):
                        stego_image = Image.open(stego_image_file)
                        
                        # Extract the bits and convert to bytes
                        extracted_payload = extract_payload_from_image(stego_image)
                        
                        # Decrypt (will throw ValueError if auth tag is invalid)
                        decrypted_message = decrypt_message(extracted_payload, extract_password)
                        
                        st.success("Message successfully extracted and decrypted!")
                        st.text_area("Decrypted Message", value=decrypted_message, height=200, disabled=True)
                        
                except ValueError as ve:
                    st.error(f"Extraction Failed: {ve}")
                except Exception as e:
                    st.error(f"An unexpected error occurred. Missing payload or tampered image. Details: {e}")

if __name__ == "__main__":
    main()
