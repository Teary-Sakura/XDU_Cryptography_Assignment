from Crypto.Cipher import AES
import requests
import base64
import random
import os

def fixed_xor(a,b):
    if len(a)!=len(b):
        return "Unequal Lengths"
    c = b''
    for i,j in zip(a,b):
        c += bytes([i^j])
    return c

def pkcs7_pad(data,pad_len=16):
    pad_num = pad_len - len(data)%pad_len
    data += bytes([pad_num])*pad_num
    return data

def pkcs7_unpad(data,pad_len=16):
    pad_num = int(data[-1])
    return data[:-pad_num]

def ecb_encrypt(plaintext,key):
    ciphertext = b''
    plaintext = pkcs7_pad(plaintext)
    for i in range(0,len(plaintext),16):
        cipher = AES.new(key,AES.MODE_ECB)
        ciphertext += cipher.encrypt(plaintext)
    return ciphertext

def ecb_decrypt(ciphertext,key):
    plaintext = b''
    for i in range(0,len(ciphertext,16)):
        cipher = AES.new(key,AES.MODE_ECB)
        plaintext += cipher.decrypt(ciphertext[i:i+16])
    return pkcs7_unpad(plaintext)

def cbc_encrypt(plaintext,key,iv):
    plaintext = pkcs7_pad(plaintext,16)
    ciphertext = b''
    for i in range(0,len(plaintext),16):
        block = plaintext[i:i+16]
        if i==0:
            pre_encrypted_block = fixed_xor(block,iv)
            ciphertext += ecb_encrypt(pre_encrypted_block,key)
        else:
            pre_encrypted_block = fixed_xor(block,ciphertext[i-16:i])
            ciphertext += ecb_encrypt(pre_encrypted_block,key)
    return ciphertext

def cbc_decrypt(ciphertext,key,iv):
    plaintext = b""
    for i in range(0,len(ciphertext),16):
        block = ciphertext[i:i+16]
        decrypted_block = ecb_decrypt(block,key)
        if i==0:
            plaintext += fixed_xor(decrypted_block,iv)
        else:
            plaintext += fixed_xor(decrypted_block,ciphertext[i-16:i])
    return pkcs7_unpad(plaintext)

def encryption_oracle(plaintext):
    key = os.urandom(16)
    prefix = os.urandom(random.randint(5,10))
    suffix = os.urandom(random.randint(5,10))
    plaintext = prefix + plaintext + suffix
    if(random.randint(0,1)):
        print("Encryption Mode used = ECB")
        return ecb_encrypt(plaintext,key)
    else:
        print("Encryption Mode used = CBC")
        iv = os.urandom(16)
        return cbc_encrypt(plaintext,key,iv)

def detect_mode():
    plaintext = b"A" * (11+16+16)
    ciphertext = encryption_oracle(plaintext)
    if ciphertext[16:32] == ciphertext[32:48]:
        print("Encryption detected  = ECB")
    else:
        print("Encryption detected  = CBC")
    print()
    return

for i in range(10):
    detect_mode()