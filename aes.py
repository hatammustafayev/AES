#!/usr/bin/env python3

import os
import sys
import time
import hmac
import hashlib
import getpass

from Crypto.Cipher import AES
from Crypto.Util.strxor import strxor
from pyasn1.type import univ, namedtype
from pyasn1.codec.der.encoder import encode
from pyasn1.codec.der.decoder import decode


BLOCK = 16
AES_CBC_OID = "2.16.840.1.101.3.4.1.2"
SHA256_OID = "2.16.840.1.101.3.4.2.1"


class PBKDF2Params(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType('salt', univ.OctetString()),
        namedtype.NamedType('iterationCount', univ.Integer()),
        namedtype.NamedType('keyLength', univ.Integer())
    )


class AESInfo(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType('algorithm', univ.ObjectIdentifier()),
        namedtype.NamedType('iv', univ.OctetString())
    )


class AlgorithmIdentifier(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType('algorithm', univ.ObjectIdentifier()),
        namedtype.NamedType('parameters', univ.Null())
    )


class DigestInfo(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType('digestAlgorithm', AlgorithmIdentifier()),
        namedtype.NamedType('digest', univ.OctetString())
    )


class EncInfo(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType('kdfInfo', PBKDF2Params()),
        namedtype.NamedType('cipherInfo', AESInfo()),
        namedtype.NamedType('hmacInfo', DigestInfo())
    )


def usage():
    print("Usage:")
    print("-encrypt <plaintextfile> <ciphertextfile>")
    print("-decrypt <ciphertextfile> <plaintextfile>")
    sys.exit(1)


def benchmark():
    salt = os.urandom(8)
    password = b"benchmark"

    start = time.time()
    hashlib.pbkdf2_hmac("sha1", password, salt, 10000, 48)
    stop = time.time()

    took = stop - start
    if took == 0:
        return 10000

    return int(10000 / took)


def derive_keys(password, salt, iterations):
    key = hashlib.pbkdf2_hmac("sha1", password, salt, iterations, 48)
    key_aes = key[:16]
    key_hmac = key[16:]
    return key_aes, key_hmac


def pkcs5_pad(data):
    pad_len = BLOCK - (len(data) % BLOCK)
    return data + bytes([pad_len]) * pad_len


def pkcs5_unpad(data):
    pad_len = data[-1]
    return data[:-pad_len]


def cbc_encrypt(key, iv, plaintext):
    cipher = AES.new(key, AES.MODE_ECB)
    result = b""
    current_iv = iv

    for i in range(0, len(plaintext), BLOCK):
        block = plaintext[i:i + BLOCK]
        xored = strxor(block, current_iv)
        enc = cipher.encrypt(xored)
        result += enc
        current_iv = enc

    return result


def cbc_decrypt(key, iv, ciphertext):
    cipher = AES.new(key, AES.MODE_ECB)
    result = b""
    current_iv = iv

    for i in range(0, len(ciphertext), BLOCK):
        block = ciphertext[i:i + BLOCK]
        dec = cipher.decrypt(block)
        plain_block = strxor(dec, current_iv)
        result += plain_block
        current_iv = block

    return result


def make_der_header(salt, iterations, key_len, iv, mac):
    enc_info = EncInfo()

    enc_info['kdfInfo']['salt'] = salt
    enc_info['kdfInfo']['iterationCount'] = iterations
    enc_info['kdfInfo']['keyLength'] = key_len

    enc_info['cipherInfo']['algorithm'] = univ.ObjectIdentifier(AES_CBC_OID)
    enc_info['cipherInfo']['iv'] = iv

    enc_info['hmacInfo']['digestAlgorithm']['algorithm'] = univ.ObjectIdentifier(SHA256_OID)
    enc_info['hmacInfo']['digestAlgorithm']['parameters'] = univ.Null('')
    enc_info['hmacInfo']['digest'] = mac

    return encode(enc_info)


def encrypt(plainfile, cipherfile):
    iterations = benchmark()
    print(f"[+] Benchmark: {iterations} PBKDF2 iterations in 1 second")

    password = getpass.getpass("[?] Enter password: ")

    salt = os.urandom(8)
    iv = os.urandom(16)

    key_aes, key_hmac = derive_keys(password.encode(), salt, iterations)

    plaintext = open(plainfile, "rb").read()
    padded = pkcs5_pad(plaintext)

    ciphertext = cbc_encrypt(key_aes, iv, padded)

    mac = hmac.new(key_hmac, iv + ciphertext, hashlib.sha256).digest()

    header = make_der_header(salt, iterations, 48, iv, mac)

    open(cipherfile, "wb").write(header + ciphertext)


def decrypt(cipherfile, plainfile):
    password = getpass.getpass("[?] Enter password: ")

    data = open(cipherfile, "rb").read()

    enc_info, ciphertext = decode(data, asn1Spec=EncInfo())

    salt = bytes(enc_info['kdfInfo']['salt'])
    iterations = int(enc_info['kdfInfo']['iterationCount'])
    iv = bytes(enc_info['cipherInfo']['iv'])
    mac_stored = bytes(enc_info['hmacInfo']['digest'])

    key_aes, key_hmac = derive_keys(password.encode(), salt, iterations)

    mac_calc = hmac.new(key_hmac, iv + ciphertext, hashlib.sha256).digest()

    if not hmac.compare_digest(mac_calc, mac_stored):
        print("[-] HMAC verification failure: wrong password or modified ciphertext!")
        sys.exit(1)

    padded = cbc_decrypt(key_aes, iv, ciphertext)
    plaintext = pkcs5_unpad(padded)

    open(plainfile, "wb").write(plaintext)


if len(sys.argv) != 4:
    usage()

if sys.argv[1] == "-encrypt":
    encrypt(sys.argv[2], sys.argv[3])
elif sys.argv[1] == "-decrypt":
    decrypt(sys.argv[2], sys.argv[3])
else:
    usage()
