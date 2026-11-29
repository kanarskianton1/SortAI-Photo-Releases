import durable_assets
INPUTS_VERIFIED = {}
from contextlib import contextmanager
import hashlib
import json
import os
import platform
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import unicodedata
import urllib.parse
import urllib.request
import zipfile
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
MAX_ENCRYPTED = 16 * 1024 ** 2
MAX_SOURCE = 128 * 1024 ** 2
CHUNK = 1024 ** 2
AAD = b'SORTAI_NATIVE_JOB_V1\n'
DIAGNOSTIC_PUBLIC = bytes.fromhex('79f655a57862f75de84220b33aa91e25acebfddca1f7312ac8c47836cbcd9a10')
DIAGNOSTIC_INFO = b'sortai-relay-diagnostic-v1'
DIAGNOSTIC_LIMIT = 2 * 1024 ** 2

def require(condition):
    if not condition:
        raise ValueError('Relay validation failed.')

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result

def parse_object(raw, fields):
    data = json.loads(raw, object_pairs_hook=unique_object)
    require(isinstance(data, dict) and data.keys() == fields)
    return data

def matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None

def receive(secret, destination, token):
    require(0 < len(secret) <= 16000)
    info = parse_object(secret, {'sha256', 'key'})
    require(matches(info['key'], '[a-fA-F0-9]{64}') and matches(info['sha256'], '[a-f0-9]{64}'))
    descriptor_path = Path(__file__).with_name('gallery-probe-input.json')
    require(descriptor_path.is_file() and (not descriptor_path.is_symlink()) and (descriptor_path.stat().st_size <= 8192))
    descriptor = json.loads(descriptor_path.read_bytes())
    durable_assets.validate_descriptor(descriptor, kind='source', limit=16 * 1024 ** 2)
    require(descriptor['sha256'] == info['sha256'])
    durable_assets.download(token, descriptor, destination, kind='source', limit=16 * 1024 ** 2)
    INPUTS_VERIFIED['source'] = descriptor
    return bytes.fromhex(info['key'])

def decrypt(encrypted, decrypted, key):
    size = encrypted.stat().st_size
    require(28 < size <= MAX_ENCRYPTED)
    with encrypted.open('rb') as source:
        nonce = source.read(12)
        source.seek(-16, os.SEEK_END)
        tag = source.read(16)
        decipher = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
        decipher.authenticate_additional_data(AAD)
        source.seek(12)
        remaining = size - 28
        with decrypted.open('xb') as output:
            while remaining:
                block = source.read(min(remaining, CHUNK))
                require(bool(block))
                remaining -= len(block)
                output.write(decipher.update(block))
            output.write(decipher.finalize())

def member_type(entry):
    return stat.S_IFMT(entry.external_attr >> 16)

def extract_member(archive, entry, destination):
    require(not entry.is_dir() and member_type(entry) in (0, stat.S_IFREG) and (not entry.flag_bits & 1))
    with archive.open(entry) as source, destination.open('xb') as output:
        shutil.copyfileobj(source, output, CHUNK)
    require(destination.stat().st_size == entry.file_size)

def extract_source(archive_path, destination, commit):
    destination.mkdir(mode=448)
    with zipfile.ZipFile(archive_path) as archive:
        entries = archive.infolist()
        require(0 < len(entries) <= 5000 and archive.comment == commit.encode('ascii') and (sum((entry.file_size for entry in entries)) <= MAX_SOURCE))
        seen = set()
        for entry in entries:
            name = entry.filename[:-1] if entry.is_dir() else entry.filename
            parts = name.split('/')
            require(all((part not in ('', '.', '..') and (not any((char in part for char in '\\:\x00'))) for part in parts)) and parts[0].casefold() not in ('.git', '.local-server', '.release-private', 'data', 'models'))
            identity = unicodedata.normalize('NFC', name).casefold()
            require(identity not in seen)
            seen.add(identity)
            target = destination.joinpath(*parts)
            if entry.is_dir():
                require(member_type(entry) in (0, stat.S_IFDIR) and entry.file_size == 0)
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                extract_member(archive, entry, target)
                if entry.external_attr >> 16 & 73:
                    target.chmod(448)
    require(all(((destination / name).is_file() for name in ('main.py', 'build_models.py', 'build_macos.py'))))

def seal_diagnostic(log, destination):
    require(log.is_file() and (not log.is_symlink()))
    with log.open('rb') as source:
        size = source.seek(0, os.SEEK_END)
        source.seek(max(0, size - DIAGNOSTIC_LIMIT))
        tail = source.read(DIAGNOSTIC_LIMIT)
    require(bool(tail))
    ephemeral = X25519PrivateKey.generate()
    shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(DIAGNOSTIC_PUBLIC))
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=DIAGNOSTIC_INFO).derive(shared)
    nonce = os.urandom(12)
    data = ephemeral.public_key().public_bytes_raw() + nonce + AESGCM(key).encrypt(nonce, tail, None)
    with destination.open('xb') as output:
        output.write(data)

def file_digest(path):
    require(path.is_file() and (not path.is_symlink()))
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()
